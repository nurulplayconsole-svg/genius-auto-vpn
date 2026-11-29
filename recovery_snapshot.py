"""R81 local recovery capture rehearsal. No upload, install or live restore."""
import argparse
import base64
import contextlib
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import random
import sqlite3
import stat
import subprocess
import time
import ipaddress
import port_config81
import manual_prefix81

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_FILE = 16 * 1024 * 1024
MAX_RAW = 64 * 1024 * 1024
MAX_COMPRESSED = 4 * 1024 * 1024
A = 'var/lib/genius-auto-vpn-r18/'
V = 'var/lib/genius-l2tp-r70/'
D = 'var/lib/genius-auto-vpn-r5-admin/admin.sqlite3'
P = 'opt/genius-auto-vpn-r8/peers.sqlite3'
K = 'opt/genius-auto-vpn-r8/server.key'
M = A + 'managed.sqlite3'
C = 'etc/genius-l2tp-r70/ppp/chap-secrets'
S = 'var/lib/genius-r79-sources/config/'
DBS = (P, M, 'var/lib/genius-auto-vpn-r41/staging.sqlite3', D)
REQUIRED = frozenset((*DBS, K, 'etc/genius-auto-vpn-r18/monitor.key',
                     V+'fleet.json', V+'vault.key', C, S+'sources.json'))
OPTIONAL = frozenset((S+'manual-prefixes.json', A+'port-policy.json', A+'r56-control.json', A+'r49-stage/r49-stage.json',
                      A+'r53-stage/r49-stage.json',
                      'var/lib/genius-auto-vpn-r55/r56-history.json',
                      'var/lib/genius-r73-telemetry/ledger.json'))
LOCKS = (V+'lock', A+'monitor.lock', 'var/lib/genius-auto-vpn-r41/staging.lock',
         S+'sources.lock')
DYNAMIC = re.compile(r'(?:'+re.escape(A)+r'r55-fleet/[a-f0-9]{64}/r49-stage\.json|'+
                     re.escape(V)+r'route71-(?:[2-9]|[1-9][0-9]|1[0-4][0-9]|15[01])\.json)')
LEDGER = 'var/lib/genius-r73-telemetry/ledger.json'


class Review(Exception):
    pass


class Busy(BlockingIOError):
    """A known live writer holds a lock. Do not expose peer identifiers."""
    def __init__(self, category):
        super().__init__(category)
        self.category=category


def lock_category(name):
    if name==LOCKS[0]: return 'V6_FLEET'
    if name==LOCKS[1]: return 'V7_MONITOR'
    if name==LOCKS[2]: return 'V7_STAGE_DB'
    if name==LOCKS[3]: return 'API_SOURCE_REGISTRY'
    return 'V7_ROUTER_JOURNAL'


def need(ok, reason):
    if not ok:
        raise Review(reason)


def permitted(path):
    return path in REQUIRED or path in OPTIONAL or DYNAMIC.fullmatch(path) is not None


def checked_path(root, path):
    p = root
    for part in path.split('/'):
        need(part not in ('', '.', '..'), 'PATH')
        p = p / part
        need(not p.is_symlink(), 'SYMLINK')
    return p


def signature(p):
    s = p.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_size <= MAX_FILE, 'FILE_SHAPE')
    need(not s.st_mode & 0o022, 'FILE_WRITABLE_BY_OTHERS')
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def read_file(root, name):
    p = checked_path(root, name)
    before = signature(p)
    if name in (K, C, V+'fleet.json', V+'vault.key', 'etc/genius-auto-vpn-r18/monitor.key'):
        need(not p.lstat().st_mode & 0o077, 'SECRET_FILE_MODE')
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and (s.st_dev,s.st_ino)==before[:2], 'FILE_REPLACED')
        data = f.read(MAX_FILE + 1)
    need(len(data) <= MAX_FILE and signature(p)==before, 'FILE_CHANGED')
    return data


def discover(root):
    result = set(REQUIRED)
    for n in OPTIONAL:
        if checked_path(root,n).exists():
            result.add(n)
    f = checked_path(root,A+'r55-fleet')
    if f.exists():
        for p in f.glob('*/r49-stage.json'):
            n = p.relative_to(root).as_posix()
            need(DYNAMIC.fullmatch(n) is not None, 'UNEXPECTED_JOURNAL')
            result.add(n)
    for p in checked_path(root,V.rstrip('/')).glob('route71-*.json'):
        n = p.relative_to(root).as_posix()
        need(DYNAMIC.fullmatch(n) is not None, 'UNEXPECTED_JOURNAL')
        result.add(n)
    return result


def acquire(lockpath, root, stack):
    p = checked_path(root, lockpath)
    signature(p)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stack.callback(os.close, fd)
    need(stat.S_ISREG(os.fstat(fd).st_mode), 'LOCK_SHAPE')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Busy(lock_category(lockpath)) from None


def copy_db(c):
    c.execute('PRAGMA query_only=ON')
    dest = sqlite3.connect(':memory:')
    try:
        dest.execute('PRAGMA temp_store=MEMORY')
        deadline = time.monotonic()+5
        def progress(status, remaining, total):
            need(time.monotonic() < deadline, 'SQLITE_BACKUP_TIMEOUT')
        c.backup(dest,pages=128,progress=progress,sleep=0.05)
        need(dest.execute('PRAGMA quick_check').fetchall()==[('ok',)], 'SQLITE_INTEGRITY')
        dest.execute('VACUUM') # Convert an online WAL snapshot into a self-contained DB.
        return dest.serialize()
    finally:
        dest.close()


def db_from(data):
    c=sqlite3.connect(':memory:')
    try:
        c.deserialize(data)
        c.execute('PRAGMA temp_store=MEMORY')
        c.execute('PRAGMA query_only=ON')
        return c
    except Exception:
        c.close()
        raise


def validate(files):
    need(REQUIRED <= files.keys() and all(permitted(n) for n in files), 'FILE_SET')
    need(sum(map(len,files.values())) <= MAX_RAW, 'TOTAL_SIZE')
    need(all(isinstance(v,bytes) and len(v)<=MAX_FILE for v in files.values()), 'FILE_SIZE')
    need(len(base64.b64decode(files[K].strip(),validate=True))==32, 'WG_KEY')
    for key in ('etc/genius-auto-vpn-r18/monitor.key', V+'vault.key'):
        need(len(files[key])==32, 'VAULT_KEY')
    with contextlib.closing(db_from(files[P])) as c:
        rows = c.execute('SELECT name,ip,public_key FROM reservations').fetchall()
        tables = {x[0] for x in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'retired' in tables:
            need(not c.execute("SELECT 1 FROM retired WHERE state='PENDING'").fetchone(),
                 'RETIREMENT_PENDING')
    expected={}
    for name, ip, key in rows:
        addr=ipaddress.IPv4Address(ip)
        need(addr in ipaddress.IPv4Network('10.253.246.0/24') and 2<=int(addr)%256<=254,
             'V7_ADDRESS')
        need(len(base64.b64decode(key,validate=True))==32 and key not in expected, 'V7_KEY')
        expected[key]=ip+'/32'
    need(len(expected)<=150 and len(set(expected.values()))==len(expected), 'V7_FLEET')
    with contextlib.closing(db_from(files[M])) as c:
        managed=c.execute('SELECT name,ip,peer FROM managed').fetchall()
    need(all((name.casefold(),ip,key) in {(n.casefold(),i,k) for n,i,k in rows}
             for name,ip,key in managed), 'MANAGED_BINDING')
    d=json.loads(files[V+'fleet.json'])
    need(set(d)=={'schema','rows'} and d['schema']==1 and isinstance(d['rows'],list)
         and len(d['rows'])<=150,'V6_FLEET')
    slots=set(); names=set(); chap=[]
    for r in d['rows']:
        n=r['slot']; name=r['name'].casefold()
        need(type(n) is int and 2<=n<=151 and n not in slots and name not in names and
             re.fullmatch('[a-f0-9]{64}',r['secret']) and r['control'] in ('active','revoked'),
             'V6_ROW')
        slots.add(n);names.add(name)
        if r['control']=='active':
            chap.append(f'genius-r70-{n} genius-r70 "{r["secret"]}" 10.253.247.{n}\n')
    need(files[C]==''.join(chap).encode(),'CHAP_MISMATCH')
    for n,b in files.items():
        if n.endswith('.json'):
            json.loads(b)
    if S+'manual-prefixes.json' in files:manual_prefix81.validate(json.loads(files[S+'manual-prefixes.json']))
    if A+'port-policy.json' in files:port_config81.validate(json.loads(files[A+'port-policy.json']))
    # Check that every SQLite copy is readable. Preserve the dormant staging journal too.
    for name in DBS:
        with contextlib.closing(db_from(files[name])) as c:
            need(c.execute('PRAGMA quick_check').fetchall()==[('ok',)], 'SQLITE_INTEGRITY')
    return expected, {'v7_reservations':len(rows), 'v7_managed':len(managed),
                      'v6_active':len(chap),'v6_reserved':len(slots)}


def wg_check(files, expected):
    def run(args, data=None):
        p=subprocess.run(args,input=data,capture_output=True,timeout=5)
        need(p.returncode==0,'WG_COMMAND')
        return p.stdout.decode().strip()
    public=run(['wg','pubkey'],files[K])
    need(public==run(['wg','show','g-auto-v7','public-key']), 'WG_SERVER_KEY_MISMATCH')
    actual={}
    for line in run(['wg','show','g-auto-v7','allowed-ips']).splitlines():
        parts=line.split()
        need(len(parts)==2 and parts[0] not in actual,'WG_ALLOWED_SHAPE')
        actual[parts[0]]=parts[1]
    need(actual==expected,'WG_PEER_MISMATCH')


def capture(root=Path('/'), live=True):
    with contextlib.ExitStack() as stack:
        for n in LOCKS:
            acquire(n,root,stack)
        names=discover(root)
        for name in sorted(names):
            if name.endswith('/r49-stage.json'):
                acquire(name.removesuffix('.json')+'.lock',root,stack)
        files={}; dbs={}; versions={}; sigs={}
        for n in DBS:
            p=checked_path(root,n)
            sigs[n]=signature(p)
            c=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=2)
            stack.callback(c.close)
            dbs[n]=c
            versions[n]=c.execute('PRAGMA data_version').fetchone()
        for n in sorted(names):
            if n in dbs:
                files[n]=copy_db(dbs[n])
            else:
                files[n]=read_file(root,n)
            need(sum(map(len,files.values()))<=MAX_RAW,'TOTAL_SIZE')
        expected,counts=validate(files)
        if live:
            wg_check(files,expected)
        need(names==discover(root),'INVENTORY_CHANGED')
        for n,c in dbs.items():
            need(c.execute('PRAGMA data_version').fetchone()==versions[n] and
                 signature(checked_path(root,n))==sigs[n],'SQLITE_CHANGED')
        for n in names-set(dbs)-{LEDGER}:
            need(read_file(root,n)==files[n],'STATE_CHANGED')
        # Session tokens are not recovery credentials. Remove them in the COPY only.
        with contextlib.closing(db_from(files[D])) as c:
            c.execute('PRAGMA query_only=OFF')
            c.execute('DELETE FROM sessions')
            c.commit()
            c.execute('VACUUM')
            files[D]=c.serialize()
        return files,counts


def encode(files):
    validate(files)
    obj={'schema':1,'files':[{'path':n,'sha256':hashlib.sha256(b).hexdigest(),
                              'data':base64.b64encode(b).decode()} for n,b in sorted(files.items())]}
    raw=json.dumps(obj,separators=(',',':')).encode()
    need(len(raw)<=MAX_RAW,'ARCHIVE_RAW_LIMIT')
    compressed=gzip.compress(raw,mtime=0)
    need(len(compressed)<=MAX_COMPRESSED,'ARCHIVE_COMPRESSED_LIMIT')
    return compressed


def decode(blob):
    need(len(blob)<=MAX_COMPRESSED,'ARCHIVE_COMPRESSED_LIMIT')
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as f:
        raw=f.read(MAX_RAW+1)
    need(len(raw)<=MAX_RAW,'ARCHIVE_RAW_LIMIT')
    obj=json.loads(raw)
    need(set(obj)=={'schema','files'} and obj['schema']==1,'ARCHIVE_SCHEMA')
    files={}
    for item in obj['files']:
        n=item['path']
        need(permitted(n) and n not in files,'ARCHIVE_PATH')
        b=base64.b64decode(item['data'],validate=True)
        need(hashlib.sha256(b).hexdigest()==item['sha256'],'ARCHIVE_HASH')
        files[n]=b
    validate(files)
    return files


OAEP=padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None)
AAD=b'GENIUS-R81-RECOVERY-v1'


def encrypt(files, public_key):
    need(isinstance(public_key,rsa.RSAPublicKey) and public_key.key_size>=3072,'PUBLIC_KEY')
    key=AESGCM.generate_key(bit_length=256)
    nonce=os.urandom(12)
    return {'schema':1,'wrapped':base64.b64encode(public_key.encrypt(key,OAEP)).decode(),
            'nonce':base64.b64encode(nonce).decode(),
            'cipher':base64.b64encode(AESGCM(key).encrypt(nonce,encode(files),AAD)).decode()}


def decrypt(envelope, unwrap):
    need(set(envelope)=={'schema','wrapped','nonce','cipher'} and envelope['schema']==1,
         'ENVELOPE_SCHEMA')
    need(len(envelope['cipher'])<=((MAX_COMPRESSED+16+2)//3)*4,'ENVELOPE_SIZE')
    nonce=base64.b64decode(envelope['nonce'],validate=True)
    need(len(nonce)==12,'ENVELOPE_NONCE')
    key=unwrap(base64.b64decode(envelope['wrapped'],validate=True))
    need(len(key)==32,'ENVELOPE_KEY')
    return decode(AESGCM(key).decrypt(nonce,base64.b64decode(envelope['cipher'],validate=True),AAD))


TRANSIENT_REVIEWS=frozenset(('FILE_CHANGED','FILE_REPLACED','SQLITE_CHANGED',
                            'STATE_CHANGED','INVENTORY_CHANGED','SQLITE_BACKUP_TIMEOUT'))


def capture_retry(wait_seconds=180, collect=None, log=None):
    """Retry only transient conflicts, with all locks released between attempts."""
    need(0<=wait_seconds<=600,'WAIT_LIMIT')
    collect=capture if collect is None else collect
    log=(lambda msg:print(msg,flush=True)) if log is None else log
    started=time.monotonic()
    deadline=started+wait_seconds
    last_log=started-15
    seen={}
    tries=0
    while True:
        tries+=1
        try:
            result=collect()
            log('R81_CAPTURE_ATTEMPTS='+str(tries))
            return result
        except Busy as e:
            reason='LOCK_'+e.category
        except BlockingIOError:
            reason='LOCK_OTHER'
        except Review as e:
            if str(e) not in TRANSIENT_REVIEWS:
                raise
            reason=str(e)
        # ExitStack in capture() has now released every lock and DB handle.
        seen[reason]=seen.get(reason,0)+1
        now=time.monotonic()
        if now-last_log>=15:
            log('R81_CAPTURE_WAIT='+json.dumps({'elapsed':int(now-started),'attempts':tries,
                                                'last':reason,'conflicts':seen},
                                               separators=(',',':')))
            last_log=now
        if now>=deadline:
            log('R81_CAPTURE_CONFLICTS='+json.dumps(seen,separators=(',',':')))
            raise Review('BUSY_RETRY_LATER')
        time.sleep(min(deadline-now,random.uniform(0.20,0.65)))


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check',action='store_true',required=True)
    p.add_argument('--wait-seconds',type=int,default=180)
    args=p.parse_args()
    need(0<=args.wait_seconds<=600,'WAIT_LIMIT')
    need(os.geteuid()==0,'ROOT_REQUIRED')
    files,counts=capture_retry(wait_seconds=args.wait_seconds)
    key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    envelope=encrypt(files,key.public_key())
    recovered=decrypt(envelope,lambda b:key.decrypt(b,OAEP))
    need(recovered==files,'ROUNDTRIP')
    print('R81_RECOVERY_COUNTS='+json.dumps(counts,separators=(',',':')))
    print('R81_RECOVERY_FILES='+str(len(files)))
    print('R81_RECOVERY_ENVELOPE_BYTES='+str(len(json.dumps(envelope))))
    print('R81_MEMORY_ONLY_ENCRYPTION_ROUNDTRIP=PASS')
    print('R81_OFFHOST_BACKUP=NOT_CONFIGURED')
    print('PRODUCTION_CONFIGURATION_WRITES=0')
    print('RESULT=R81_RECOVERY_CAPTURE_REHEARSAL_PASS')


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        # Never expose live credentials, raw SQL, or archive content.
        print('R81_RECOVERY_REVIEW='+ (str(exc) if isinstance(exc,Review) else type(exc).__name__))
        raise SystemExit(1)
