"""R18 offline review: explicit enrollment and fixed read-only health probe.
No service, UI, routing or credential collection is activated by this module.
"""
import os, stat, json, sqlite3, time, secrets
from pathlib import Path
from contextlib import closing, contextmanager
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from enrollment import name, address, public_key
from router_api import api_port, probe


def private_file(path):
    s=Path(path).lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode & 0o077:
        raise ValueError('Private file required')


def binding(row):
    return (name(row['name']),address(row['ip']),public_key(row['public_key']))


def find(snapshot,n):
    n=name(n)
    matches=[r for r in snapshot['rows'] if name(r['name']).casefold()==n.casefold()]
    if len(matches)!=1:raise ValueError('Expected one registered router')
    binding(matches[0]);return matches[0]


def aad(n,ip,key,port,generation):
    return json.dumps(['r18-v1',n,ip,key,port,generation],separators=(',',':')).encode()


def validate_credentials(user,password):
    if not isinstance(user,str) or not 1<=len(user.encode())<=128 or any(ord(c)<32 for c in user):raise ValueError('Invalid username')
    if not isinstance(password,str) or not 1<=len(password.encode())<=512 or '\0' in password:raise ValueError('Invalid password')


def identity(data):
    if not isinstance(data,dict) or not all(isinstance(data.get(k),str) for k in ('identity','version','board')) or not data['version'].startswith('7.'):
        raise ValueError('Unexpected identity')
    return {k:data[k][:128] for k in ('identity','version','board')}

class Vault:
    def __init__(self,path,key):
        self.path=Path(path)
        p=self.path.parent.lstat()
        if not stat.S_ISDIR(p.st_mode) or p.st_uid!=os.geteuid() or p.st_mode&0o077:raise ValueError('Private state directory required')
        if not isinstance(key,bytes) or len(key)!=32:raise ValueError('AES-256 key required')
        self.cipher=AESGCM(key)
        try:
            fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
        except FileExistsError:pass
        private_file(self.path)
        with self.db() as c:
            c.execute('''CREATE TABLE IF NOT EXISTS managed(name TEXT PRIMARY KEY COLLATE NOCASE,ip TEXT NOT NULL UNIQUE,peer TEXT NOT NULL UNIQUE,port INTEGER NOT NULL, generation TEXT NOT NULL, nonce BLOB NOT NULL,cipher BLOB NOT NULL,identity TEXT NOT NULL,version TEXT NOT NULL,board TEXT NOT NULL,checked INTEGER NOT NULL,state TEXT NOT NULL)''')
    @contextmanager
    def db(self):
        private_file(self.path)
        with closing(sqlite3.connect(self.path,timeout=5)) as c,c:
            c.row_factory=sqlite3.Row
            yield c
    def save(self,snapshot,n,user,password,port,*,confirmed,check=probe,now=None):
        if confirmed is not True:raise PermissionError('Explicit owner authorization required')
        row=find(snapshot,n);n,ip,key=binding(row)
        if row['state']!='Recent handshake':raise ValueError('Recent handshake required')
        port=api_port(port);validate_credentials(user,password)
        result=identity(check(row,user,password,port))
        gen=secrets.token_hex(16);nonce=os.urandom(12)
        blob=self.cipher.encrypt(nonce,json.dumps([user,password]).encode(),aad(n,ip,key,port,gen))
        with self.db() as c:
            c.execute('''INSERT INTO managed VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET ip=excluded.ip,peer=excluded.peer,port=excluded.port,generation=excluded.generation,nonce=excluded.nonce,cipher=excluded.cipher,identity=excluded.identity,version=excluded.version,board=excluded.board,checked=excluded.checked,state=excluded.state''', (n,ip,key,port,gen,nonce,blob,result['identity'],result['version'],result['board'],int(time.time() if now is None else now),'API verified'))
        return result
    def summaries(self):
        with self.db() as c:return [dict(r) for r in c.execute('SELECT name,ip,port,identity,version,board,checked,state FROM managed ORDER BY name')]
    def forget(self,n,*,confirmed):
        if confirmed is not True:raise PermissionError('Explicit owner authorization required')
        with self.db() as c:return c.execute('DELETE FROM managed WHERE name=?',(name(n),)).rowcount==1
    def poll(self,snapshot,*,check=probe,now=None,workers=1,backoff=False):
        # One pilot router in current deployment; bounded registry checks for future fleet.
        now=int(time.time() if now is None else now)
        with self.db() as c:rows=c.execute('SELECT * FROM managed ORDER BY name LIMIT 151').fetchall()
        if len(rows)>150:raise ValueError('Fleet limit')
        if type(workers) is not int or not 1<=workers<=16:raise ValueError('Invalid worker limit')
        def poll_one(r):
            if backoff and r['state'] in ('API unavailable','Credential unavailable') and now-r['checked']<300:return
            state='Registry mismatch';data=None
            try:
                peer=find(snapshot,r['name'])
                if binding(peer)!=(r['name'],r['ip'],r['peer']):raise ValueError('Registry mismatch')
            except (ValueError,KeyError,TypeError):pass
            else:
                if peer['state']!='Recent handshake':state='VPN waiting or stale'
                else:
                    try:
                        user,password=json.loads(self.cipher.decrypt(r['nonce'],r['cipher'],aad(r['name'],r['ip'],r['peer'],r['port'],r['generation'])))
                        validate_credentials(user,password);port=api_port(r['port'])
                    except Exception:state='Credential unavailable'
                    else:
                        try:data=identity(check(peer,user,password,port));state='API verified'
                        except Exception:state='API unavailable'
            # Never persist exception text, raw response, or passwords. Generation guard
            # prevents a stale poll from overwriting a newer credential registration.
            with self.db() as c:
                if data is None:c.execute('UPDATE managed SET checked=?,state=? WHERE name=? AND generation=?',(now,state,r['name'],r['generation']))
                else:c.execute('UPDATE managed SET checked=?,state=?,identity=?,version=?,board=? WHERE name=? AND generation=?',(now,state,data['identity'],data['version'],data['board'],r['name'],r['generation']))
        if workers==1:
            for r in rows:poll_one(r)
        else:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=workers) as pool:list(pool.map(poll_one,rows))
        return self.summaries()
