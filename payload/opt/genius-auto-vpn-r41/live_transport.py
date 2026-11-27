import os,sys,time,json,socket
from pathlib import Path
from contextlib import contextmanager
sys.path.append('/opt/genius-auto-vpn-r5-admin')
import management as m,monitor_runtime as rt,router_api as api
from enrollment import GATEWAY,public_key
from ownership import inspect
from ownership_read import QUERIES,read_config
from write_probe import exchange,ProbeError
import hashlib

@contextmanager
def bound_router():
    with rt.lock():
        v=rt.vault();snap=rt.snapshot()
        with v.db() as c:rows=c.execute('SELECT * FROM managed WHERE name=?',('Arif Network 1',)).fetchall()
        if len(rows)!=1:raise ProbeError('TARGET_NOT_UNIQUE')
        r=rows[0];p=m.find(snap,r['name'])
        if m.binding(p)!=(r['name'],r['ip'],r['peer']) or r['ip']!='10.253.246.2' or p['state']!='Recent handshake':raise ProbeError('BINDING_MISMATCH')
        if r['state']!='API verified' or not 0<=time.time()-r['checked']<=180:raise ProbeError('STALE_MONITOR')
        user,pw=json.loads(v.cipher.decrypt(r['nonce'],r['cipher'],m.aad(r['name'],r['ip'],r['peer'],r['port'],r['generation'])))
        m.validate_credentials(user,pw);port=api.api_port(r['port'])
        @contextmanager
        def session():
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
                s.settimeout(3);s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'g-auto-v7\0');s.bind((GATEWAY,0));s.connect((r['ip'],port))
                deadline=time.monotonic()+45
                api.exchange(s,['/login','=name='+user,'=password='+pw],deadline)
                i=api.exchange(s,['/system/identity/print','=.proplist=name'],deadline);a=api.exchange(s,['/system/resource/print','=.proplist=version,board-name'],deadline)
                if len(i)!=1 or len(a)!=1 or (i[0].get('name'),a[0].get('version'),a[0].get('board-name'))!=(r['identity'],r['version'],r['board']):raise ProbeError('IDENTITY_MISMATCH')
                yield s,deadline
        def read():
            with session() as (s,d):return {k:read_config(s,k,d) for k,_,_ in QUERIES}
        def call(words):
            with session() as (s,d):return exchange(s,words,d)
        before=read()
        if any(x!='MATCH' for x in inspect(before,p,snap['server_key']).values()):raise ProbeError('MANAGEMENT_OWNERSHIP_REVIEW')
        print('MANAGEMENT_BINDING_AND_OWNERSHIP=PASS',flush=True)
        binding=hashlib.sha256(json.dumps([r[k] for k in ('name','ip','peer','port','generation','identity','version','board')],separators=(',',':')).encode()).hexdigest()
        def verify_management():
            if any(x!='MATCH' for x in inspect(read(),p,snap['server_key']).values()):raise ProbeError('MANAGEMENT_POSTCHECK_FAILED')
        yield binding,read,call,verify_management
