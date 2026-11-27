#!/usr/bin/env python3
"""R81.11: source-only endpoint and disaster recovery prerequisites.

Never calls RouterOS set/add/remove, saves a journal, restarts services or
prints keys, API credentials, identity confirmation fields or backup contents.
Run as root on the current production source (not on a new target).
"""
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

OLD_PUBLIC = '34.2.142.71'
DOMAIN = 'bgp.geniusapps.store'
COLLECTOR = 'https://cdn.geniusapps.store/collector/history.json'
R55 = '/opt/genius-auto-vpn-r55'
R70 = '/opt/genius-l2tp-r70'
MON = Path('/var/lib/genius-auto-vpn-r18')
V6 = Path('/var/lib/genius-l2tp-r70')

# Exact source versions used to develop the audit. Do not execute unexpected
# installed code. On drift print only file path and digest; review first.
BASELINES = {'/opt/genius-auto-vpn-r55/fleet_transport.py': '659ac7b9599293e790fab728c9e9fc5ce8bac22a6188913c702211ae891106b1', '/opt/genius-auto-vpn-r55/reconcile.py': '184326e70d4495705f76f83236b48830ce6336493d74c950f5faa9d17254f8e0', '/opt/genius-auto-vpn-r55/production_router.py': 'ee54e3eb81e98c1552260138a42eb669dc9d8c69b8d95701c3eeec9c359084f6', '/opt/genius-auto-vpn-r55/onboard67.py': '5afefc7d4f48e5f3527459cbae9efb53fca1dc8ec79bdb4791eb29d9e907c23e', '/opt/genius-auto-vpn-r55/enrollment.py': '7b1580de21a50a760c062fece7f8a677b6c88299f3e2b8397297a701b3f1fe7e', '/opt/genius-auto-vpn-r55/ownership.py': '76d2766f873728e7a41b7227c7dd5f77bf4bec215850c1d31b7e32efa3ced1fb', '/opt/genius-auto-vpn-r55/durable_router_stage.py': '4f957d25ee2bb37049857a8a1e4c76a42e961881bb81340557da520b737a445e', '/opt/genius-auto-vpn-r5-admin/monitor_runtime.py': 'e0df921ed1002954eb7dddc9d641bc941bcfae3f3fd58316f63c6b32cd7db301', '/opt/genius-auto-vpn-r5-admin/management.py': '904a52795346ee85859e63646cead34e89e6bc2631303eddd7ccc3d4d8348299', '/opt/genius-auto-vpn-r5-admin/enrollment.py': '7b1580de21a50a760c062fece7f8a677b6c88299f3e2b8397297a701b3f1fe7e', '/opt/genius-l2tp-r70/fleet.py': '285026323c882f198bd33d4e3db3fe946b4bc51254d796d847ffc8a5004bc326', '/opt/genius-l2tp-r70/route71.py': '17674daeb9fadcc2c7b9ac29fe4504b0958ff34d127e0e10b6df7b2022881dc6', '/opt/genius-auto-vpn-r8/enrollment.py': '7b1580de21a50a760c062fece7f8a677b6c88299f3e2b8397297a701b3f1fe7e', '/opt/genius-auto-vpn-r41/enrollment.py': '7b1580de21a50a760c062fece7f8a677b6c88299f3e2b8397297a701b3f1fe7e'}

def emit(label, data):
    print(label+'='+json.dumps(data, sort_keys=True, ensure_ascii=True), flush=True)

class AuditError(ValueError):
    pass

def need(ok, reason):
    if not ok:
        raise AuditError(reason)

def safe_error(e):
    # Error messages from external commands, sockets, databases and routers
    # can include credentials. Only allow the exception class and fixed tags.
    s = str(e)
    if isinstance(e, AuditError) and len(s) <= 80 and s.isascii() and all(
            c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_' for c in s):
        return s
    return type(e).__name__

def classify(value):
    if value == OLD_PUBLIC:
        return 'OLD_IPV4'
    if isinstance(value, str) and value.rstrip('.').lower() == DOMAIN:
        return 'DOMAIN'
    return 'OTHER'

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def baseline():
    good = True
    for path, expected in BASELINES.items():
        try:
            found = sha(path)
        except OSError:
            found = 'MISSING'
        if found != expected:
            emit('R81_SOURCE_DRIFT', {'path':path, 'sha256':found})
            good = False
    return good

def retry_lock(lock, fn, seconds=180):
    end = time.monotonic()+seconds
    started = time.monotonic()
    log_at = started
    while True:
        try:
            with lock():
                return fn()
        except BlockingIOError:
            now=time.monotonic()
            if now>=end:
                raise AuditError('BUSY_RETRY_LATER')
            if now>=log_at:
                emit('R81_AUDIT_WAIT', {'elapsed_seconds':int(now-started)})
                log_at=now+15
            time.sleep(.4)

def reject_write(*args, **kw):
    raise RuntimeError('AUDIT_WRITE_FORBIDDEN')

def read_db(path, sql):
    need(path.is_file() and not path.is_symlink(), 'DATABASE_MISSING')
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=3)) as c:
        c.execute('PRAGMA query_only=ON')
        c.row_factory=sqlite3.Row
        return [dict(r) for r in c.execute(sql)]

def v7():
    sys.path.insert(0,R55)
    import fleet_transport as ft
    import reconcile as rec
    import production_router as pr
    from durable_router_stage import Store
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from types import SimpleNamespace
    m,rt=ft.libraries()
    need((MON/'monitor.lock').is_file(),'MONITOR_LOCK_MISSING')
    key=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()
    need(len(key)==32,'MONITOR_KEY_SHAPE')
    vault=SimpleNamespace(cipher=AESGCM(key))
    def capture():
        snap=rt.snapshot()
        rows=read_db(MON/'managed.sqlite3','SELECT * FROM managed')
        out=[]
        for p in rec.inventory(snap,rows,time.time()):
            try:
                saved=ft.prepare_saved(snap,rows,vault,p)
                err=None
            except Exception as e:
                saved=None;err=safe_error(e)
            out.append((p,saved,err))
        return out
    captured=retry_lock(rt.lock,capture)
    passed=0
    for p,saved,err in captured:
        out={'name':p['name'],'ip':p['ip'],'version':'7','candidate':p['status']}
        try:
            need(saved is not None,err or 'NOT_READY')
            bid=p['binding']
            directory=MON/'r55-fleet'/bid
            need(directory.is_dir() and (directory/'r49-stage.lock').is_file(),'JOURNAL_MISSING')
            store=Store(directory)
            store.save=reject_write
            def inspect():
                j=store.load()
                need(j and j['binding']==bid and j['state']=='OWNED' and not j.get('pending'),'JOURNAL_NOT_QUIESCENT')
                with ft.bound_saved(bid,saved,reject_write) as (peer,server,read,call,lists,connections,gen):
                    need(j['generation']==gen,'JOURNAL_GENERATION')
                    r=pr.Router(store,bid,p['ip'],gen,read,reject_write,lists,connections,reject_write)
                    r.j=j;r.peer_row=peer;r.server_key=server
                    live=r.attest()
                    row=pr.one(live['PEER'],j['peer']['.id'])
                    endpoint=classify(row.get('endpoint-address'))
                    baseline_ep=classify(j['original_peer'].get('endpoint-address'))
                    return {'endpoint':endpoint,'journal_endpoint':classify(j['peer'].get('endpoint-address')),
                            'original_endpoint':baseline_ep,'port':str(row.get('endpoint-port','')) if str(row.get('endpoint-port','')).isdigit() else 'OTHER',
                            'config_ownership':'PASS','objects':len(j['objects']),
                            'endpoint_ready':endpoint in ('OLD_IPV4','DOMAIN') and endpoint==baseline_ep}
            out.update(retry_lock(store.lock,inspect))
            if out['endpoint_ready']:passed+=1
        except Exception as e:
            out['review']=safe_error(e)
        emit('R81_V7_ROUTER',out)
    emit('R81_V7_AUDIT',{'total':len(captured),'passed':passed})
    return bool(captured) and passed==len(captured)

def v6():
    sys.path.insert(0,R70)
    import fleet as f
    import route71 as r
    need((V6/'lock').is_file(),'V6_LOCK_MISSING')
    def inspect():
        d=f.load();f.ready_secrets(d);f.attest()
        links=f.live_links(d);results=[]
        for row in d['rows']:
            if row['control']!='active':
                continue
            n=row['slot'];ip=f.peer(n)
            out={'name':row['name'],'ip':ip,'version':'6','vpn_bound':ip in links,'api_saved':'api' in row}
            try:
                need(ip in links and row.get('api'),'PEER_NOT_READY')
                path=V6/('route71-%d.json'%n)
                j=json.loads(f.read(path))
                a=row['api']
                need(j['binding']==[n,row['name'],a['transport'],a['identity'],a['board']] and not j.get('pending'),'JOURNAL_NOT_QUIESCENT')
                with r.Client(row,links[ip]) as c:
                    c.write=reject_write
                    conn=c.read('/interface/l2tp-client/','.id,name,connect-to,add-default-route,use-peer-dns,use-ipsec,disabled,running,comment,user',['?name='+f.iface(n)])
                    need(len(conn)==1,'L2TP_INTERFACE_COUNT')
                    out['endpoint']=classify(conn[0].get('connect-to'))
                    # Existing scope verification includes authenticated interface,
                    # PPP address, LAN membership and routing-conflict checks.
                    scope=r.scope(c,row,[],j['tag'])
                    need(j.get('scope') is not None and [list(x) for x in scope]==[list(x) for x in j['scope']],'LAN_SCOPE_DRIFT')
                    u,_=f.decrypt(row)
                    roles=c.read('/user/','group',['?name='+u])
                    need(len(roles)==1,'API_USER')
                    groups=c.read('/user/group/','policy',['?name='+roles[0]['group']])
                    need(len(groups)==1,'API_GROUP')
                    perms=set(groups[0]['policy'].split(','))
                    sched=c.read('/system/scheduler/','.id,name,comment,disabled,interval,policy',['?name=genius-r81-l2tp-dns-'+str(n)])
                    out.update({'dns_scheduler_count':len(sched),
                                'dns_scheduler_owned':len(sched)==1 and sched[0].get('comment')=='GENIUS-R81-L2TP-DNS',
                                'scheduler_permissions':{'test':'test' in perms,'policy':'policy' in perms,'write':'write' in perms},
                                'scope_attest':'PASS','journal_binding':'PASS','journal_objects':len(j['objects'])})
                    out['endpoint_ready']=out['endpoint']=='OLD_IPV4' and not sched and {'read','write','test','policy','api'}<=perms
            except Exception as e:
                out['review']=safe_error(e)
            results.append(out)
        return results
    results=retry_lock(f.lock,inspect)
    for x in results:emit('R81_V6_ROUTER',x)
    passed=sum(x.get('endpoint_ready',False) for x in results)
    emit('R81_V6_AUDIT',{'total':len(results),'passed':passed})
    return bool(results) and passed==len(results)

def dns4(name):
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name,None,socket.AF_INET,socket.SOCK_STREAM)})
    except OSError:
        return []

def active(unit):
    return subprocess.run(['systemctl','is-active','--quiet',unit],capture_output=True,timeout=10).returncode==0

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def collector():
    history=Path('/var/lib/genius-collector-history-r20/history.sqlite')
    info={'local_history_present':history.is_file(),
          'local_publisher_timer':active('genius-collector-public-r7.timer'),
          'local_dns_timer':active('genius-collector-dns-r25.timer'),
          'collector_dns':dns4('cdn.geniusapps.store'),
          'independent_producer':'NOT_PROVEN'}
    try:
        rows=read_db(history,'SELECT DISTINCT ip FROM endpoints')
        ips={str(ipaddress.IPv4Address(x['ip'])) for x in rows}
        info['local_unique_ips']=len(ips)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        with opener.open(COLLECTOR,timeout=15) as res:
            raw=res.read(2*1024*1024+1)
        need(len(raw)<=2*1024*1024,'COLLECTOR_SIZE')
        doc=json.loads(raw)
        need(doc['schema_version']==1 and isinstance(doc['ips'],list) and not doc.get('next_page'),'COLLECTOR_SCHEMA')
        remote={str(ipaddress.IPv4Address(x['ip'] if isinstance(x,dict) else x)) for x in doc['ips']}
        info['public_unique_ips']=len(remote)
        info['public_matches_local']=remote==ips
    except Exception as e:
        info['review']=safe_error(e)
    emit('R81_COLLECTOR',info)

def main():
    if len(sys.argv)==2 and sys.argv[1]=='--v7-child':
        try:return 0 if v7() else 2
        except Exception as e:emit('R81_V7_ERROR',safe_error(e));return 2
    need(len(sys.argv)==1 and os.geteuid()==0,'ROOT_REQUIRED')
    if not baseline():
        print('RESULT=R81_SOURCE_AUDIT_BASELINE_REVIEW');return 2
    emit('R81_DNS',{'domain':DOMAIN,'ipv4':dns4(DOMAIN),'expected_source_ipv4':OLD_PUBLIC})
    collector()
    emit('R81_SERVICES',{x:active(x) for x in ('genius-auto-vpn-r55.service','genius-r70-l2tp.service','genius-r71-route.timer','genius-auto-vpn-r5-https.service','genius-r77-fastpath.service','genius-r81-github-backup.timer')})
    with tempfile.TemporaryDirectory(prefix='genius-r81-audit-',dir='/run') as d:
        os.chmod(d,0o755)
        p=Path(d)/'audit.py'
        p.write_bytes(Path(__file__).read_bytes());p.chmod(0o644)
        cp=subprocess.run(['systemd-run','--quiet','--wait','--pipe','--collect',
            '--property=User=geniusautovpn5',
            '--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key',
            '--property=NoNewPrivileges=yes','/usr/bin/python3','-B',str(p),'--v7-child'])
        v7ok=cp.returncode==0
    try:v6ok=v6()
    except Exception as e:emit('R81_V6_ERROR',safe_error(e));v6ok=False
    print('ROUTER_CONFIGURATION_WRITES=0')
    print('SERVICE_RESTARTS=0')
    print('RESULT=R81_SOURCE_DOMAIN_AUDIT_'+('PASS' if v7ok and v6ok else 'REVIEW'))
    return 0 if v7ok and v6ok else 2

if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as e:
        emit('R81_AUDIT_ERROR',safe_error(e));raise SystemExit(2)
