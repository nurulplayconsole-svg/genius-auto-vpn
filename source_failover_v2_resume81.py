#!/usr/bin/env python3
"""VPS-only Darwish handshake probe + bounded resume of BARQ49 withdrawal.

No peer/endpoint/key replacement, no customer firewall or service changes.
Each withdrawal batch uses a fresh authenticated, identity-bound API socket
and exact durable pending intent. Release the v6 controller lock between
batches. Never restart an activation that has been paused.
"""
import argparse,fcntl,ipaddress,json,os,re,shutil,signal,sqlite3,subprocess,sys,time
from pathlib import Path
import failover_runtime81 as fo
import source_port_activate81 as old
import source_failover_withdraw81 as wd
from source_failover_cleanup_exact81 import exchange,login
from source_manual_audit81 import retry_lock,code

HERE=Path(__file__).resolve().parent
RUNTIME=Path('/opt/genius-fast77/failover_runtime81.py')
RUNTIME_HASH='3f0af40ce5772c3b440cd5d1102c16e09a287190746d73f074c287a7609e305f'
V2=Path('/root/GENIUS_R81_STRICT_V2')
PEER='10.253.247.3';SLOT=3;NEW_IP='10.253.246.9';NEW_NAME='Darwish mazoora'
IF='g-auto-v7';PORT=51826

def need(x,m):
    if not x:raise ValueError(m)
def emit(k,v):print('R81_V2_RESUME_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def wg(field):
    return old.cmd('wg','show',IF,field).stdout.strip()
def fields(raw,key):
    rs=[line.split() for line in raw.splitlines()]
    return [x[1:] for x in rs if len(x)>=2 and x[0]==key]
def handshake_age(key):
    a=fields(wg('latest-handshakes'),key)
    need(len(a)==1 and len(a[0])==1 and a[0][0].isdigit(),'NEW_HANDSHAKE_TELEMETRY')
    n=int(a[0][0]);return int(time.time())-n if n else None
def recent(age):return age is not None and 0<=age<=180
def endpoint(raw):
    if raw=='(none)':return None
    if raw.startswith('['):
        a,sep,p=raw[1:].partition(']:')
        need(bool(sep),'ENDPOINT_FORMAT')
    else:a,p=raw.rsplit(':',1)
    a=ipaddress.ip_address(a);need(p.isdigit() and 1<=int(p)<=65535 and not a.is_unspecified,'ENDPOINT_FORMAT')
    return a,int(p)

def start_capture(addr,port,inbound):
    # BPF restricted to the exact last observed outer endpoint and WG port.
    binary=shutil.which('tcpdump')
    if not binary:return None
    q=['udp','and','src' if inbound else 'dst','host',str(addr),'and',
       'src' if inbound else 'dst','port',str(port),'and',
       'dst' if inbound else 'src','port',str(PORT)]
    return subprocess.Popen([binary,'-i','any','-nn','-q','-l','-s','80','-c','100',*q],
          stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env={**os.environ,'LC_ALL':'C'})

def end_capture(p):
    if p is None:return {'available':False,'packets':None}
    if p.poll() is None:p.send_signal(signal.SIGINT)
    try:out,err=p.communicate(timeout=5)
    except subprocess.TimeoutExpired:p.kill();out,err=p.communicate()
    available='listening on' in err or p.returncode==0
    lengths=[int(m.group(1)) for line in out.splitlines() if (m:=re.search(r'UDP, length (\d+)',line))]
    # Never expose captured addresses or payload; lengths alone are not
    # cryptographic proof of valid handshake messages.
    return {'available':available,'packets':len(lengths) if available else None,
            'udp_length_148':lengths.count(148),'udp_length_92':lengths.count(92)}

def darwish():
    with sqlite3.connect('file:/opt/genius-auto-vpn-r8/peers.sqlite3?mode=ro',uri=True,timeout=5) as c:
        rows=c.execute('SELECT name,ip,public_key FROM reservations WHERE ip=?',(NEW_IP,)).fetchall()
    need(len(rows)==1 and rows[0][0].casefold()==NEW_NAME.casefold(),'NEW_ROUTER_BINDING')
    name,ip,key=rows[0]
    a=fields(wg('allowed-ips'),key);ep=fields(wg('endpoints'),key)
    rr=json.loads(old.cmd('ip','-j','-4','route','show','table','all','exact',ip+'/32').stdout)
    route_ok=len(rr)==1 and rr[0].get('dev')==IF and rr[0].get('dst') in (ip,ip+'/32') and rr[0].get('table','main') in ('main',254)
    need(a==[[ip+'/32']] and route_ok and wg('listen-port')==str(PORT),'SERVER_PEER_REVIEW')
    before=handshake_age(key)
    e=endpoint(ep[0][0]) if len(ep)==1 and len(ep[0])==1 else None
    others=0
    for line in wg('latest-handshakes').splitlines():
        f=line.split()
        if len(f)==2 and f[0]!=key and f[1].isdigit() and int(f[1])>0 and recent(int(time.time())-int(f[1])):others+=1
    emit('DARWISH_BASELINE',{'name':name,'ip':ip,'server_peer_exact':True,'other_recent_handshakes':others,'handshake_age_seconds':before,'last_endpoint_present':bool(e)})
    if recent(before):emit('DARWISH_RESULT',{'result':'HANDSHAKE_RECENT','age_seconds':before});return True
    # The existing peer remains unchanged. Sending bounded management
    # traffic gives WireGuard a chance to negotiate again with the learned
    # endpoint. No new key, address, firewall exception, or guessed peer.
    caps=[];outer_dev=None;probe=False
    try:
        if e:
            addr,port=e
            route=json.loads(old.cmd('ip','-j','-'+str(addr.version),'route','get',str(addr),check=False).stdout or '[]')
            outer_dev=route[0].get('dev') if route else None
            need(outer_dev and outer_dev!=IF,'OUTER_ENDPOINT_ROUTE_REVIEW')
            for inbound in (True,False):caps.append(start_capture(addr,port,inbound))
            time.sleep(1)
        probe=old.cmd('ping','-I',IF,'-c','12','-i','1','-W','1',ip,timeout=20,check=False).returncode==0
        time.sleep(6)
    finally:
        stats=[end_capture(p) for p in caps]
    after=handshake_age(key);incoming,outgoing=stats if len(stats)==2 else ({'available':False},{'available':False})
    result='HANDSHAKE_RECOVERED' if recent(after) else ('NO_KNOWN_ENDPOINT' if not e else
      'UDP_REPLY_SEEN_HANDSHAKE_NOT_CONFIRMED' if (incoming.get('packets') or 0)>0 else
      'NO_REPLY_AT_LAST_ENDPOINT' if incoming.get('available') and (outgoing.get('packets') or 0)>0 else 'HANDSHAKE_STILL_STALE')
    emit('DARWISH_RESULT',{'result':result,'handshake_age_seconds':after,'tunnel_ping_reply':probe,
           'outer_route_interface':outer_dev,'inbound':incoming,'outbound':outgoing})
    return recent(after)

class BatchYield(Exception):pass
class Batch(wd.Withdraw):
    def __init__(self,*a,**kw):
        super().__init__(*a,**kw);self.stop_at=time.monotonic()+55
    def guarded(self):
        super().guarded()
        if self.removed>=24 or time.monotonic()>=self.stop_at:raise BatchYield()

def check_paused():
    need(not os.path.lexists(fo.MARKER) and not os.path.lexists(fo.CANARY),'STRICT_NOT_PAUSED')
    need(old.read(V2/'failed-marker')[0].strip()==b'R81_STRICT_FAILOVER_V2','PAUSED_V2_PROOF')
    need(old.sha(old.read(RUNTIME)[0])==RUNTIME_HASH and old.sha((HERE/RUNTIME.name).read_bytes())==RUNTIME_HASH,'RUNTIME_DRIFT')
def rem():
    r=wd.remaining()
    need(all(x['peer']==PEER and x['phase'] in ('PREPARE','WITHDRAW') for x in r),'UNEXPECTED_OVERLAY')
    return r
def batch():
    check_paused()
    sys.path[:0]=['/opt/genius-l2tp-r70','/opt/genius-fast77']
    import fleet as f
    with retry_lock(f.lock,seconds=100):
        check_paused()
        d=f.load();f.ready_secrets(d);links=f.live_links(d)
        rows=[r for r in d['rows'] if r['slot']==SLOT and r['control']=='active' and r.get('api')]
        need(len(rows)==1,'BARQ49_BINDING')
        row=rows[0];a=row['api'];peer=f.peer(SLOT)
        need(peer==PEER and row['name']=='BARQ49','BARQ49_NAME_DRIFT')
        path=f.STATE/('route71-'+str(SLOT)+'.json')
        j=json.loads(f.read(path,16*1024*1024))
        need(j['binding']==[SLOT,row['name'],a['transport'],a['identity'],a['board']],'V6_IDENTITY')
        if not j.get('failover81'):return {'result':'ALREADY_CLEAR','removed':0}
        need(peer in links,'V6_LINK')
        u,pw=f.decrypt(row)
        with f.api_socket(row,a['port'],links[peer]) as s:
            login(s,u,pw,(a['identity'],a['board']),6)
            w=Batch(j,lambda:f.atomic(path,json.dumps(j,separators=(',',':'),sort_keys=True)),lambda a:exchange(s,a))
            try:return w.run()
            except BatchYield:return {'result':'BATCH_CHECKPOINT','removed':w.removed}
            except Exception as e:return {'result':'REVIEW','reason':code(e),'removed':w.removed}

def count(r):return sum(x['remaining'] for x in r)
def base_ok(ds,after):
    return set(ds)=={6,7} and all(d.get('status')=='SYNCED' and d.get('port_policy_enabled') is True and
         d.get('ready')==d.get('synced')==d.get('port_synced') and d.get('ready',0)>=(2 if v==6 else 7) and
         d.get('review')==d.get('port_review')==d.get('waiting')==0 and d.get('updated',0)>=after-5 for v,d in ds.items())

def recover():
    check_paused();r=rem();emit('BEFORE',r);end=time.monotonic()+840;stalls=0
    while r and time.monotonic()<end:
        before=count(r)
        try:out=batch()
        except Exception as e:out={'result':'REVIEW','reason':code(e),'removed':0}
        r=rem();now=count(r)
        emit('BATCH',dict(out,remaining=now,pending=any(x['pending'] for x in r)))
        stalls=0 if now<before else stalls+1
        if not r:break
        # Retry only interrupted/busy operations; shape drift needs review.
        if out.get('result')=='REVIEW' and out.get('reason') not in ('TimeoutError','ConnectionError','ConnectionResetError','BrokenPipeError','OSError','CONTROLLER_BUSY','API_TIMEOUT','API_CLOSED','V6_LINK','WITHDRAW_BUDGET_YIELD','BlockingIOError'):break
        if stalls>=3:break
        time.sleep(5)
    after=time.time();ds=old.status();deadline=time.monotonic()+240
    while not r and not base_ok(ds,after) and time.monotonic()<deadline:
        time.sleep(5);ds=old.status();r=rem()
    ok=not r and base_ok(ds,after)
    emit('REMAINING',r);emit('ORIGINAL_ROUTING',old.safe_summary(ds))
    return ok

def main():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    try:connected=darwish()
    except Exception as e:emit('DARWISH_REVIEW',code(e));connected=False
    ok=recover()
    print('STRICT_ACTIVATION=NO; VPN_PEER_EDITS=0; GENERAL_FASTTRACK_EDITS=0; VPS_FIREWALL_WRITES=0; SERVICE_RESTARTS=0',flush=True)
    print('RESULT=R81_V2_RESUME_ORIGINAL_ROUTING_PASS' if ok else 'RESULT=R81_V2_RESUME_RECOVERY_REVIEW',flush=True)
    emit('DARWISH_CONNECTED',connected)
    return 0 if ok else 1
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');a=p.parse_args()
    if not a.apply:sys.exit('APPLY_REQUIRED')
    os.umask(0o077)
    try:
        with os.fdopen(os.open('/run/genius-r81-strict-v2.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600),'r+') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            sys.exit(main())
    except Exception as e:emit('REVIEW',code(e));sys.exit(1)
