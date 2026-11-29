#!/usr/bin/env python3
"""Requalify strict policy using already-installed V2 repaired runtime.

The current ready cohort, not the old fixed fleet count, is the activation
barrier. A router waiting for VPN is explicitly reported as unverified.
Preserve the normal enrollment controller for future ready peers. No code
replacement, no tunnel/host firewall edits and no service restart.
"""
import argparse,fcntl,json,os,re,signal,sqlite3,sys,time
from pathlib import Path
import failover_runtime81 as fo
import source_port_activate81 as old
import source_failover_relaunch81 as v2
import source_failover_withdraw81 as wd

HERE=Path(__file__).resolve().parent
FAST=Path('/opt/genius-fast77')
V2=Path('/root/GENIUS_R81_STRICT_V2')
BACK=Path('/root/GENIUS_R81_STRICT_V3_ONLINE')
PUBLIC=Path('/var/lib/genius-auto-vpn-r56/status.json')
BINDINGS=Path('/run/genius-r55/port-bindings.json')
RUNTIME_HASH='3f0af40ce5772c3b440cd5d1102c16e09a287190746d73f074c287a7609e305f'
MARK_BYTES=b'R81_STRICT_FAILOVER_V2\n' # Installed runtime's exact opt-in schema
HASHES={'failover_runtime81.py':RUNTIME_HASH,
        'failover_strict81.py':'b97f1d9c6d94d33da1cf61a4b681f1f8b6d2d4a87f34a2ee4cf2f18bdfa2725d',
        'failover_lease_guard81.py':'1661f795ca631f56d1ed32196d0b72b760731e8589c4b43457190c1daa95eb9f',
        'failover_production_plan81.py':'2faa7b44ab71e0dca9e8abdefad2f142fc8229d63907f08a2b3ce9c8f2cc6854'}
def need(x,m):
    if not x:raise ValueError(m)
def emit(k,v):print('R81_STRICT_V3_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def reason(e):
    return str(e) if re.fullmatch('[A-Z0-9_]{1,100}',str(e)) else type(e).__name__

def names():
    with sqlite3.connect('file:/opt/genius-auto-vpn-r8/peers.sqlite3?mode=ro',uri=True,timeout=5) as c:
        return {ip:name for name,ip in c.execute('SELECT name,ip FROM reservations')}
def base_report(ds,public,bindings,now):
    need(set(ds)=={6,7},'BASE_STATUS_UNAVAILABLE')
    for v,d in ds.items():
        need(d.get('status')=='SYNCED' and d.get('port_policy_enabled') is True
            and type(d.get('ready')) is int and d['ready']>0
            and d['ready']==d.get('synced')==d.get('port_synced')
            and d.get('review')==d.get('port_review')==0
            and type(d.get('waiting')) is int and d['waiting']>=0
            and now-(300 if v==7 else 900)<=d.get('updated',0)<=now+5,'BASE_ROUTING_REVIEW')
    need(ds[6].get('lease_until',0)>now+5,'V6_LEASE_STALE')
    need(public.get('summary',{}).get('updated')==ds[7]['updated'],'BASE_REPORT_RACE')
    peers=public.get('peers',[])
    need(isinstance(peers,list) and all(not r.get('paused') for r in peers),'BASE_PAUSE_OR_REVIEW')
    ready7={r['ip'] for r in peers if r.get('ready') is True and r.get('status')=='SYNCED'}
    wait7={r['ip'] for r in peers if r.get('status')=='WAITING' and r.get('ready') is False}
    need(len(ready7)==ds[7]['ready'] and len(wait7)==ds[7]['waiting'] and len(peers)==len(ready7|wait7),'V7_READY_SET_MISMATCH')
    need(set(bindings)==ready7 and all(bindings[r['ip']]==r['binding'] for r in peers if r['ip'] in ready7),'V7_PORT_BINDING_MISMATCH')
    rows=ds[6].get('rows',[])
    ready6={r['ip'] for r in rows if r.get('status')=='SYNCED' and r.get('port_ready') is True}
    need(len(ready6)==ds[6]['ready'],'V6_READY_SET_MISMATCH')
    need(not ready6&ready7,'BASE_IP_DUPLICATE')
    need(len(ready6)>=1 and len(ready7)>=1,'DUAL_VERSION_READY_REQUIRED')
    return ready6|ready7,wait7

def snapshot():
    ds=old.status()
    ready,waiting=base_report(ds,old.getjson(PUBLIC),old.getjson(BINDINGS),time.time())
    rows=v2.journals()
    need(ready<=rows.keys() and all(rows[p]['port_active'] for p in ready),'PORT_JOURNALS_NOT_READY')
    # v6 waiting may have no valid live binding; keep separately visible
    # in the base summary, never infer that it has been activated.
    return ready,waiting,rows,ds

def preflight():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(not BACK.exists() and not os.path.lexists(fo.MARKER) and not os.path.lexists(fo.CANARY),'V3_STATE')
    need(old.read(V2/'failed-marker')[0]==MARK_BYTES and not wd.remaining(),'V2_WITHDRAW_REQUIRED')
    for n,digest in HASHES.items():
        need(old.sha(old.read(FAST/n)[0])==digest and old.sha((HERE/n).read_bytes())==digest,'RUNTIME_DRIFT_'+n)
    manifest=old.getjson(V2/'manifest.json')
    for p,m in manifest.items():
        if p==str(FAST/'failover_runtime81.py'):continue
        need(old.sha(old.read(Path(p))[0])==m['new_sha256'],'CONTROLLER_DRIFT')
    need(old.active('genius-r81-health.service') and old.active(old.V7) and old.active(old.TIMER),'REQUIRED_SERVICE_NOT_ACTIVE')
    for _ in range(9):
        try:return snapshot()
        except (ValueError,OSError,old.Review):time.sleep(5)
    raise ValueError('READY_BASE_SNAPSHOT_REVIEW')

def pilot_selection(ready):
    v7=sorted(p for p in ready if p.startswith('10.253.246.'))
    v6=sorted(p for p in ready if p.startswith('10.253.247.'))
    need(v7 and v6,'DUAL_VERSION_READY_REQUIRED')
    # Prefer the previously staged FastTrack peer; select another known
    # FastTrack router if that peer is currently offline.
    a=next((p for p in ('10.253.246.6','10.253.246.2','10.253.246.3') if p in v7),v7[0])
    b='10.253.247.3' if '10.253.247.3' in v6 else v6[0]
    return {a,b}
def active(rows,p,start):
    return p in rows and v2.passed(rows[p],start)

def stage_wait(cohort,start,seconds,dynamic=False):
    end=time.monotonic()+seconds;last=None;stable=0
    while time.monotonic()<end:
        rows=v2.journals()
        current={p:(rows.get(p,{}).get('phase'),rows.get(p,{}).get('status'),
                    rows.get(p,{}).get('reason'),rows.get(p,{}).get('resources'),
                    rows.get(p,{}).get('pending')) for p in sorted(cohort)}
        if current!=last:emit('PROGRESS',current);last=current
        try:ready,waiting,rows,base=snapshot()
        except (ValueError,OSError,old.Review):
            stable=0;time.sleep(5);continue
        if dynamic:
            # Keep already attempted peers allowed if they disconnect; their
            # journal will resume on reconnection. Admit newly verified base
            # peers without ever blocking on an offline reservation.
            new=cohort|ready
            if new!=cohort:
                cohort=new;old.atomic(fo.CANARY,json.dumps(sorted(cohort)).encode(),0o644)
            required=ready
        else:
            required=cohort
        if required<=ready and all(active(rows,p,start) for p in required):
            stable+=1
            if stable>=2:return ready,waiting,rows,base
        else:stable=0
        time.sleep(5)
    raise ValueError('CONNECTED_ACTIVATION_REVIEW')

def pause():
    if fo.MARKER.exists():
        need(old.read(fo.MARKER)[0]==MARK_BYTES,'MARKER_DRIFT')
        os.replace(fo.MARKER,BACK/'failed-marker')
    fo.CANARY.unlink(missing_ok=True)
    emit('ACTIVATION_PAUSED',True)
    # Only the normal exact journal controller may remove its own rules.
    # Offline partial journals remain pending instead of falsely passing.
    end=time.monotonic()+900;last=None
    while time.monotonic()<end:
        left=wd.remaining()
        if left!=last:emit('WITHDRAW_PROGRESS',left);last=left
        if not left:
            try:
                ready,waiting,rows,base=snapshot()
                emit('ORIGINAL_ROUTING',old.safe_summary(base))
                print('RESULT=R81_STRICT_V3_REVIEW_ORIGINAL_ROUTING_RESTORED',flush=True)
                return
            except (ValueError,OSError,old.Review):pass
        time.sleep(5)
    emit('WITHDRAW_REMAINING',wd.remaining())
    print('RESULT=R81_STRICT_V3_WITHDRAW_PENDING_REVIEW',flush=True)

def main():
    ready,waiting,rows,base=preflight()
    nm=names();pilots=pilot_selection(ready)
    emit('BASE_READY',[{'ip':p,'name':nm.get(p,p)} for p in sorted(ready)])
    emit('WAITING',[{'ip':p,'name':nm.get(p,p)} for p in sorted(waiting)])
    emit('PILOTS',sorted(pilots))
    BACK.mkdir(mode=0o700)
    old.atomic(BACK/'baseline.json',json.dumps({'ready':sorted(ready),'waiting':sorted(waiting),'pilots':sorted(pilots)},sort_keys=True).encode())
    try:
        old.atomic(fo.CANARY,json.dumps(sorted(pilots)).encode(),0o644)
        start=int(time.time());old.atomic(fo.MARKER,MARK_BYTES,0o644)
        ready,waiting,rows,base=stage_wait(pilots,start,1200)
        emit('PILOT_PASS',sorted(pilots))
        old.atomic(fo.CANARY,json.dumps(sorted(ready|pilots)).encode(),0o644)
        ready,waiting,rows,base=stage_wait(ready|pilots,start,1200,dynamic=True)
        # Every currently ready base peer must hold fresh independent
        # witness, exact routing and selected FastTrack readback evidence.
        need(all(active(rows,p,start) for p in ready),'FINAL_ACTIVE_READBACK')
        fo.CANARY.unlink()
        emit('CONNECTED_ACTIVE',[{'ip':p,'name':nm.get(p,p),'version':rows[p]['version']} for p in sorted(ready)])
        deferred=[{'ip':p,'name':nm.get(p,p),'phase':rows.get(p,{}).get('phase','NONE')} for p in sorted(set(rows)-ready)]
        emit('DEFERRED_OFFLINE',deferred)
        emit('BASE_ROUTING',old.safe_summary(base))
        print('FUTURE_ENROLLMENT=CONTROLLER_ENABLED; NO_VPN_RESTART; NO_GLOBAL_FASTTRACK_EDIT',flush=True)
        print('RESULT=R81_STRICT_V3_CONNECTED_ACTIVE_OFFLINE_PENDING' if deferred or any(d['waiting'] for d in base.values()) else 'RESULT=R81_STRICT_V3_ALL_MANAGED_ACTIVE_READBACK_PASS',flush=True)
    except BaseException as e:
        emit('REVIEW',reason(e));pause();raise
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');a=p.parse_args()
    if not a.apply:sys.exit('APPLY_REQUIRED')
    os.umask(0o077)
    def stop(*_):raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,stop)
    try:
        with os.fdopen(os.open('/run/genius-r81-strict-v2.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600),'r+') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            main()
    except BaseException as e:emit('EXIT_REVIEW',reason(e));sys.exit(1)
