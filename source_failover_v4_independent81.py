#!/usr/bin/env python3
"""Resume R81 strict reconciliation independently after the verified V3 rollback.

No new pilot tests: V3 already qualified both RouterOS versions. Existing
normal controllers own all router writes. A slow/offline router never causes
a global withdrawal of proven protections. Report partial state honestly.
"""
import argparse,fcntl,json,os,re,stat,sys,time
from pathlib import Path
import failover_runtime81 as fo
import source_port_activate81 as old
import source_failover_withdraw81 as wd
import source_failover_v3_online81 as v3
import source_failover_relaunch81 as v2

HERE=Path(__file__).resolve().parent
BACK=Path('/root/GENIUS_R81_STRICT_V4')
RUNTIME=Path('/opt/genius-fast77/failover_runtime81.py')
OLD='3f0af40ce5772c3b440cd5d1102c16e09a287190746d73f074c287a7609e305f'
NEW='12c99e6fec17cf655369cbe74ec2738d29aa21f4c257f95286a8ab86eb5467ba'
def need(ok,why):
    if not ok:raise ValueError(why)
def emit(k,v):print('R81_STRICT_V4_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def approved_base():
    need(not wd.remaining(),'PREVIOUS_OVERLAY_REMAINING')
    for _ in range(8):
        try:return v3.snapshot()
        except (OSError,ValueError,old.Review):time.sleep(5)
    raise ValueError('BASE_READBACK_REQUIRED')
def preflight_common():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(old.read(v3.BACK/'failed-marker')[0]==v3.MARK_BYTES,'V3_ROLLBACK_PROOF')
    need(not os.path.lexists(fo.CANARY),'CANARY_PRESENT')
    for n,digest in v3.HASHES.items():
        if n=='failover_runtime81.py':continue
        need(old.sha(old.read(v3.FAST/n)[0])==digest,'DEPENDENCY_DRIFT')
    for path,m in old.getjson(v3.V2/'manifest.json').items():
        if path==str(RUNTIME):continue
        need(old.sha(old.read(Path(path))[0])==m['new_sha256'],'CONTROLLER_DRIFT')
    need(old.active('genius-r81-health.service') and old.active(old.V7) and old.active(old.TIMER),'REQUIRED_SERVICE_NOT_ACTIVE')
def activate():
    preflight_common()
    candidate=(HERE/RUNTIME.name).read_bytes()
    need(old.sha(candidate)==NEW,'CANDIDATE_HASH')
    compile(candidate,str(RUNTIME),'exec')
    current,st=old.read(RUNTIME)
    if BACK.exists():
        manifest=old.getjson(BACK/'manifest.json')
        need(manifest['old']==OLD and manifest['new']==NEW and old.sha(old.read(BACK/RUNTIME.name)[0])==OLD,'BACKUP_DRIFT')
        need(old.sha(current)==NEW and old.read(fo.MARKER)[0]==v3.MARK_BYTES,'V4_RESUME_REVIEW')
        return int(manifest['start'])
    need(not os.path.lexists(fo.MARKER) and old.sha(current)==OLD,'PREACTIVATION_STATE')
    ready,waiting,_,base=approved_base()
    emit('BASE',old.safe_summary(base));emit('READY',sorted(ready))
    emit('WAITING',sorted(waiting))
    start=int(time.time())
    BACK.mkdir(mode=0o700);old.atomic(BACK/RUNTIME.name,current)
    record={'old':OLD,'new':NEW,'start':start,'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid}
    old.atomic(BACK/'manifest.json',json.dumps(record,sort_keys=True).encode())
    need(old.read(RUNTIME)[0]==current,'LIVE_FILE_DRIFT')
    old.atomic(RUNTIME,candidate,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
    need(old.read(RUNTIME)[0]==candidate,'RUNTIME_READBACK')
    # The durable opt-in is read by normal future workers. No manual writes
    # to router rules, no service restart, no general FastTrack change.
    old.atomic(fo.MARKER,v3.MARK_BYTES,0o644)
    emit('ACTIVATION','NORMAL_CONTROLLERS_ENABLED_INDEPENDENTLY')
    return start
def read_reports(start):
    names=v3.names();rows=v2.journals();out={}
    traps={}
    for p in wd.all_journals():
        j=old.getjson(p,root=False);f=j.get('failover81') or {}
        peer=j.get('ip') or '10.253.247.'+str(j['binding'][0])
        t=f.get('last_api_trap') or {}
        if t and re.fullmatch('/[a-z0-9/-]{1,120}',t.get('command','')) and t.get('kind') in ('ITEM_ABSENT','PERMISSION','ARGUMENT','BUSY','OTHER'):
            traps[peer]={'command':t['command'],'kind':t['kind'],'updated':t.get('updated')}
    for peer,r in sorted(rows.items()):
        out[peer]={'name':names.get(peer,peer),'version':r['version'],'phase':r['phase'],
                   'status':r['status'],'reason':r['reason'],'resources':r['resources'],
                   'pending':r['pending'],'verified':v2.passed(r,start)}
        if peer in traps and not out[peer]['verified']:out[peer]['last_api_trap']=traps[peer]
    return out
def watch(start,seconds):
    end=time.monotonic()+seconds;last=None;stable=0
    while True:
        need(old.read(fo.MARKER)[0]==v3.MARK_BYTES,'ACTIVATION_MARKER_CHANGED')
        info=read_reports(start)
        if info!=last:emit('PEERS',info);last=info
        try:
            ready,waiting,rows,base=v3.snapshot()
            if all(v2.passed(rows[p],start) for p in ready):
                stable+=1
                if stable>=2:
                    emit('BASE',old.safe_summary(base));emit('CONNECTED_ACTIVE',sorted(ready))
                    deferred=sorted(set(rows)-ready)
                    emit('DEFERRED_OFFLINE',deferred)
                    print('RESULT=R81_STRICT_V4_CONNECTED_ACTIVE_OFFLINE_PENDING' if deferred or waiting or any(d['waiting'] for d in base.values()) else 'RESULT=R81_STRICT_V4_ALL_MANAGED_ACTIVE_READBACK_PASS',flush=True)
                    return
            else:stable=0
        except (OSError,ValueError,old.Review):stable=0
        if time.monotonic()>=end:break
        time.sleep(5)
    emit('LAST_BASE',old.safe_summary(old.status()))
    emit('ACTIVE_PROVEN',sorted(p for p,x in info.items() if x['verified']))
    emit('NOT_YET_PROVEN',sorted(p for p,x in info.items() if not x['verified']))
    # A monitoring deadline is not a reason to remove a verified protection.
    # Normal workers continue journaled reconciliation after this process exits.
    print('RESULT=R81_STRICT_V4_BACKGROUND_RECONCILING_NOT_FULLY_VERIFIED',flush=True)

def main():
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');p.add_argument('--wait',type=int,default=900)
    a=p.parse_args();need(a.apply and 0<=a.wait<=1800,'MODE')
    os.umask(0o077)
    with os.fdopen(os.open('/run/genius-r81-strict-v2.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600),'r+') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);start=activate();watch(start,a.wait)
    print('VPN_SERVICE_RESTARTS=0; GENERAL_FASTTRACK_EDITS=0; VPS_FIREWALL_WRITES=0; FUTURE_ENROLLMENT=CONTROLLER_ENABLED',flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:emit('REVIEW',v3.reason(e));sys.exit(1)
