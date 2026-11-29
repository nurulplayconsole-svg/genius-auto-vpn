#!/usr/bin/env python3
"""Resume strict failover after the verified V1 withdrawal, on this source fleet.

Only previously attested source files may be replaced. First qualify one
v7 router with existing FastTrack and one v6 router, then allow the fleet.
If qualification fails, remove opt-in and wait for journaled withdrawal.
No service restart, no general FastTrack edit, no new tunnel credentials.
"""
import argparse, fcntl, json, os, re, signal, stat, sys, time
from pathlib import Path
import source_failover_activate81 as v1
import source_port_activate81 as old
import failover_runtime81 as fo

BACK=Path('/root/GENIUS_R81_STRICT_V2')
PAUSED=Path('/root/GENIUS_R81_STRICT_ORDER_REPAIR/failover-enabled.paused')
LOCK=Path('/run/genius-r81-strict-v2.lock')
PILOTS={'10.253.246.6','10.253.247.3'}
V1_HASH={
 'failover_runtime81.py':'977427743449f371a03222ad89345afe1a2bd4877f8ecd635f9c289f0bcc394d',
 'failover_strict81.py':'96bb786b54cb0a1e79201dd2c3f21b6109a9a583928f2fd2ec6d1f3f7707bc6d',
 'failover_lease_guard81.py':'1661f795ca631f56d1ed32196d0b72b760731e8589c4b43457190c1daa95eb9f',
 'failover_production_plan81.py':'2faa7b44ab71e0dca9e8abdefad2f142fc8229d63907f08a2b3ce9c8f2cc6854',
}
need=v1.need
edit=v1.edit
emit=v1.emit
sha=v1.sha

def upgrade_source(path,s):
    if path==v1.V7/'fleet_transport.py':
        return edit(s,"""            if w and w[0].endswith('/print'):
                import failover_runtime81 as fo
                return fo.wide_exchange(s,w,time.monotonic()+30,api)
            return exchange(s,w,time.monotonic()+15)""",
            """            import failover_runtime81 as fo
            return fo.wide_exchange(s,w,time.monotonic()+30,api)""")
    s=edit(s,'        self._fo.verify()\n','        self._fo.verify(cleanup=not fo.enabled())\n')
    if path==v1.V7/'production_router.py':
        a="        if self.j['state']=='OWNED':\n            result=self.sync(p,server,())"
        s=edit(s,a,"""        if self.j.get('failover81'):
            self._fo=fo.Runtime(self.j,self.save,self.call,self.guard)
            self._fo.withdraw()
        if self.j['state']=='OWNED':
            result=self.sync(p,server,())""")
    if path==v1.V6/'route71.py':
        # Same bounded full-response decoder for exact strict overlay calls.
        s=edit(s,"        need(fo.is_read(self.j,w) or fo.permit(self.j,w),'FAILOVER_NONJOURNALED_WRITE')\n        return bounded(self.c.s,w)\n",
               "        need(fo.is_read(self.j,w) or fo.permit(self.j,w),'FAILOVER_NONJOURNALED_WRITE')\n        return fo.wide_exchange(self.c.s,w,time.monotonic()+30,wire)\n")
    return s

def journals():
    out={}
    for v,paths in ((7,sorted(old.DIRS[7].glob('*/r49-stage.json'))),(6,sorted(old.DIRS[6].glob('route71-*.json')))):
        for p in paths:
            j=old.getjson(p,root=False)
            strict=j.get('failover81') or {}
            port=j.get('port81') or {}
            if not strict and port.get('phase')!='ACTIVE':continue
            peer=j.get('ip') if v==7 else '10.253.247.'+str(j['binding'][0])
            need(peer not in out,'DUPLICATE_PEER')
            report=j.get('failover81_report') or {}
            out[peer]={'version':v,'phase':strict.get('phase','NONE'),'status':report.get('status','PENDING'),
              'reason':report.get('reason',''),'updated':report.get('updated',0),
              'pending':bool(strict.get('pending') or strict.get('flush_pending')),
              'local':strict.get('local_heartbeat_absence'),'fasttrack':strict.get('fasttrack_exclusion'),
              'port_active':port.get('phase')=='ACTIVE' and not port.get('pending'),
              'resources':sum(bool(a.get('id')) for a in strict.get('items',[]))}
    return out

def base_ready(ds,counts,after=0):
    return all(d.get('status')=='SYNCED' and d.get('port_policy_enabled') is True
      and d.get('ready')==d.get('synced')==d.get('port_synced')==counts[v]
      and d.get('review')==d.get('port_review')==d.get('waiting')==0
      and max(after,time.time()-(300 if v==7 else 900))<=d.get('updated',0)<=time.time()+5
      for v,d in ds.items()) and set(ds)==set(counts)

def passed(r,start):
    return (r.get('phase')=='ACTIVE' and r.get('status')=='ACTIVE'
      and r.get('local')==r.get('fasttrack')=='PASS' and r.get('port_active')
      and not r.get('pending') and r.get('updated',0)>=start and r.get('resources',0)>0)

def wait_stage(peers,counts,start,seconds):
    end=time.monotonic()+seconds;last=None
    # Do not fail on one transient API timeout. Require final proof.
    while time.monotonic()<end:
        rows=journals()
        current={p:{k:v for k,v in rows.get(p,{}).items() if k not in ('updated',)} for p in sorted(peers)}
        if current!=last:emit('V2_PROGRESS',current);last=current
        if peers<=rows.keys() and all(passed(rows[p],start) for p in peers) and base_ready(old.status(),counts):
            return True
        time.sleep(5)
    return False

def pause_and_wait(counts):
    if fo.MARKER.exists():
        need(old.read(fo.MARKER)[0]==b'R81_STRICT_FAILOVER_V2\n','V2_MARKER_DRIFT')
        os.replace(fo.MARKER,BACK/'failed-marker')
    fo.CANARY.unlink(missing_ok=True)
    emit('V2_ACTIVATION_PAUSED',True)
    started=int(time.time());end=time.monotonic()+900;last=None
    while time.monotonic()<end:
        rows=journals();remain={p:r for p,r in rows.items() if r['phase']!='NONE'}
        current={p:(r['phase'],r['resources'],r['pending']) for p,r in remain.items()}
        if current!=last:emit('V2_WITHDRAW_PROGRESS',current);last=current
        if not remain and base_ready(old.status(),counts,started):
            emit('V2_ORIGINAL_ROUTING',old.safe_summary(old.status()))
            print('RESULT=R81_STRICT_V2_REVIEW_WITHDRAWN_ORIGINAL_ROUTING_PASS',flush=True)
            return
        time.sleep(5)
    emit('V2_WITHDRAW_REMAINING',remain)
    emit('V2_ORIGINAL_ROUTING',old.safe_summary(old.status()))
    print('RESULT=R81_STRICT_V2_WITHDRAW_PENDING_REVIEW',flush=True)

def install():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(not BACK.exists() and not os.path.lexists(fo.MARKER) and not os.path.lexists(fo.CANARY),'V2_INSTALL_STATE')
    need(old.read(PAUSED)[0].strip()==b'R81_STRICT_FAILOVER_V1','V1_PAUSE_PROOF')
    need(old.active('genius-r81-health.service') and old.active(old.V7) and old.active(old.TIMER),'REQUIRED_SERVICE_NOT_ACTIVE')
    # Current live fleet count is deliberately derived rather than relying
    # on the old six-router constants from the first release.
    rows=journals();counts={v:sum(r['version']==v for r in rows.values()) for v in (6,7)}
    need(counts=={6:2,7:7} and PILOTS<=rows.keys() and all(r['phase']=='NONE' and r['port_active'] for r in rows.values()),'V1_CLEAN_FLEET_REQUIRED')
    need(base_ready(old.status(),counts),'BASE_ROUTING_NOT_READY')
    originals={};new={}
    meta=old.getjson(v1.BACK/'manifest.json')
    for path,patch in v1.PATCHES.items():
        rec=meta[str(path)]
        name=str(path).strip('/').replace('/','__')
        need(rec['backup']==name,'V1_BACKUP_NAME')
        baseline=old.read(v1.BACK/name)[0]
        need(sha(baseline)==rec['sha256'],'V1_BACKUP_HASH')
        b,st=old.read(path)
        need(b==patch(baseline.decode()).encode(),'V1_SOURCE_DRIFT_'+path.name)
        originals[path]=(b,st);new[path]=upgrade_source(path,b.decode()).encode()
    for name in v1.MODULES:
        path=v1.FAST/name;b,st=old.read(path)
        need(sha(b)==V1_HASH[name],'V1_MODULE_DRIFT_'+name)
        c=(v1.HERE/name).read_bytes()
        if b!=c:originals[path]=(b,st);new[path]=c
    for p,b in new.items():compile(b,str(p),'exec')
    BACK.mkdir(mode=0o700)
    manifest={}
    for path,(b,st) in originals.items():
        name=str(path).strip('/').replace('/','__')
        old.atomic(BACK/name,b)
        manifest[str(path)]={'backup':name,'sha256':sha(b),'new_sha256':sha(new[path]),'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid}
    old.atomic(BACK/'manifest.json',json.dumps(manifest,sort_keys=True).encode())
    emit('V2_BACKUP',str(BACK))
    changed=[]
    try:
        # Strict module changes first, opt-in remains absent. Transport
        # and integration modules are loaded by subsequent normal workers.
        for path in sorted(new,key=lambda p:(p.parent!=v1.FAST,str(p))):
            b,st=originals[path]
            need(old.read(path)[0]==b,'V2_LIVE_SOURCE_CHANGED')
            old.atomic(path,new[path],stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
            changed.append(path)
            need(old.read(path)[0]==new[path],'V2_SOURCE_READBACK')
        old.cmd('runuser','-u','geniusautovpn5','--',sys.executable,'-B','-c',
                "import sys;sys.path.insert(0,'/opt/genius-fast77');import failover_runtime81;assert hasattr(failover_runtime81,'canary_allows')")
        old.atomic(fo.CANARY,json.dumps(sorted(PILOTS)).encode(),0o644)
    except BaseException:
        for path in reversed(changed):
            b,st=originals[path];old.atomic(path,b,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
        fo.CANARY.unlink(missing_ok=True)
        raise
    try:
        start=int(time.time())
        old.atomic(fo.MARKER,b'R81_STRICT_FAILOVER_V2\n',0o644)
        need(wait_stage(PILOTS,counts,start,950),'PILOT_ACTIVATION_REVIEW')
        emit('V2_PILOTS','PASS')
        fo.CANARY.unlink()
        need(wait_stage(set(rows),counts,start,950),'FLEET_ACTIVATION_REVIEW')
        final=journals()
        need(set(final)==set(rows) and all(passed(r,start) for r in final.values()),'FLEET_FINAL_READBACK')
        emit('V2_FLEET',final);emit('V2_BASE_ROUTING',old.safe_summary(old.status()))
        print('RESULT=R81_STRICT_V2_ALL_NINE_ACTIVE_READBACK_PASS',flush=True)
    except BaseException as e:
        emit('V2_REVIEW',str(e) if re.fullmatch('[A-Z0-9_]{1,100}',str(e)) else type(e).__name__)
        pause_and_wait(counts)
        raise

def main():
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');a=p.parse_args()
    if not a.apply:print('R81_STRICT_V2_APPLY_REQUIRED');return
    os.umask(0o077)
    with os.fdopen(os.open(LOCK,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600),'r+') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install()

if __name__=='__main__':
    def stop(*_):raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,stop)
    try:main()
    except BaseException as e:
        emit('V2_EXIT_REVIEW',str(e) if re.fullmatch('[A-Za-z0-9_]{1,100}',str(e)) else type(e).__name__)
        sys.exit(1)
