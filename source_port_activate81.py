#!/usr/bin/env python3
"""R81.25I current-source deployment. Only this routing project's code/units.

Hash-bound source adaptation, root-only backup, supervised opt-in, direct
readback. No VPN/PPP transport, network, other project's service or database
replacement. Withdrawal precedes any binary rollback: never erase journals.
"""
import argparse,contextlib,fcntl,hashlib,json,os,re,shutil,signal,stat,subprocess,sys,tempfile,time
from pathlib import Path

HERE=Path(__file__).resolve().parent
BASE=Path('/root/GENIUS_R8125I_SOURCE')
MARK=Path('/etc/genius-r81/port-policy-enabled')
V7='genius-auto-vpn-r55.service'
V6='genius-r71-route.service'
TIMER='genius-r71-route.timer'
FAST='genius-r77-fastpath.service'
COUNTS={7:4,6:2}
STATUS={7:Path('/var/lib/genius-auto-vpn-r55/status.json'),6:Path('/var/lib/genius-l2tp-r70/routing71.json')}
DIRS={7:Path('/var/lib/genius-auto-vpn-r18/r55-fleet'),6:Path('/var/lib/genius-l2tp-r70')}
BASELINES={
'opt/genius-auto-vpn-r55/fleet_transport.py':'659ac7b9599293e790fab728c9e9fc5ce8bac22a6188913c702211ae891106b1',
'opt/genius-auto-vpn-r55/production_daemon.py':'b3574d64e56fa41c0f7dc67072026ab8367be2f6da7a89e5f06bddff7555ce03',
'opt/genius-auto-vpn-r55/production_host.py':'e1eaa2d6f88eeeafd15b97b208ab0302c196fd46daecafa4f077789a6e01d9ae',
'opt/genius-auto-vpn-r55/production_router.py':'5750f744730876d5bccc645290d9c49e91d7321c6cb19c60933916427e6a6f99',
'opt/genius-auto-vpn-r55/production_worker.py':'12c3cab529114ef1465b1a9b666edd099a8eee689a4f85e80979d10ec901da39',
'opt/genius-auto-vpn-r55/stage_transport.py':'8e5cdce083617cd232011fbbbf809d016bf26f8db4448853bff46257743e6409',
'opt/genius-fast77/fast77.py':'ec1be9517e6a6da72ee1a16fd2d4d4a6636c3395a2681ec58f5dc893d80c2d22',
'opt/genius-fast77/controller77.py':'f1e82da80a5a85b25d1436e2de1c21675e5ec9e61aef6afa6acdd7f9f3c6a5bd',
'opt/genius-l2tp-r70/route71.py':'17674daeb9fadcc2c7b9ac29fe4504b0958ff34d127e0e10b6df7b2022881dc6',
'opt/genius-l2tp-r70/sync71.py':'ae38261063c84a801eae059188c24bf50d627a62fcec70a0c49412d4e5a46c2c'}
NEW=['opt/genius-fast77/'+name+'.py' for name in ('port_host81','port_runtime81','port_plan_live81',
    'r8125_port_policy','r8125_router_intent','r8125_port_gate','r8125_disabled_stage')]
OVERRIDES={'opt/genius-auto-vpn-r55/production_daemon.py':'production_daemon.py',
           'opt/genius-auto-vpn-r55/production_router.py':'production_router.py',
           'opt/genius-fast77/controller77.py':'controller77.py'}

class Review(RuntimeError):pass
def need(ok,why):
    if not ok:raise Review(why)
def emit(name,v='PASS'):print('R81_25I_'+name+'='+json.dumps(v,sort_keys=True),flush=True)
def sha(data):return hashlib.sha256(data).hexdigest()
def cmd(*a,timeout=30,check=True):
    p=subprocess.run(a,text=True,capture_output=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if check:need(p.returncode==0,'COMMAND_'+Path(a[0]).name.upper()+'_'+str(p.returncode))
    return p
def unit(action,name,timeout=120):cmd('systemctl',action,name,timeout=timeout)
def active(name):return cmd('systemctl','is-active','--quiet',name,check=False).returncode==0
def read(path,limit=16*1024*1024,root=True):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and (not root or s.st_uid==0) and not s.st_mode&0o022 and s.st_size<=limit,'UNSAFE_FILE')
        data=f.read(limit+1);need(len(data)<=limit,'FILE_LIMIT')
    return data,s
def getjson(path,root=True):return json.loads(read(path,root=root)[0])
def atomic(path,data,mode=0o600,uid=0,gid=0):
    fd,name=tempfile.mkstemp(prefix='.r8125-',dir=path.parent)
    try:
        os.fchmod(fd,mode);os.fchown(fd,uid,gid)
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(name,path)
        d=os.open(path.parent,os.O_DIRECTORY);os.fsync(d);os.close(d)
    finally:Path(name).unlink(missing_ok=True)
def save(d):atomic(BASE/'state.json',(json.dumps(d,sort_keys=True,indent=2)+'\n').encode())
def status():
    out={}
    for v,p in STATUS.items():
        try:d=getjson(p)
        except (OSError,ValueError,Review):d={}
        out[v]=d
    return out
def normal(v,d,after=0):
    n=COUNTS[v]
    return (d.get('status')=='SYNCED' and d.get('enrolled_managed' if v==7 else 'enrolled')==n and
            d.get('ready')==d.get('synced')==n and d.get('review')==d.get('waiting')==0 and
            d.get('paused',0)==d.get('retirement_requested',0)==0 and type(d.get('updated')) is int and
            max(after,time.time()-(180 if v==7 else 900))<=d['updated']<=time.time()+5 and
            (v!=6 or d.get('lease_until',0)>time.time()+5))
def safe_summary(ds):
    keys=('status','reason','updated','ready','synced','review','waiting','port_policy_enabled','port_synced','port_review','port_review_reasons')
    return {str(v):{k:d[k] for k in keys if k in d} for v,d in ds.items()}
def journals():
    paths={7:sorted(DIRS[7].glob('*/r49-stage.json')),6:sorted(DIRS[6].glob('route71-*.json'))}
    out={7:{'port':0,'active':0,'pending':0},6:{'port':0,'active':0,'pending':0}}
    for v,items in paths.items():
        for p in items:
            j=getjson(p,root=False);port=j.get('port81')
            if port is not None:
                out[v]['port']+=1
                if port.get('phase')=='ACTIVE' and port.get('pending') is None:out[v]['active']+=1
                if port.get('pending') is not None:out[v]['pending']+=1
    return out
def installed_host(v):
    # Read-only exact extension and lease proof through installed implementation.
    program=("import sys,json;sys.path.insert(0,'/opt/genius-fast77');import fast77 as f,port_host81 as p;v=int(sys.argv[1])\n"
             "with f.lock():\n"
             " rows=f.rows(v);base,ext=f.split(rows);own=f.ownership(v,ext,allow_detached=True);present=p.present(v,base)\n"
             " print(json.dumps({'present':present,'ready':len(p.coverage(v,p.elements(v,f))) if present else 0,"
             "'fast_attached':bool(own and f.exact(ext,own['expected']))}))")
    return json.loads(cmd(sys.executable,'-B','-c',program,str(v)).stdout)
def counters():
    out={}
    for v,table in ((7,'genius_auto_vpn_r8'),(6,'genius_l2tp_r70')):
        rows=json.loads(cmd('/usr/sbin/nft','-j','list','table','inet',table).stdout)['nftables'];counts={}
        for r in rows:
            x=r.get('rule',{});comment=x.get('comment','')
            if comment in ('R8125-PORT-NEW','R8125-PORT-OUT','R8125-PORT-BACK','R8125-PORT-NAT'):
                cs=[e['counter'].get('packets',0) for e in x.get('expr',[]) if isinstance(e.get('counter'),dict)]
                counts[comment]=sum(cs)
        out[v]=counts
    return out
def candidate():
    # Source-specific overrides are the exact merged live hashes, NOT clean
    # destination service controllers. Only expected paths are installed.
    result={}
    for rel in [*NEW,*BASELINES]:
        p=HERE/'source-r8125'/OVERRIDES[rel] if rel in OVERRIDES else HERE/'payload'/rel
        s=p.read_text().replace('__R81_WAN__','ens4').replace('__R81_PUBLIC_IPV4__','34.2.142.71')
        need('__R81_' not in s,'UNRENDERED_SOURCE_CANDIDATE')
        compile(s,rel,'exec')
        result[rel]=s.encode()
    return result
def unchanged_service():
    # These are already installed, exact project units, not another VPS app.
    for name,path in ((V7,'/opt/genius-auto-vpn-r55/production_daemon.py'),(V6,'/opt/genius-l2tp-r70/sync71.py'),(FAST,'/opt/genius-fast77/controller77.py')):
        fields=cmd('systemctl','show',name,'-p','ExecStart','-p','LoadState').stdout
        need('LoadState=loaded' in fields and path in fields,'UNIT_BINDING_DRIFT')
    need(active(V7) and active(FAST) and active(TIMER),'SOURCE_UNIT_NOT_ACTIVE')
def marker_parent(create=False):
    # Existing source releases did not create the clean-target R81 directory.
    # Do not treat its absence as firewall or routing drift, and do not create
    # it in preflight. A symlink or unsafe existing path is still refused.
    try:s=MARK.parent.lstat()
    except FileNotFoundError:
        ancestor=MARK.parent.parent.lstat()
        need(stat.S_ISDIR(ancestor.st_mode) and ancestor.st_uid==0 and not ancestor.st_mode&0o022,'MARKER_ANCESTOR')
        if not create:return False
        MARK.parent.mkdir(mode=0o700)
        s=MARK.parent.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'MARKER_PARENT')
    return True
def error_label(e):
    if isinstance(e,Review):return str(e)
    if isinstance(e,FileNotFoundError):
        # Only a fixed project path may be emitted; no per-router identifiers,
        # key material, credentials or arbitrary subprocess output.
        fixed={str(Path('/')/p) for p in (*BASELINES,*NEW)}
        fixed.update((str(MARK),str(MARK.parent),str(BASE),str(BASE/'state.json'),
                      '/var/lib/genius-auto-vpn-r18/r53-stage/r49-stage.json',
                      '/run/lock/genius-r8125i-deploy.lock',str(STATUS[7]),str(STATUS[6])))
        name=str(e.filename)
        return 'FileNotFoundError:'+name if name in fixed else 'FileNotFoundError:UNEXPECTED_PATH'
    return type(e).__name__
def baseline_preflight(files):
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(not os.path.lexists(BASE) and not os.path.lexists(MARK),'EXISTING_DEPLOYMENT_OR_MARKER')
    for rel,expected in BASELINES.items():
        raw,_=read(Path('/')/rel,2_000_000);need(sha(raw)==expected,'SOURCE_HASH_DRIFT_'+Path(rel).name.upper().replace('.','_'))
    for rel in NEW:need(not os.path.lexists(Path('/')/rel),'NEW_MODULE_COLLISION')
    for rel in files:
        p=(Path('/')/rel).parent;s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'SOURCE_PARENT_SCOPE')
    emit('MARKER_DIRECTORY_PREFLIGHT','PRESENT' if marker_parent() else 'CREATE_AT_ACTIVATION')
    unchanged_service()
    need(getjson(Path('/var/lib/genius-auto-vpn-r18/r53-stage/r49-stage.json'),root=False)['state']=='CLEAN','R53_RECOVERY_REQUIRED')
    need(all(normal(v,d) for v,d in status().items()),'EXISTING_ROUTING_NOT_SYNCED')
    j=journals();need(all(x['port']==0 for x in j.values()),'EXISTING_PORT_JOURNAL')
    # R77 was already proven on this source. Compare exact live fingerprint
    # to its existing authorized file without rebuilding a baseline.
    q=("import sys;sys.path.insert(0,'/opt/genius-fast77');import controller77 as c;"
       "c.topology();c.f.need(c.fingerprint(c.snapshot())==c.EXPECTED.read_text().strip(),'R77_BASELINE_DRIFT')")
    cmd(sys.executable,'-B','-c',q)
    emit('EXACT_SOURCE_HASHES',len(BASELINES));emit('ORIGINAL_ROUTING_READY',{'v7':4,'v6':2})
def backup(files):
    BASE.mkdir(mode=0o700);(BASE/'original').mkdir(mode=0o700)
    records={}
    for rel,data in files.items():
        if rel in BASELINES:
            original,s=read(Path('/')/rel,2_000_000)
            need(sha(original)==BASELINES[rel],'SOURCE_CHANGED_AFTER_PREFLIGHT')
            dest=BASE/'original'/rel;dest.parent.mkdir(parents=True,exist_ok=True)
            atomic(dest,original)
            records[rel]={'old':sha(original),'new':sha(data),'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid}
        else:records[rel]={'old':None,'new':sha(data),'mode':0o644,'uid':0,'gid':0}
    d={'schema':1,'phase':'BACKED_UP','files':records};save(d);emit('CODE_BACKUP',str(BASE));return d
def quiesce():
    unit('stop',TIMER)
    # Do not kill an in-flight v6 router write. Wait for the oneshot to finish.
    stop_at=time.monotonic()+880
    while True:
        state=cmd('systemctl','show',V6,'-p','ActiveState','--value').stdout.strip()
        if state in ('inactive','failed'):break
        need(time.monotonic()<stop_at,'V6_WORKER_BUSY')
        time.sleep(3)
    # No active v7 router worker plan should be terminated mid-API mutation.
    stop_at=time.monotonic()+830
    while Path('/run/genius-r55/plan.json').exists():
        need(time.monotonic()<stop_at,'V7_WORKER_BUSY');time.sleep(1)
    unit('stop',FAST);unit('stop',V7)
    need(not active(FAST) and not active(V7) and not active(TIMER),'SERVICE_QUIESCE')
def start_routing():
    unit('start',V7)
    unit('start',TIMER)
    cmd('systemctl','start','--no-block',V6)
def wait_state(after,port=False,timeout=1000,clean=False,disabled_candidate=False):
    end=time.monotonic()+timeout;last=0
    while time.monotonic()<end:
        ds=status();j=journals()
        allnormal=all(normal(v,d,after) for v,d in ds.items())
        if allnormal:
            if port:
                good=all(d.get('port_policy_enabled') is True and d.get('port_synced')==COUNTS[v] and d.get('port_review')==0 for v,d in ds.items())
                if good and all(j[v]['active']==COUNTS[v] and j[v]['pending']==0 for v in COUNTS):
                    try:hosts={v:installed_host(v) for v in COUNTS}
                    except (Review,ValueError,OSError):hosts={}
                    if len(hosts)==2 and all(h['present'] and h['ready']==COUNTS[v] and h['fast_attached'] for v,h in hosts.items()):
                        emit('LIVE_HOST_READBACK',hosts);emit('ROUTER_JOURNALS',j);return ds
            elif clean:
                if all(x['port']==0 for x in j.values()):
                    if all(not installed_host(v)['present'] for v in COUNTS):return ds
            elif not disabled_candidate or all(d.get('port_policy_enabled') is False for d in ds.values()):return ds
        if time.monotonic()-last>=30:
            emit('WAIT',{'status':safe_summary(ds),'journal_counts':j});last=time.monotonic()
        time.sleep(5)
    raise Review('LIVE_PORT_READBACK_TIMEOUT' if port else 'NORMAL_ROUTING_READBACK_TIMEOUT')
def modecheck(path,rec):
    raw,s=read(path,2_000_000);need(sha(raw) in (rec['old'],rec['new']),'ROLLBACK_UNKNOWN_CODE')
    return sha(raw)
def restore_code(d):
    need(not os.path.lexists(MARK),'PORT_MARKER_STILL_ENABLED')
    # Before deleting any old code, prove newer routing journals' full removal.
    need(all(x['port']==0 for x in journals().values()),'PORT_JOURNAL_REMAINS')
    quiesce()
    for rel,r in d['files'].items():
        p=Path('/')/rel
        if os.path.lexists(p):modecheck(p,r)
        elif r['old'] is not None:raise Review('ROLLBACK_MISSING_ORIGINAL')
    # Old consumers first; old fast77 last; new modules removed after.
    for rel,r in d['files'].items():
        if r['old'] is None:continue
        data,_=read(BASE/'original'/rel,2_000_000)
        need(sha(data)==r['old'],'BACKUP_DIGEST')
        atomic(Path('/')/rel,data,r['mode'],r['uid'],r['gid'])
    for rel,r in d['files'].items():
        if r['old'] is None:(Path('/')/rel).unlink(missing_ok=True)
    d['phase']='CODE_RESTORED';save(d)
    start=int(time.time());start_routing()
    wait_state(start,timeout=1000);unit('start',FAST)
    d['phase']='ROLLED_BACK';save(d)
    emit('ORIGINAL_CODE_AND_ROUTING_RESTORED')
def withdraw(d):
    # Marker removal is the only policy withdrawal command. Keep deployed
    # journal-capable engines until exact cleanup of every live resource.
    if os.path.lexists(MARK):
        data,_=read(MARK);need(data==b'R8125_PORT_POLICY_ENABLED\n','MARKER_DRIFT');MARK.unlink()
    emit('PORT_MARKER_REMOVED')
    d['phase']='WITHDRAWING';save(d)
    # Close only validated port extensions, without touching prefix gates.
    program="import sys;sys.path.insert(0,'/opt/genius-fast77');import fast77 as f,port_host81 as p;p.close(int(sys.argv[1]),f)"
    for v in COUNTS:
        try:cmd(sys.executable,'-B','-c',program,str(v))
        except Review:emit('HOST_WITHDRAWAL_RETRY_V'+str(v))
    unit('start',V7);unit('start',TIMER);unit('start',FAST)
    start=int(time.time());cmd('systemctl','start','--no-block',V6)
    wait_state(start,clean=True)
    emit('ALL_PORT_JOURNALS_AND_HOST_GATES_CLEAN')
    restore_code(d)
def apply():
    import render_payload
    render_payload.check_payload(HERE/'payload')
    files=candidate();baseline_preflight(files);d=backup(files)
    try:
        quiesce()
        d['phase']='INSTALLING';save(d)
        # Files dict insertion order: new imports exist before replacing old
        # library. Current non-routing services are not stopped or restarted.
        for rel,data in files.items():
            p=Path('/')/rel;r=d['files'][rel]
            if r['old']:need(sha(read(p,2_000_000)[0])==r['old'],'SOURCE_CHANGED_DURING_INSTALL')
            else:need(not os.path.lexists(p),'NEW_MODULE_COLLISION')
            atomic(p,data,r['mode'],r['uid'],r['gid'])
            need(sha(read(p,2_000_000)[0])==r['new'],'INSTALL_READBACK')
        d['phase']='INSTALLED_DISABLED';save(d);emit('CODE_INSTALL_DISABLED',len(files))
        start=int(time.time());start_routing();wait_state(start,disabled_candidate=True)
        unit('start',FAST);need(active(FAST),'FASTPATH_RESTART')
        emit('NEW_CODE_ORIGINAL_ROUTING')
        d['phase']='ACTIVATING';save(d)
        marker_parent(create=True)
        atomic(MARK,b'R8125_PORT_POLICY_ENABLED\n',0o644);start=int(time.time())
        cmd('systemctl','start','--no-block',V6)
        ds=wait_state(start,port=True,timeout=1500)
        d['phase']='ACTIVE';save(d);emit('LIVE_ROUTING',safe_summary(ds))
        try:emit('ACTUAL_PORT_PACKET_COUNTERS',counters())
        except Exception:emit('ACTUAL_PORT_PACKET_COUNTERS','READBACK_UNAVAILABLE')
        print('RESULT=R81_25I_ALL_SIX_PORT_POLICIES_ACTIVE_READBACK_PASS',flush=True)
    except BaseException as e:
        emit('APPLY_REVIEW',error_label(e))
        try:
            if d['phase']=='BACKED_UP':
                start=int(time.time());start_routing();wait_state(start);unit('start',FAST)
                d['phase']='ROLLED_BACK';save(d)
            elif d['phase'] in ('INSTALLING','INSTALLED_DISABLED'):restore_code(d)
            else:withdraw(d)
            print('RESULT=R81_25I_ACTIVATION_FAILED_ROLLED_BACK',flush=True)
        except BaseException as e2:
            emit('ROLLBACK_REVIEW',error_label(e2))
            print('RESULT=R81_25I_RECOVERY_REQUIRED_KEEP_JOURNAL_CAPABLE_CODE',flush=True)
        return 2
    return 0
def main():
    a=argparse.ArgumentParser();m=a.add_mutually_exclusive_group(required=True);m.add_argument('--apply',action='store_true');m.add_argument('--rollback',action='store_true');x=a.parse_args()
    need(os.geteuid()==0,'ROOT_REQUIRED');os.umask(0o077)
    with os.fdopen(os.open('/run/lock/genius-r8125i-deploy.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if x.apply:return apply()
        d=getjson(BASE/'state.json');need(d['schema']==1 and set(d['files'])==set(BASELINES)|set(NEW),'ROLLBACK_MANIFEST')
        if d['phase']=='ROLLED_BACK':emit('ALREADY_ROLLED_BACK');return 0
        if d['phase'] in ('BACKED_UP','INSTALLING','INSTALLED_DISABLED','CODE_RESTORED') and not os.path.lexists(MARK):restore_code(d)
        else:withdraw(d)
        print('RESULT=R81_25I_ROLLBACK_PASS')
        return 0
if __name__=='__main__':
    def stop(*_):raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    try:raise SystemExit(main())
    except (Exception,KeyboardInterrupt) as e:
        emit('REVIEW',error_label(e))
        print('RESULT=R81_25I_SOURCE_REVIEW');raise SystemExit(2)
