#!/usr/bin/env python3
"""Qualify an exact 3-second scheduler representation before source-only repair.

No scheduler edits, no API writes, no journal rewrites, no forced cycle. A
different or unknown duration fails qualification and leaves runtime intact.
"""
import hashlib,json,os,re,shutil,stat,subprocess,sys,tempfile,types
from pathlib import Path
import source_v7_shape_audit81 as audit
import source_failover_cleanup_exact81 as exact
import source_wgcf_router_pilot81 as pilot
from r8125_disabled_stage import Journal,OID
from source_v7_review_detail81 import atomic, directory, read, sha
from source_ddos_integration_audit81 import safe_read
from source_manual_audit81 import code

HERE=Path(__file__).resolve().parent
LIVE=Path('/opt/genius-fast77/failover_runtime81.py')
BASE=HERE/LIVE.name
BACK=Path('/root/GENIUS_R81_INTERVAL_NORMALIZATION')
EXPECTED=audit.EXPECTED
PEER=audit.PEER
QUALIFIED='RESULT=R81_OPSS_INTERVAL_EQUIVALENCE_QUALIFIED'
OLD_LINE="    if k=='interval':return a in ('3s','00:00:03','00:00:03.000') and b=='3s'"
NEW_LINE="    if k=='interval':return b=='3s' and exact_three_seconds(a)"
OLD_STABLE="        need(stable(a,r)==a['observed'],'FAILOVER_FULL_PROJECTION_DRIFT')"
NEW_STABLE="        need(stable_matches(a,r),'FAILOVER_FULL_PROJECTION_DRIFT')"
HELPER='''
def exact_three_seconds(value):
    # Only explicit, exactly equivalent duration representations. No
    # rounding, missing unit, whitespace, tolerance or nonzero remainder.
    if not isinstance(value,str) or not 1<=len(value)<=64:return False
    return bool(re.fullmatch(
        r'(?:0{0,2}3(?:\\.0{1,12})?s|0{0,2}3s(?:0{1,9}ms)?(?:0{1,9}us)?(?:0{1,9}ns)?|'
        r'0{1,2}:0{1,2}:0?3(?:\\.0{1,12})?|3000ms|3000000us|3000000000ns)',value))

def stable_matches(a,r):
    current=stable(a,r);previous=a['observed']
    if current==previous:return True
    if (a['kind']=='SCHED' and a['fields'].get('interval')=='3s'
        and exact_three_seconds(current.get('interval'))
        and exact_three_seconds(previous.get('interval'))):
        return {k:v for k,v in current.items() if k!='interval'}=={k:v for k,v in previous.items() if k!='interval'}
    return False

'''
def need(ok,why):
    if not ok:raise ValueError(why)
def emit(k,v):print('R81_V7_INTERVAL_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def patch(raw):
    need(sha(raw)==EXPECTED,'RUNTIME_BASE_HASH')
    s=raw.decode()
    need(s.count(OLD_LINE)==1 and s.count(OLD_STABLE)==1 and s.count('\ndef comparable(k,a,b):')==1,'RUNTIME_PATCH_ANCHOR')
    s=s.replace('\ndef comparable(k,a,b):',HELPER+'\ndef comparable(k,a,b):',1).replace(OLD_LINE,NEW_LINE,1).replace(OLD_STABLE,NEW_STABLE,1)
    compile(s,str(LIVE),'exec')
    return s.encode()
def candidate():
    m=types.ModuleType('r81_interval_candidate')
    exec(compile(patch(BASE.read_bytes()),str(LIVE),'exec'),m.__dict__)
    return m
def safe_duration(v):
    # Duration syntax only, including digits/separators/units. Unknown or
    # arbitrary field values are not printed.
    if isinstance(v,str) and 0<len(v)<=64 and re.fullmatch(r'[0-9.:wdhmsunµ]+',v):
        return v
    return 'UNRECOGNIZED'
def qualify(j,raw_call,new):
    old=audit.fo;p=old.state(j)
    need(p and p['version']==7 and p['phase']=='ACTIVE' and not p.get('pending') and not p.get('flush_pending'),'STRICT_JOURNAL_NOT_STABLE')
    need(0<len(p['items'])<=2000,'STRICT_ITEM_LIMIT')
    t=p['tag'];reads=[old.read_words('FILTER'),old.read_words('MANGLE'),old.read_words('SCHED',t),old.sched_script_words(t)]+[old.read_words('LIST',t+'-'+k) for k in ('src','prefix','port')]
    def call(w):
        need(w in reads,'SNAPSHOT_QUERY_NOT_ALLOWLISTED');return raw_call(w)
    rt=old.Runtime(j,audit.never_write,call,lambda:None)
    ss=rt.snapshot();seen=set();failures=[];intervals=0
    for a in p['items']:
        k=a['kind'];row=rt.find(a,ss)
        need(a.get('id') and row and OID.fullmatch(a['id']) and row.get('.id')==a['id'] and not old.flag(row.get('dynamic')),'STRICT_IDENTITY_REVIEW')
        key=(k,row['.id']);need(key not in seen,'STRICT_IDENTITY_DUPLICATE');seen.add(key)
        try:old.shape(a,row)
        except ValueError as e:
            # Only the one precisely identified interval failure is eligible.
            need(str(e)=='FAILOVER_SHAPE_INTERVAL' and k=='SCHED' and a['fields'].get('interval')=='3s','DIFFERENT_SHAPE_FAILURE')
            failures.append(key)
            need(len(failures)==1,'MORE_THAN_ONE_INTERVAL_FAILURE')
            vals={'journal_expected':a['fields']['interval'],'reduced':row.get('interval'),
                  'recorded':(a.get('observed') or {}).get('interval')}
            rs=raw_call([old.PATHS['SCHED']+'print','=.proplist=.id,interval','?.id='+a['id']])
            need(len(rs)==1 and rs[0].get('.id')==a['id'],'INTERVAL_EXACT_IDENTITY')
            vals['exact']=rs[0].get('interval')
            equal=all(new.exact_three_seconds(v) for v in vals.values())
            emit('PROOF',{'duration_forms':{k:safe_duration(v) for k,v in vals.items()},'all_exact_three_seconds':equal,'same_owned_id':True})
            need(equal,'INTERVAL_NOT_PROVEN_THREE_SECONDS')
        new.shape(a,row)
        if k=='SCHED':intervals+=1
    for k,rows in ss.items():
        for r in rows:
            owned=t in r.get('comment','') or r.get('chain')==t+'-state' or r.get('name')==t or r.get('list','').startswith(t+'-')
            if owned:need((k,r['.id']) in seen,'STRICT_FOREIGN_TAG')
    need(len(failures)==1 and intervals==1,'EXPECTED_SINGLE_INTERVAL_FAILURE_NOT_OBSERVED')
    emit('QUALIFICATION',{'objects':len(seen),'scheduler_count':intervals,'old_interval_failures':len(failures),'candidate_all_shapes_exact':True,'foreign_tag_rows':0})
    return True
def job(version,peer,identity,base,reader,call):
    need(version==7 and peer==PEER,'OPSS_ONLY')
    j=Journal(base.path.with_name('r49-stage.json')).load()
    need(j and j.get('ip')==peer and j.get('binding')+':'+j.get('generation')==identity,'JOURNAL_BINDING')
    return qualify(j,call,candidate())
def worker():
    exact.TARGETS[7]=('OPSS',PEER,'unused')
    exact.exchange=audit.ro_exchange;exact.retry_lock=pilot.pilot_lock
    need(exact.run_v7(job),'INTERVAL_QUALIFICATION_REVIEW')
    print(QUALIFIED,flush=True)
def run_probe():
    with tempfile.TemporaryDirectory(prefix='genius-v7-interval-',dir='/run') as tmp:
        d=Path(tmp);d.chmod(0o755)
        for f in HERE.glob('*.py'):shutil.copyfile(f,d/f.name);(d/f.name).chmod(0o644)
        args=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5',
              '--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes',
              '--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key',
              '--property=RuntimeMaxSec=900s','/usr/bin/python3','-B',str(d/Path(__file__).name),'--worker']
        passed=False
        with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1) as proc:
            for l in proc.stdout:
                l=l.rstrip('\r\n')
                if l.startswith(('R81_V7_INTERVAL_','R81_WARP_ROUTER_LOCK_','R81_EXACT_CLEANUP_API_CONNECTED=','R81_EXACT_CLEANUP_RECONNECT=','RESULT=')):print(l,flush=True)
                passed|=l==QUALIFIED
            need(proc.wait(timeout=15)==0 and passed,'INTERVAL_QUALIFICATION_REVIEW')
def install(restore=False):
    need(os.geteuid()==0,'ROOT_REQUIRED');directory(LIVE.parent)
    original=BASE.read_bytes();new=patch(original);current,st=read(LIVE)
    need(current in (original,new),'LIVE_RUNTIME_DRIFT')
    backup=BACK/LIVE.name
    if restore:
        need(BACK.exists(),'BACKUP_REQUIRED');directory(BACK,private=True)
        need(read(backup)[0]==original,'BACKUP_DRIFT')
        target=original
    else:
        if current==new:
            directory(BACK,private=True);need(read(backup)[0]==original,'BACKUP_DRIFT')
            emit('ALREADY_INSTALLED',{'sha256':sha(new)});return
        # Never install on guesswork: qualify exact same live ID, interval
        # and every journaled shape with both the old and candidate runtime.
        run_probe()
        need(read(LIVE)[0]==current,'LIVE_RUNTIME_CHANGED')
        if not BACK.exists():
            BACK.mkdir(mode=0o700);atomic(backup,original,0o600,0,0)
        directory(BACK,private=True);need(read(backup)[0]==original,'BACKUP_DRIFT')
        target=new
    if current!=target:
        need(read(LIVE)[0]==current,'LIVE_RUNTIME_CHANGED')
        atomic(LIVE,target,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
    need(read(LIVE)[0]==target,'RUNTIME_READBACK')
    emit('CODE',{'restored':restore,'sha256':sha(target),'backup':str(BACK),'changed':current!=target})
    print('RESULT=R81_INTERVAL_RUNTIME_SOURCE_RESTORED' if restore else 'RESULT=R81_INTERVAL_RUNTIME_SOURCE_PATCHED',flush=True)
if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:]==['--worker']:worker()
        else:
            need(sys.argv[1:] in (['--apply'],['--restore']),'EXPLICIT_MODE_REQUIRED')
            install(restore=sys.argv[1:]==['--restore'])
    except Exception as exc:
        emit('REVIEW',code(exc));sys.exit(1)
    finally:
        if '--worker' not in sys.argv:print('SCHEDULER_EDITS=0; ROUTER_WRITES_BY_REPAIR=0; JOURNAL_CONTENT_WRITES=0; SERVICE_RESTARTS=0; FORCED_CYCLES=0; PERMANENT_DDOS_ACTIVATION=NO',flush=True)
