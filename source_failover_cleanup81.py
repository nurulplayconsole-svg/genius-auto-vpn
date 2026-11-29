#!/usr/bin/env python3
"""Clean only R81 health pilot objects proven by their original local journal.

No forwarding, route, peer, production scheduler, or host firewall changes.
Report field names differing from the journal without printing script text.
"""
import contextlib,hashlib,json,os,re,shutil,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path
from types import SimpleNamespace
from source_manual_audit81 import retry_lock,code
from source_failover_counter81 import FILTER,SCHED,LIST,FF,SF,LF,CounterPilot,words,exact,equivalent
from r8125_disabled_stage import Journal,OID
HERE=Path(__file__).resolve().parent
def need(ok,why):
    if not ok:raise ValueError(why)
def cleanup(v,peer,identity,journal,read,call):
    pilot=CounterPilot(v,peer,identity,journal,read,call,contextlib.nullcontext,lambda _:None)
    j=journal.load()
    rows={k:pilot.get(k) for k in ('sched','state','rx')}
    report={'version':v,'journal_present':j is not None,'found':{k:bool(x) for k,x in rows.items()},'scheduler_normalized_fields':[],'removed':0}
    if j is None:
        need(not any(rows.values()),'UNJOURNALED_COUNTER_OBJECT')
    else:
        need(j==pilot.intent,'COUNTER_JOURNAL_MISMATCH')
        if rows['sched']:
            r=rows['sched']
            # A journaled unique temporary scheduler name AND full unique
            # comment identify this pilot even if ROS normalized its fields.
            # Never execute or replace the returned script; only disable/remove.
            need(OID.fullmatch(r.get('.id','')) and r.get('name')==pilot.tag and r.get('comment')==pilot.scheduler['comment'],'COUNTER_SCHEDULER_ID')
            report['scheduler_normalized_fields']=[k for k,x in pilot.scheduler.items() if k!='disabled' and not equivalent(k,r.get(k),x)]
            report['scheduler_was_enabled']=r.get('disabled','false')=='false'
            report['scheduler_run_count']=int(r.get('run-count','0')) if str(r.get('run-count','0')).isdigit() else None
            print('R81_PILOT_CLEANUP_SCHEDULER='+json.dumps(report,sort_keys=True),flush=True)
            if r.get('disabled','false')!='true':
                call(words(SCHED,'set',{'.id':r['.id'],'disabled':'true'}))
            q=pilot.get('sched')
            need(q and q.get('.id')==r['.id'] and q.get('name')==pilot.tag and q.get('comment')==pilot.scheduler['comment'] and q.get('disabled')=='true','COUNTER_DISABLE_READBACK')
            call(words(SCHED,'remove',{'.id':r['.id']}))
            need(pilot.get('sched') is None,'COUNTER_SCHEDULER_REMOVE')
            report['removed']+=1
            time.sleep(.5)
        pilot.no_reference()
        for k in ('state','rx'):
            r=pilot.get(k)
            if not r:continue
            if k=='state':
                need(exact(r,pilot.sentinel,('comment','disabled')) and re.fullmatch(r'[0-9]+:[0-3]',r.get('comment','')),'COUNTER_SENTINEL_DRIFT')
            else:need(exact(r,pilot.rx),'COUNTER_RECEIVER_DRIFT')
            call(words(FILTER,'remove',{'.id':r['.id']}))
            need(pilot.get(k) is None,'COUNTER_FILTER_REMOVE')
            report['removed']+=1
        need(not any(pilot.get(k) for k in ('sched','state','rx')),'COUNTER_FINAL_READBACK')
        journal.path.unlink(missing_ok=True)
    # Prior receiver pilot was separate; only a dynamic entry at the exact
    # old unique test list, tied to this gateway and with no matching receiver,
    # can be removed. Never clear a whole list or delete unknown config.
    report['old_lease_entries_removed']=pilot.clear_previous_lease()
    report['remaining_counter_objects']=sum(pilot.get(k) is not None for k in ('sched','state','rx'))
    need(report['remaining_counter_objects']==0,'COUNTER_CLEANUP_REMAINS')
    return report

def v7():
    sys.path.insert(0,'/opt/genius-auto-vpn-r55')
    import fleet_transport as ft,ownership_read as rd
    from reconcile import inventory,binding
    from durable_router_stage import Store
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    m,rt=ft.libraries()
    with retry_lock(rt.lock,seconds=60):
        snap=rt.snapshot();db=rt.STATE/'managed.sqlite3';m.private_file(db)
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
            c.row_factory=sqlite3.Row;rows=[dict(r) for r in c.execute('SELECT * FROM managed LIMIT 151')]
        chosen=[p for p in inventory(snap,rows,time.time()) if p['name']=='MF-B8' and p['status']=='CANDIDATE'];need(len(chosen)==1,'V7_CLEANUP_READY')
        p=chosen[0];key=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()
        saved=ft.prepare_saved(snap,rows,SimpleNamespace(cipher=AESGCM(key)),p)
    bid=p['binding'];d=rt.STATE/'r55-fleet'/bid;store=Store(d)
    rd.QUERIES+=(('HC_CLEANUP_FILTER_ALL',FILTER+'print','=.proplist='+FF),)
    expected=None
    def permit(w,g):need(w==expected and g==saved[-1],'CLEANUP_COMMAND_SCOPE')
    # One identity-checked TCP session for the whole short cleanup; if it
    # fails, reopen and replay only the durable test cleanup intent.
    for attempt in range(3):
        try:
            with retry_lock(store.lock,seconds=90):
                with ft.bound_saved(bid,saved,permit) as(peer,server,reader,writer,lists,connections,gen):
                    j=store.load()
                    need(j and (j['binding'],j['generation'],j['ip'])==(bid,gen,p['ip']) and binding(peer)[0]==bid,'V7_CLEANUP_BINDING')
                    def call(w):
                        nonlocal expected
                        try:expected=w;return writer(w)
                        finally:expected=None
                    def read(path,fields,q=()):
                        if path==FILTER and not q:return reader(('HC_CLEANUP_FILTER_ALL',))['HC_CLEANUP_FILTER_ALL']
                        return call([path+'print','=.proplist='+fields,*q])
                    return dict(cleanup(7,p['ip'],bid+':'+gen,Journal(d/'r81-health-counter.json'),read,call),name=p['name'])
        except (TimeoutError,ConnectionError,OSError):
            if attempt==2:raise
            time.sleep(1)

def v6():
    sys.path[:0]=['/opt/genius-l2tp-r70','/opt/genius-fast77']
    import fleet as f,route71 as r
    with retry_lock(f.lock,seconds=60):
        d=f.load();f.ready_secrets(d);links=f.live_links(d)
        chosen=[x for x in d['rows'] if x['name']=='BARQ49' and x['control']=='active' and x.get('api')];need(len(chosen)==1,'V6_CLEANUP_READY')
        row=chosen[0];peer=f.peer(row['slot']);need(peer in links,'V6_LINK')
        j=json.loads(f.read(f.STATE/('route71-'+str(row['slot'])+'.json'),16*1024*1024));a=row['api']
        need(j['binding']==[row['slot'],row['name'],a['transport'],a['identity'],a['board']],'V6_CLEANUP_BINDING')
        identity=hashlib.sha256(json.dumps(j['binding'],sort_keys=True).encode()).hexdigest()
        with r.Client(row,links[peer]) as c:
            return dict(cleanup(6,peer,identity,Journal(f.STATE/('r81-health-counter-'+str(row['slot'])+'.json')),c.read,lambda w:r.bounded(c.s,w)),name=row['name'])
def main():
    if sys.argv[1:]==['--v7-worker']:
        print('WORKER_JSON='+json.dumps(v7(),sort_keys=True),flush=True);return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    results=[]
    with tempfile.TemporaryDirectory(prefix='genius-r81-cleanup-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for n in (Path(__file__).name,'source_manual_audit81.py','source_failover_probe81.py','source_failover_lease81.py','source_failover_counter81.py','r8125_disabled_stage.py','r8125_port_policy.py'):
            shutil.copyfile(HERE/n,stage/n);(stage/n).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=360s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--v7-worker']
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=380)
        for line in p.stdout.splitlines():
            if line.startswith(('R81_PILOT_CLEANUP_SCHEDULER=','RESULT=R81_PILOT_CLEANUP_REVIEW_')):print(line,flush=True)
        items=[s[12:] for s in p.stdout.splitlines() if s.startswith('WORKER_JSON=')]
        if p.returncode==0 and len(items)==1:
            results.append(7);print('R81_PILOT_CLEANUP_V7='+items[0],flush=True)
        else:print('R81_PILOT_CLEANUP_V7=REVIEW',flush=True)
    try:result=v6();results.append(6);print('R81_PILOT_CLEANUP_V6='+json.dumps(result,sort_keys=True),flush=True)
    except Exception as exc:print('R81_PILOT_CLEANUP_V6_REVIEW='+code(exc),flush=True)
    print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; SERVICE_RESTARTS=0')
    print('RESULT=R81_PILOT_CLEANUP_'+('PASS' if len(results)==2 else 'REVIEW'),flush=True)
    if len(results)!=2:sys.exit(1)
if __name__=='__main__':
    try:main()
    except Exception as exc:print('RESULT=R81_PILOT_CLEANUP_REVIEW_'+code(exc),flush=True);sys.exit(1)
