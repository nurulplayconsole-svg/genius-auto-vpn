#!/usr/bin/env python3
"""R81.25P: read-only manual destination/feed/kernel/RouterOS verification."""
import concurrent.futures,contextlib,ipaddress as ip,json,os,re,shutil,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
FEED=Path('/var/lib/genius-auto-vpn-r46/policy.json')
REPORT=Path('/var/lib/genius-r79-sources/report/status.json')
V7REPORT=Path('/var/lib/genius-auto-vpn-r56/status.json')
V6REPORT=Path('/var/lib/genius-l2tp-r70/routing71.json')
def emit(k,v):print('R81_25P_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def need(ok,code):
    if not ok:raise ValueError(code)
def code(e):
    s=str(e);return s if re.fullmatch('[A-Z][A-Z0-9_]{0,100}',s) else type(e).__name__
def read(p):return json.loads(Path(p).read_text())
def coverage(values):return tuple(ip.collapse_addresses(ip.IPv4Network(x) for x in values))
def missing(manual,actual):
    nets=coverage(actual);return [x for x in manual if not any(ip.IPv4Network(x).subnet_of(n) for n in nets)]
def counts(manual,actual):
    return {'covered':len(manual)-len(missing(manual,actual)),'missing':len(missing(manual,actual))}
def summary(d,now):
    keys=('status','reason','ready','synced','review','waiting','prefixes','enrolled_managed','enrolled','port_policy_enabled','port_synced','port_review','port_review_reasons')
    r={k:d[k] for k in keys if k in d};r['age_seconds']=int(now-d['updated']) if type(d.get('updated')) is int else None
    if 'lease_until'in d:r['lease_remaining_seconds']=int(d['lease_until']-now)
    return r
def safe_read(p):
    try:return read(p)
    except (OSError,ValueError):return {}
def host(manual,policy):
    sys.path.insert(0,'/opt/genius-r73-telemetry')
    import telemetry73 as t
    report7=safe_read(V7REPORT);r7=report7.get('summary',{});r6=safe_read(V6REPORT)
    feed=safe_read(REPORT);now=time.time();m=feed.get('manual',{})
    targets=policy.get('destinations',[])
    emit('MANUAL_FEED',{'saved':len(manual),'feed_status':m.get('status'),'feed_reason':m.get('reason'),'feed_config_matches':m.get('configured')==manual,'included':len(m.get('included',[])), 'actual_policy_prefixes':len(targets),'manual_policy_coverage':counts(manual,targets),'feed_policy_revision_match':feed.get('policy_revision')==policy.get('policy_sha256')})
    for ver,d in ((7,r7),(6,r6)):
        r=summary(d,now);r['matches_current_policy_revision']=d.get('revision')==policy.get('policy_sha256')
        emit('V'+str(ver)+'_ROUTING',r)
    ss7=t.table_sets('genius_auto_vpn_r8',(('r55_sources',True),('r36_armed',False),('r55_destinations',True)))
    ss6=t.table_sets('genius_l2tp_r70',(('bound',True),('ready',True),('targets',True)))
    for ver,ss,a,b,d in ((7,ss7,'r55_sources','r36_armed','r55_destinations'),(6,ss6,'ready','bound','targets')):
        try:
            dest=t.coverage(ss[d]);r={'admitted_peer_elements':len(ss[a]),'bound_peer_elements':len(ss[b]),'kernel_destination_prefixes':len(dest),'manual_kernel_coverage':counts(manual,dest),'kernel_matches_current_policy':coverage(dest)==coverage(targets),'kernel_matches_v7_report':coverage(dest)==coverage(report7.get('destinations',[]))}
            emit('V'+str(ver)+'_KERNEL_GATE',r)
        except Exception as e:emit('V'+str(ver)+'_KERNEL_REVIEW',code(e))
    live=safe_read(Path('/var/lib/genius-r73-telemetry/live.json'))
    emit('DASHBOARD',{'age_seconds':int(now-live['updated']) if type(live.get('updated')) is int else None,'errors':live.get('errors',[]),'routers':[dict(name=x.get('name'),version=x.get('version'),vpn=x.get('vpn'),api=x.get('api'),routing=x.get('routing'),gate=x.get('gate')) for x in live.get('rows',[])]})
def retry_lock(factory,seconds=40):
    @contextlib.contextmanager
    def cm():
        end=time.monotonic()+seconds
        while True:
            lock=factory()
            try:lock.__enter__();break
            except BlockingIOError:
                if time.monotonic()>=end:raise ValueError('CONTROLLER_BUSY') from None
                time.sleep(.3)
        try:yield
        finally:lock.__exit__(None,None,None)
    return cm()
def forbid(*_):raise ValueError('READ_ONLY_WRITE_REFUSED')
def v7(manual):
    sys.path.insert(0,'/opt/genius-auto-vpn-r55')
    import fleet_transport as ft
    from reconcile import inventory,binding
    from durable_router_stage import Store
    from production_router import Router,prefix,seconds,TTL_SECONDS
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    m,rt=ft.libraries()
    with retry_lock(rt.lock):
        snap=rt.snapshot();db=rt.STATE/'managed.sqlite3';m.private_file(db)
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
            c.row_factory=sqlite3.Row;rows=[dict(r) for r in c.execute('SELECT * FROM managed LIMIT 151')]
        inv=inventory(snap,rows,time.time())
        key=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()
        vault=SimpleNamespace(cipher=AESGCM(key));work=[]
        for p in inv:
            try:work.append((p,ft.prepare_saved(snap,rows,vault,p) if p['status']=='CANDIDATE' else None))
            except Exception:work.append((p,None))
    def one(pair):
        p,creds=pair;out={'name':p['name'],'version':7}
        if creds is None:return dict(out,result='NOT_API_READY')
        try:
            bid=p['binding'];d=rt.STATE/'r55-fleet'/bid
            need(d.is_dir() and (d/'r49-stage.lock').is_file(),'V7_JOURNAL_MISSING')
            store=Store(d)
            with retry_lock(store.lock):
                j=store.load();need(j and j.get('state')=='OWNED' and j.get('pending') is None,'V7_JOURNAL_PENDING')
                with ft.bound_saved(bid,creds,forbid) as (peer,server,rd,call,lists,connections,gen):
                    need((j['binding'],j['generation'],j['ip'])==(bid,gen,p['ip']) and binding(peer)[0]==bid,'V7_BINDING')
                    router=Router(store,bid,p['ip'],gen,rd,forbid,lists,connections,lambda:None)
                    router.j=j;router.peer_row=peer;router.server_key=server
                    router.attest(router.routes())
                    admitted=[]
                    for row in lists(router.slot):
                        pref=prefix(row['address']);need(j['entries'].get(row['.id'])==pref and row.get('list')==router.slot and row.get('comment')==router.tag and row.get('dynamic')=='true' and row.get('disabled','false')=='false' and 0<seconds(row.get('timeout'))<=TTL_SECONDS,'V7_LIST_OWNERSHIP')
                        admitted.append(pref)
                    rc,ac=counts(manual,router.routes()),counts(manual,admitted)
                    return dict(out,result='PASS' if not rc['missing'] and not ac['missing'] else 'MISSING_COVERAGE',routes=rc,admitted=ac,owned_firewall_readback=True)
        except Exception as e:return dict(out,result='REVIEW',reason=code(e))
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:return list(pool.map(one,work))
def v6(manual):
    sys.path.insert(0,'/opt/genius-l2tp-r70')
    import fleet as f
    import route71 as r
    with retry_lock(f.lock):
        d=f.load();f.ready_secrets(d);links=f.live_links(d)
        rows=[x for x in d['rows'] if x['control']=='active']
    def one(row):
        out={'name':row['name'],'version':6};peer=f.peer(row['slot'])
        if not row.get('api') or peer not in links:return dict(out,result='NOT_API_READY')
        try:
            path=f.STATE/('route71-'+str(row['slot'])+'.json');raw=f.read(path,16*1024*1024);j=json.loads(raw);a=row['api']
            need(j['binding']==[row['slot'],row['name'],a['transport'],a['identity'],a['board']] and j.get('pending') is None,'V6_JOURNAL_BINDING')
            tag=j['tag'];need(re.fullmatch('g71-[0-9a-f]{12}',tag) is not None,'V6_TAG')
            route=[];admitted=[]
            with r.Client(row,links[peer]) as c:
                for p in r.PATHS:
                    known={k:v['row'] for k,v in j['objects'].items() if v['path']==p}
                    found=set()
                    for x in c.read(p,None,['?list='+tag+'-d'] if p==r.LIST else []):
                        k=x.get('comment','')
                        if k not in known:continue
                        need(k not in found and r.stable(p,x)==known[k] and r.active(x),'V6_OBJECT_DRIFT')
                        found.add(k)
                        if p==r.ROUTE:
                            need(x.get('active')=='true','V6_ROUTE_INACTIVE');route.append(x['dst-address'])
                        if p==r.LIST:
                            need(x.get('dynamic')=='true' and 0<r.seconds(x.get('timeout'))<=r.TTL,'V6_LIST_EXPIRED');admitted.append(x['address'])
                    if p!=r.LIST:need(found==set(known),'V6_OBJECT_MISSING')
            need(f.read(path,16*1024*1024)==raw,'V6_SYNC_CONCURRENT_RETRY')
            rc,ac=counts(manual,route),counts(manual,admitted)
            return dict(out,result='PASS' if not rc['missing'] and not ac['missing'] else 'MISSING_COVERAGE',routes=rc,admitted=ac,owned_firewall_readback=True)
        except Exception as e:return dict(out,result='REVIEW',reason=code(e))
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:return list(pool.map(one,rows))
def main():
    if sys.argv[1:]==['--v7-worker']:
        m=read(HERE/'manual.json');print('WORKER_JSON='+json.dumps(v7(m)),flush=True);return
    need(os.geteuid()==0,'ROOT_REQUIRED')
    sys.path.insert(0,'/opt/genius-r79-sources')
    import manual_prefix81
    manual=manual_prefix81.read()['prefixes'];policy=read(FEED)
    host(manual,policy)
    if sys.argv[1:]==['--host-only']:return
    need(sys.argv[1:]==[],'MODE')
    with tempfile.TemporaryDirectory(prefix='genius-r8125p-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        shutil.copyfile(__file__,stage/'audit.py');(stage/'audit.py').chmod(0o644)
        (stage/'manual.json').write_text(json.dumps(manual));(stage/'manual.json').chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=360s','/usr/bin/python3','-B',str(stage/'audit.py'),'--v7-worker']
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=380)
        lines=[x[len('WORKER_JSON='):] for x in p.stdout.splitlines() if x.startswith('WORKER_JSON=')]
        seven=json.loads(lines[0]) if p.returncode==0 and len(lines)==1 else [{'version':7,'result':'REVIEW','reason':'V7_WORKER_FAILED'}]
    six=v6(manual);emit('LIVE_ROUTER_MANUAL_READBACK',seven+six)
    emit('ROUTER_READBACK_SUMMARY',{'checked':len(seven+six),'passed':sum(x['result']=='PASS' for x in seven+six),'manual_prefixes':len(manual)})
    emit('POST_READ_HOST',{'policy_revision_unchanged':read(FEED).get('policy_sha256')==policy.get('policy_sha256'),'manual_configuration_unchanged':manual_prefix81.read()['prefixes']==manual})
    print('ROUTER_CONFIGURATION_WRITES=0; PRODUCTION_FIREWALL_WRITES=0; SERVICE_RESTARTS=0')
if __name__=='__main__':
    try:main()
    except Exception as e:emit('AUDIT_REVIEW',code(e));sys.exit(1)
