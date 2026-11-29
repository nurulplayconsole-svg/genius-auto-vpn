#!/usr/bin/env python3
"""R81.25Q: verified legacy bridge inference; fresh workers, no unit restart."""
import contextlib,hashlib,ipaddress,json,os,re,shutil,sqlite3,stat,subprocess,sys,tempfile,time
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
FAST=Path('/opt/genius-fast77')
TARGET='10.253.246.7'
BACKUP=Path('/root/GENIUS_R8125Q_BRIDGE')
OLD={'r8125_router_intent.py':'2c48371b8fe51fb9a34cf155a58f85c92f165cb9ad676147b3ea893ba55bb53c',
     'port_plan_live81.py':'fdfca6e59d14fe9e7b6d04acf8d2761a83540815c875b56122dd798dc2323909'}
def need(ok,code):
    if not ok:raise ValueError(code)
def emit(k,v):print('R81_25Q_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def worker():
    from source_manual_audit81 import retry_lock,forbid
    sys.path.insert(0,'/opt/genius-auto-vpn-r55')
    sys.path.append(str(FAST))
    import fleet_transport as ft
    from reconcile import inventory,binding
    from durable_router_stage import Store
    from production_router import Router,rule_details,TOPO,PUBLIC_IPV4
    import port_plan_live81 as plan
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    need(Path(plan.__file__).parent==HERE,'CANDIDATE_IMPORT')
    m,rt=ft.libraries()
    with retry_lock(rt.lock):
        snap=rt.snapshot();db=rt.STATE/'managed.sqlite3';m.private_file(db)
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
            c.row_factory=sqlite3.Row;rows=[dict(r) for r in c.execute('SELECT * FROM managed LIMIT 151')]
        inv=inventory(snap,rows,time.time())
        hit=[p for p in inv if p['name']=='MEKDAM-41' and p['ip']==TARGET and p['status']=='CANDIDATE']
        need(len(hit)==1,'TARGET_IDENTITY_NOT_READY');p=hit[0]
        key=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()
        saved=ft.prepare_saved(snap,rows,SimpleNamespace(cipher=AESGCM(key)),p)
    bid=p['binding'];d=rt.STATE/'r55-fleet'/bid
    need(d.is_dir() and (d/'r49-stage.lock').is_file(),'JOURNAL_MISSING')
    store=Store(d)
    with retry_lock(store.lock,seconds=90):
        j=store.load();need(j and j.get('state')=='OWNED' and j.get('pending') is None,'JOURNAL_PENDING')
        need(not (j.get('port81') or {}).get('pending'),'PORT_JOURNAL_PENDING')
        with ft.bound_saved(bid,saved,forbid) as (peer,server,rd,call,lists,connections,gen):
            need((j['binding'],j['generation'],j['ip'])==(bid,gen,TARGET) and binding(peer)[0]==bid,'BINDING')
            router=Router(store,bid,TARGET,gen,rd,forbid,lists,connections,lambda:None)
            router.j=j;router.peer_row=peer;router.server_key=server
            draft=plan.v7(router,router.attest(router.routes()),PUBLIC_IPV4,TOPO,rule_details)
            mangle=[f for k,f in draft['resources'] if k=='MANGLE']
            need(mangle and all(f.get('in-interface')=='LAN-ZONE' and
                 ipaddress.IPv4Network(f['src-address']).subnet_of(ipaddress.IPv4Network('10.100.0.0/16')) for f in mangle),'TARGET_SCOPE_CHANGED')
            print('WORKER_JSON='+json.dumps({'binding':bid,'router':'MEKDAM-41','interface':'LAN-ZONE','resources':len(draft['resources']),'mangle':len(mangle)}),flush=True)
def staged(candidate):
    with tempfile.TemporaryDirectory(prefix='genius-r8125q-',dir='/run') as tmp:
        d=Path(tmp);d.chmod(0o755)
        for n in ('source_bridge81.py','source_manual_audit81.py'):
            shutil.copyfile(HERE/n,d/n);(d/n).chmod(0o644)
        for n,b in candidate.items():(d/n).write_bytes(b);(d/n).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=240s','/usr/bin/python3','-B',str(d/'source_bridge81.py'),'--worker']
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=260)
        lines=[x[12:] for x in p.stdout.splitlines() if x.startswith('WORKER_JSON=')]
        if p.returncode or len(lines)!=1:
            reasons=[x for x in p.stdout.splitlines() if re.fullmatch('RESULT=R81_25Q_REVIEW_[A-Za-z0-9_]{1,100}',x)]
            if reasons:print(reasons[-1],flush=True)
            raise ValueError('LIVE_READ_ONLY_PLAN_REVIEW')
        return json.loads(lines[0])
def apply():
    import source_port_activate81 as r
    import render_payload
    need(os.geteuid()==0 and not BACKUP.exists(),'ROOT_OR_EXISTING_BACKUP')
    render_payload.check_payload(HERE/'payload')
    r.unchanged_service()
    before=r.status();bindings=Path('/run/genius-r55/port-bindings.json')
    oldbind=r.getjson(bindings);need(TARGET not in oldbind,'TARGET_ALREADY_BOUND')
    need(before[7].get('status')=='SYNCED' and before[7].get('port_review_reasons')==['V7_UNPROVEN_BRIDGE_MASTER'] and before[7].get('port_review')==1 and before[7].get('port_synced')==len(oldbind) and before[7].get('ready')==len(oldbind)+1,'FLEET_BASELINE_REVIEW')
    need(before[6].get('status')=='SYNCED' and before[6].get('port_synced')==before[6].get('ready') and before[6].get('port_review')==0,'V6_BASELINE_REVIEW')
    old={};candidate={}
    for n,h in OLD.items():
        b,s=r.read(FAST/n,2_000_000);need(sha(b)==h,'SOURCE_HASH_DRIFT');old[n]=(b,s)
        candidate[n]=(HERE/'payload'/str(FAST.relative_to('/'))/n).read_bytes();compile(candidate[n],n,'exec')
    proof=staged(candidate);emit('LIVE_READ_ONLY_PLAN',{k:v for k,v in proof.items() if k!='binding'})
    BACKUP.mkdir(mode=0o700)
    for n,(b,s) in old.items():r.atomic(BACKUP/n,b,0o600)
    r.atomic(BACKUP/'manifest.json',json.dumps({n:{'sha256':sha(b),'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid} for n,(b,s) in old.items()},sort_keys=True).encode(),0o600)
    for n,(b,s) in old.items():need(r.read(FAST/n)[0]==b,'SOURCE_CHANGED')
    # Fresh isolated production workers import both modules at each cycle.
    # Old callers cannot opt in to unverified bridge inference; the new
    # caller understands both planner ABIs, including during the swap.
    for n in ('r8125_router_intent.py','port_plan_live81.py'):
        _,s=old[n];r.atomic(FAST/n,candidate[n],stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid)
    # Existing journals must never be overwritten on timeout/rollback.
    emit('CODE_BACKUP',str(BACKUP));start=int(time.time());deadline=time.monotonic()+600
    while time.monotonic()<deadline:
        d=r.status();v=d[7]
        try:current=r.getjson(bindings)
        except (OSError,ValueError,r.Review):current={}
        if (v.get('updated',0)>=start and v.get('status')=='SYNCED' and v.get('port_review')==0
            and v.get('ready')==v.get('synced')==v.get('port_synced')==len(current)
            and all(current.get(k)==b for k,b in oldbind.items()) and current.get(TARGET)==proof['binding']):
            j=r.getjson(Path('/var/lib/genius-auto-vpn-r18/r55-fleet')/proof['binding']/'r49-stage.json',root=False);port=j.get('port81') or {}
            if port.get('phase')=='ACTIVE' and port.get('pending') is None:
                host=r.installed_host(7)
                if host.get('present') and host.get('ready')==len(current) and host.get('fast_attached'):
                    emit('FLEET',r.safe_summary(d));emit('HOST',host);emit('TARGET_ACTIVE_JOURNAL',True)
                    print('ROUTING_SERVICES_RESTARTED=0; EXISTING_INTERFACE_LIST_WRITES=0\nRESULT=R81_25Q_BRIDGE_PORT_ROUTING_READBACK_PASS',flush=True);return
        time.sleep(5)
    emit('LATEST_FLEET',r.safe_summary(r.status()))
    raise ValueError('LIVE_CONVERGENCE_PENDING_CODE_AND_JOURNALS_PRESERVED')
if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:]==['--worker']:worker()
        else:need(sys.argv[1:]==['--apply'],'MODE');apply()
    except Exception as e:
        why=str(e);print('RESULT=R81_25Q_REVIEW_'+(why if re.fullmatch('[A-Z][A-Z0-9_]{0,100}',why) else type(e).__name__),flush=True);sys.exit(1)
