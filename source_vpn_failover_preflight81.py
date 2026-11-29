#!/usr/bin/env python3
"""Identity-bound read-only fleet preflight for health-gated WAN fallback.

Only fixed print operations and two ICMP probes to the router's own VPN
gateway. No scheduler, firewall, route, connection tracking or API writes.
No credentials, connection tuples, script bodies or foreign rule contents.
"""
import concurrent.futures,contextlib,json,os,re,shutil,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path
from types import SimpleNamespace
from source_manual_audit81 import retry_lock,code
HERE=Path(__file__).resolve().parent
QUERIES={
 'SETTINGS':('/ip/settings/','allow-fast-path,ipv4-fast-path-active,ipv4-fasttrack-active,route-cache'),
 'FILTER':('/ip/firewall/filter/','chain,action,disabled,invalid,connection-mark,hw-offload'),
 'SCHEDULER':('/system/scheduler/','disabled,interval'),
 'NETWATCH':('/tool/netwatch/','disabled,status,type'),
 'SWITCH':('/interface/ethernet/switch/','l3-hw-offloading'),
 'SWITCHPORT':('/interface/ethernet/switch/port/','l3-hw-offloading'),
 'ROUTE_HW':('/ip/route/','dst-address,routing-table,routing-mark,active,hw-offloaded,suppress-hw-offload'),
}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def active(r):return r.get('disabled','false')=='false' and r.get('invalid','false')=='false'
def yes(x):return x in ('true','yes',True)
def ping_words(version,peer):
    return ['/ping','=address=10.253.'+str(246 if version==7 else 247)+'.1','=src-address='+peer,'=count=2','=interval=500ms']
def ping_result(rows):
    counts=[int(r['received']) for r in rows if re.fullmatch(r'[0-2]',r.get('received',''))]
    if counts:return max(counts)
    replies=[r for r in rows if r.get('time') and r.get('ttl') and not r.get('status')]
    return min(2,len(replies)) if rows else None
def hw(rows):
    if rows is None:return {'readback':'UNAVAILABLE','field_rows':None,'enabled':None}
    values=[r['l3-hw-offloading'] for r in rows if 'l3-hw-offloading' in r]
    return {'readback':'AVAILABLE','row_count':len(rows),'field_rows':len(values),'enabled':sum(yes(x) for x in values) if values else None}
def safe(call):
    try:return call()
    except Exception:return None
def features(read,ping):
    # The caller opens an independent identity-checked session per optional
    # v7 read, because an unsupported API print may leave a trap outstanding.
    data={k:safe(lambda k=k:read(k)) for k in QUERIES}
    flt=data['FILTER'];ft=None if flt is None else [r for r in flt if active(r) and r.get('action')=='fasttrack-connection']
    settings=data['SETTINGS'];rh=data['ROUTE_HW']
    defaults=[] if rh is None else [r for r in rh if r.get('dst-address')=='0.0.0.0/0' and not r.get('routing-mark') and r.get('routing-table','main')=='main' and yes(r.get('active'))]
    return {'vpn_gateway_ping_replies':safe(ping),
            'fasttrack':{'rules':None if ft is None else len(ft),'no_mark_exclusion':None if ft is None else all(r.get('connection-mark')=='no-mark' for r in ft),
                         'hw_offload_enabled_rules':None if ft is None else sum(yes(r.get('hw-offload')) for r in ft)},
            'ip_settings':settings[0] if settings and len(settings)==1 else {},
            'scheduler_active':None if data['SCHEDULER'] is None else sum(active(r) for r in data['SCHEDULER']),
            'netwatch_active':None if data['NETWATCH'] is None else sum(active(r) for r in data['NETWATCH']),
            'l3hw_switch':hw(data['SWITCH']),'l3hw_ports':hw(data['SWITCHPORT']),
            'main_default_routes':None if rh is None else len(defaults),
            'main_default_hw_flag_known':any('hw-offloaded' in r for r in defaults),
            'main_default_hw_offloaded':sum(yes(r.get('hw-offloaded')) for r in defaults) if any('hw-offloaded' in r for r in defaults) else None}
def v7():
    sys.path.insert(0,'/opt/genius-auto-vpn-r55')
    import fleet_transport as ft
    import ownership_read as rd
    from reconcile import inventory,binding
    from durable_router_stage import Store
    from production_router import Router,rule_details,TOPO,PUBLIC_IPV4
    import port_plan_live81 as plan
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    rd.QUERIES+=tuple(('NOLEAK_'+k,p+'print','=.proplist='+f) for k,(p,f) in QUERIES.items())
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
        p,saved=pair;out={'name':p['name'],'version':7}
        if not saved:return dict(out,result='NOT_API_READY')
        try:
            bid=p['binding'];d=rt.STATE/'r55-fleet'/bid
            need(d.is_dir() and (d/'r49-stage.lock').is_file(),'JOURNAL_MISSING')
            store=Store(d);ww=ping_words(7,p['ip'])
            def permit(w,g):
                need(w==ww,'READ_ONLY_WRITE_REFUSED')
            with retry_lock(store.lock,seconds=90):
                j=store.load();need(j and j.get('state')=='OWNED' and j.get('pending') is None,'JOURNAL_PENDING')
                need((j.get('port81') or {}).get('phase')=='ACTIVE' and not j['port81'].get('pending'),'PORT_NOT_ACTIVE')
                with ft.bound_saved(bid,saved,permit) as (peer,server,rd_,call,lists,connections,gen):
                    need((j['binding'],j['generation'],j['ip'])==(bid,gen,p['ip']) and binding(peer)[0]==bid,'BINDING')
                    router=Router(store,bid,p['ip'],gen,rd_,lambda *_:need(False,'READ_ONLY_WRITE_REFUSED'),lists,connections,lambda:None)
                    router.j=j;router.peer_row=peer;router.server_key=server
                    now=router.attest(router.routes())
                    draft=plan.v7(router,now,PUBLIC_IPV4,TOPO,rule_details)
                    selected={f['in-interface'] for k,f in draft['resources'] if k=='MANGLE'}
                    lan={x['interface'] for x in now['LIST'] if x.get('list')=='LAN'}
                    out.update(owned_prefixes=len(router.routes()),verified_ingress_interfaces=len(selected),
                               legacy_prefix_selector=router.scope()=={'list':'LAN'},
                               legacy_unmatched_ingress=len(selected-lan) if router.scope()=={'list':'LAN'} else 0)
                    replies=safe(lambda:ping_result(call(ww)))
            def read(k):
                with ft.bound_saved(bid,saved,lambda *_:need(False,'READ_ONLY_WRITE_REFUSED')) as (_,_,rd_,_,_,_,_):
                    return rd_(('NOLEAK_'+k,))['NOLEAK_'+k]
            return dict(out,result='READBACK',**features(read,lambda:replies))
        except Exception as e:return dict(out,result='REVIEW',reason=code(e))
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:return list(pool.map(one,work))
def v6():
    sys.path.insert(0,'/opt/genius-l2tp-r70')
    import fleet as f
    import route71 as r
    with retry_lock(f.lock):
        d=f.load();f.ready_secrets(d);links=f.live_links(d);rows=[x for x in d['rows'] if x['control']=='active']
    def one(row):
        out={'name':row['name'],'version':6};peer=f.peer(row['slot'])
        if not row.get('api') or peer not in links:return dict(out,result='NOT_API_READY')
        try:
            path=f.STATE/('route71-'+str(row['slot'])+'.json');raw=f.read(path,16*1024*1024);j=json.loads(raw);a=row['api']
            need(j['binding']==[row['slot'],row['name'],a['transport'],a['identity'],a['board']] and j.get('pending') is None,'V6_JOURNAL_BINDING')
            need((j.get('port81') or {}).get('phase')=='ACTIVE' and not j['port81'].get('pending'),'PORT_NOT_ACTIVE')
            # Only count known owned prefix routes after actual readback.
            with r.Client(row,links[peer]) as c:
                known={k:x['row'] for k,x in j['objects'].items() if x['path']==r.ROUTE}
                found={x['comment']:x for x in c.read(r.ROUTE) if x.get('comment') in known}
                need(set(known)==set(found) and all(r.stable(r.ROUTE,x)==known[k] and r.active(x) for k,x in found.items()),'V6_ROUTE_DRIFT')
                out.update(owned_prefixes=len(known),verified_ingress_interfaces=len({x[0] for x in j['scope']}),legacy_prefix_selector=False,legacy_unmatched_ingress=0)
                result=features(lambda k:c.read(*QUERIES[k]),lambda:ping_result(r.bounded(c.s,ping_words(6,peer))))
            need(f.read(path,16*1024*1024)==raw,'V6_SYNC_CONCURRENT_RETRY')
            return dict(out,result='READBACK',**result)
        except Exception as e:return dict(out,result='REVIEW',reason=code(e))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:return list(pool.map(one,rows))
def main():
    if sys.argv[1:]==['--v7-worker']:
        print('WORKER_JSON='+json.dumps(v7(),sort_keys=True),flush=True);return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_OR_MODE')
    with tempfile.TemporaryDirectory(prefix='genius-noleak-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for n in (Path(__file__).name,'source_manual_audit81.py'):
            shutil.copyfile(HERE/n,stage/n);(stage/n).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=480s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--v7-worker']
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=500)
        lines=[s[12:] for s in p.stdout.splitlines() if s.startswith('WORKER_JSON=')]
        seven=json.loads(lines[0]) if p.returncode==0 and len(lines)==1 else [{'version':7,'result':'REVIEW','reason':'V7_WORKER_FAILED'}]
    six=v6();all_=seven+six
    for row in all_:print('R81_FAILOVER_ROUTER='+json.dumps(row,sort_keys=True),flush=True)
    print('R81_FAILOVER_READBACK='+json.dumps({'checked':len(all_),'readback':sum(x['result']=='READBACK' for x in all_),'policy':'WAN_FALLBACK_ONLY_WHEN_VPN_DOWN; VPN_ONLY_ON_RECOVERY'}),flush=True)
    print('ROUTER_CONFIGURATION_WRITES=0; VPS_FIREWALL_WRITES=0; SERVICE_RESTARTS=0')
    print('RESULT=R81_FAILOVER_PREFLIGHT_READBACK_COMPLETE')
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('RESULT=R81_FAILOVER_PREFLIGHT_REVIEW_'+code(e),flush=True);sys.exit(1)
