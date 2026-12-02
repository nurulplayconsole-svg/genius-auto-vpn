#!/usr/bin/env python3
"""Persist the OPSS exact WARP objects disabled, below strict failover rules.

This is permanent integration preparation, NOT active admission. No existing
rule is edited; RouterOS table is empty of enabled routes; no lease allocated.
A later controller must prove coexistence and own renewable admission.
"""
import configparser,json,os,shutil,secrets,subprocess,sys,tempfile
from pathlib import Path
import source_ddos_lan_pilot81 as l
import source_ddos_production_stage81 as s
import failover_runtime81 as fo
from source_ddos_lan_pilot81 import c,p,pre,exact,need,code,Journal,PROFILE,FEED,safe_profile,resolve4,v7,route_ok
import port_config81
HERE=Path(__file__).resolve().parent
MARKER='RESULT=R81_OPSS_DDOS_PERMANENT_DISABLED_PREPARED'
RETIRE='RESULT=R81_OPSS_DDOS_PREPARED_WITHDRAWN'
BASE_HASH='3d92a265d96cb2869fd9f2377117c72ec4927949615bdd507173f9ada2b61be4'
def emit(k,v):print('R81_DDOS_PERMANENT_PREPARE_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def strict_block(j,kind,rows):
    f=fo.state(j);chain='forward' if kind=='FILTER' else 'prerouting'
    need(f and f['phase']=='ACTIVE' and not f.get('pending') and not f.get('flush_pending') and
         j.get('failover81_report',{}).get('status')=='ACTIVE','STRICT_NOT_ACTIVE')
    items=[a for a in f['items'] if a['kind']==kind and a['fields'].get('chain')==chain]
    ids={a.get('id') for a in items}
    need(items and None not in ids and len(ids)==len(items),'STRICT_IDS')
    chain_rows=[r for r in rows if r.get('chain')==chain and not p.switch_set(r,'dynamic')]
    live={r.get('.id'):r for r in chain_rows}
    need(len(live)==len(chain_rows) and ids<=live.keys(),'STRICT_MISSING')
    for a in items:
        r=fo.shape(a,live[a['id']])
        need(l.invalid_form(r) in ('ABSENT','FALSE') and not p.switch_set(r,'disabled'),'STRICT_INACTIVE')
    active=[r['.id'] for r in chain_rows if not p.switch_set(r,'disabled')]
    need(set(active[:len(ids)])==ids,'STRICT_ORDER')
    # Place after the whole strict block; never prepend to it or reorder.
    last=max(i for i,r in enumerate(chain_rows) if r['.id'] in ids)
    return ids,chain_rows[last+1]['.id'] if last+1<len(chain_rows) else None
def actual_block(reader,j,kind):
    return strict_block(j,kind,reader(fo.PATHS[kind],fo.FIELDS[kind],['=all=']))
def add_fields(a,private,reader,b):
    f=s.add_fields(a,private,reader)
    # For these two chains the existing strict block always stays first.
    k={'forward':'FILTER','prerouting':'MANGLE'}.get(f.get('chain'))
    if k and a['path']==fo.PATHS[k]:
        _,anchor=actual_block(reader,b,k)
        f.pop('place-before',None)
        if anchor:f['place-before']=anchor
    return f
def verify_prepared(reader,base,j,binding):
    from durable_router_stage import Store
    b=Store(base.path.parent).load()
    need(b and b.get('binding','')+':'+b.get('generation','')==binding and not b.get('pending') and not (b.get('port81') or {}).get('pending'),'BASE_JOURNAL_PENDING')
    l.validate(j,binding);need(j.get('production_prepared') is True,'PREPARED_MARKER')
    l.no_admission(reader,j)
    for a in j['items']:
        r=l.checked(reader,a,None if a['path']==c.TABLE else True)
        need(a['attempted'] and a['id']==r['.id'],'PREPARED_ID')
        if a['path']==c.ROUTE:need(not p.switch_set(r,'active'),'PREPARED_ROUTE_ACTIVE')
    l.private_chain_proof(reader,j,True)
    for kind in ('FILTER','MANGLE'):
        ids,_=actual_block(reader,b,kind)
        chain='forward' if kind=='FILTER' else 'prerouting'
        rs=[r for r in reader(fo.PATHS[kind],fo.FIELDS[kind],['=all=']) if r.get('chain')==chain and not p.switch_set(r,'dynamic')]
        own={a['id'] for a in j['items'] if a['path']==fo.PATHS[kind] and a['match'].get('chain')==chain}
        pos={r['.id']:i for i,r in enumerate(rs)}
        need(own and own<=pos.keys() and max(pos[i] for i in ids)<min(pos[i] for i in own),'PREPARED_STRICT_PRIORITY')
    need(c.foreign(reader,j['items'])==j['foreign_order'],'FOREIGN_ORDER_CHANGED')
    emit('STAGED',{'router':'OPSS','objects':len(j['items']),'strict_priority_preserved':True,'foreign_static_order_unchanged':True,'admission':False,'permanent_configuration_prepared':True})
    return True
def job(version,peer,binding,base,reader,call):
    from durable_router_stage import Store
    need(version==7 and peer==c.PEER,'OPSS_ONLY')
    journal=Journal(base.path.with_name('r81-warp-router-pilot.json'))
    old=journal.load()
    if old:
        need(old.get('production_prepared') is True,'EXISTING_PILOT_RECOVERY_REQUIRED')
        data=json.loads((HERE/'lan-pilot.json').read_text())
        need(old['args'][3]==data['endpoint'] and old['args'][-1]==data['target'],'PREPARED_DESTINATION_DRIFT')
        return verify_prepared(reader,base,old,binding)
    b=Store(base.path.parent).load()
    need(b and b.get('binding','')+':'+b.get('generation','')==binding and not b.get('pending') and
         (b.get('port81') or {}).get('phase')=='ACTIVE' and not b['port81'].get('pending'),'BASE_NOT_READY')
    for kind in ('FILTER','MANGLE'):actual_block(reader,b,kind)
    data=json.loads((HERE/'lan-pilot.json').read_text())
    cfg=configparser.ConfigParser(interpolation=None,strict=True)
    cfg.read(Path(os.environ['CREDENTIALS_DIRECTORY'])/'warp-profile')
    import ipaddress as ip
    private=cfg['Interface']['PrivateKey'];public=p.pub(private)
    address=str(ip.IPv4Interface(cfg['Interface']['Address'].split(',')[0].strip()))
    server=cfg['Peer']['PublicKey'];port=int(cfg['Peer']['Endpoint'].rsplit(':',1)[1])
    endpoint,target=data['endpoint'],data['target']
    dev,src=s.qualify(reader,base,target,endpoint,address,data['ports'],data['feed'])
    l.current_host_policy();l.route_paths(reader,endpoint,target)
    wg=p.rows(reader,c.WG,'name,public-key,listen-port')
    need(not any(r.get('public-key')==public for r in wg),'PROFILE_ACTIVE')
    used={r.get('listen-port') for r in wg};listen=next(n for n in range(49152+secrets.randbelow(12000),65536) if str(n) not in used)
    tag='g81dp'+secrets.token_hex(4);args=[public,server,address,endpoint,port,listen,dev,src,target]
    items=l.plan(tag,*args)
    j=dict(schema=1,route_mode=l.MODE,peer=peer,binding=binding,tag=tag,args=args,items=items,
        foreign_order=c.foreign(reader,items),lease_attempted=False,lease_id=None,admitted=False,production_prepared=True)
    l.validate(j,binding)
    need(not any(s.row(reader,a) for a in items) and not l.lease_rows(reader,j),'OBJECT_COLLISION')
    l.private_chain_absent(reader,tag)
    journal.save(j);successful=False;interrupted=False
    try:
        for a in items:
            f=add_fields(a,private,reader,b)
            a['attempted']=True;journal.save(j)
            call(p.cmd(a['path'],'add',f))
            r=l.checked(reader,a,None if a['path']==c.TABLE else True);a['id']=r['.id'];journal.save(j)
            if a['path']==c.ROUTE:need(not p.switch_set(r,'active'),'PREPARED_ROUTE_ACTIVE')
        l.current_host_policy()
        successful=verify_prepared(reader,base,j,binding)
        return successful
    except (TimeoutError,ConnectionError,OSError):
        interrupted=True;emit('RECOVERY_REQUIRED',True);raise
    finally:
        if not successful and not interrupted:l.cleanup(j,journal,binding,reader,call)
def withdraw_job(version,peer,binding,base,reader,call):
    need(version==7 and peer==c.PEER,'OPSS_ONLY')
    journal=Journal(base.path.with_name('r81-warp-router-pilot.json'))
    j=journal.load();need(j and j.get('production_prepared') is True,'PREPARED_JOURNAL_REQUIRED')
    l.no_admission(reader,j)
    l.cleanup(j,journal,binding,reader,call);return True
def worker(withdraw=False):
    exact.TARGETS[7]=('OPSS',c.PEER,'unused');exact.exchange=p.exchange;exact.retry_lock=p.pilot_lock
    need(exact.run_v7(withdraw_job if withdraw else job,session_factory=l.PilotAPI),'PREPARE_REVIEW')
    print(RETIRE if withdraw else MARKER,flush=True)
def root(withdraw=False):
    need(os.geteuid()==0,'ROOT_REQUIRED')
    if not withdraw:
        import hashlib
        need(hashlib.sha256(Path('/opt/genius-auto-vpn-r55/production_router.py').read_bytes()).hexdigest()==BASE_HASH,'BASE_SOURCE_DRIFT')
        cfg=safe_profile();endpoint=resolve4(cfg['Peer']['Endpoint'].rsplit(':',1)[0].strip('[]'));target=resolve4(c.HOST)
        feed=pre.readjson(FEED)['destinations'];pre.net4(feed)
    rows=[r for r in v7() if r[1:4]==('OPSS',c.PEER,c.DEV) and r[4] is not None and r[4]<180]
    need(len(rows)==1 and route_ok(7,c.PEER,c.DEV),'TARGET_NOT_READY')
    with p.profile_lock():
        p.check_profile_journals()
        with tempfile.TemporaryDirectory(prefix='genius-ddos-permanent-prepare-',dir='/run') as tmp:
            d=Path(tmp);d.chmod(0o755)
            for f in HERE.glob('*.py'):shutil.copyfile(f,d/f.name);(d/f.name).chmod(0o644)
            if not withdraw:
                (d/'lan-pilot.json').write_text(json.dumps(dict(endpoint=endpoint,target=target,ports=port_config81.current_ports(),feed=feed)));(d/'lan-pilot.json').chmod(0o644)
            args=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=360s']
            if not withdraw:args+=['--property=LoadCredential=warp-profile:'+str(PROFILE)]
            args+=['/usr/bin/python3','-B',str(d/Path(__file__).name),'--withdraw-worker' if withdraw else '--worker']
            with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1) as proc:
                passed=False
                for line in proc.stdout:
                    line=line.rstrip('\r\n')
                    if not withdraw and l.host_policy_reply(line,target,proc.stdin):continue
                    if line.startswith(('R81_DDOS_PERMANENT_PREPARE_','R81_DDOS_LAN_PILOT_','R81_DDOS_PRODUCTION_STAGE_','R81_WARP_ROUTER_LOCK_','R81_WARP_ROUTER_PROFILE_','R81_EXACT_CLEANUP_API_CONNECTED=','R81_EXACT_CLEANUP_RECONNECT=','RESULT=')):print(line,flush=True)
                    passed|=line==(RETIRE if withdraw else MARKER)
                need(proc.wait(timeout=15)==0 and passed,'PREPARE_REVIEW')
if __name__=='__main__':
    os.umask(0o077)
    try:
        a=sys.argv[1:]
        if a==['--worker']:worker()
        elif a==['--withdraw-worker']:worker(True)
        elif a==['--prepare']:root()
        elif a==['--withdraw']:root(True)
        else:raise ValueError('ARGUMENTS')
    except Exception as e:emit('REVIEW',code(e));raise SystemExit(1) from None
    finally:
        if '--worker' not in sys.argv and '--withdraw-worker' not in sys.argv:
            print('PERMANENT_DDOS_ACTIVATION=NO; EXISTING_RULE_EDITS=0; VPS_FIREWALL_WRITES=0; VPN_RESTARTS=0; IPV6_WRITES=0; NEW_WARP_REGISTRATIONS=0',flush=True)
