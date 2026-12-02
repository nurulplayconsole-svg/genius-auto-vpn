#!/usr/bin/env python3
"""OPSS production LAN selector compatibility, disabled-only.

No customer forwarding changes. Only an exact TCP443 /32 candidate outside
GENIUS policies; no foreign rule reorder, no activation or new registration.
An interrupted transaction is recovered by exact identity, never by prefix.
"""
import base64, configparser, ipaddress as ip, json, os, re, secrets, shutil, subprocess, sys, tempfile
from pathlib import Path
import source_ddos_forward_canary81 as c
import source_ddos_ipv4_policy81 as policy
import source_ddos_direct_preflight81 as pre
import source_wgcf_router_pilot81 as p
import source_failover_cleanup_exact81 as exact
import source_failover_router_stage81 as stage
from source_manual_audit81 import code,FEED
from source_wgcf_packet_lab81 import safe_profile,resolve4,PROFILE
from source_failover_probe81 import v7,route_ok
from r8125_disabled_stage import Journal,OID
import port_config81
HERE=Path(__file__).resolve().parent
MARKER='RESULT=R81_OPSS_DDOS_DISABLED_PRODUCTION_SHAPE_PASS'
need=p.need

def emit(k,d):print('R81_DDOS_PRODUCTION_STAGE_'+k+'='+json.dumps(d,sort_keys=True),flush=True)

def plan(tag,public,server,address,endpoint,port,listen,dev,src,target):
    need(re.fullmatch('g81dp[0-9a-f]{8}',tag),'TAG')
    need(all(len(base64.b64decode(k,validate=True))==32 for k in (public,server)),'KEY')
    a=ip.IPv4Interface(address);dst=ip.IPv4Address(target)
    need(a.network.prefixlen==32 and not a.ip.is_global and dst.is_global and not dst.is_multicast and dst!=ip.IPv4Address(endpoint) and ip.IPv4Address(endpoint).is_global,'ADDRESSES')
    need(type(port) is int and 1<=port<=65535 and type(listen) is int and 49152<=listen<=65535,'PORT')
    need(isinstance(dev,str) and 0<len(dev.encode())<=128 and not dev.startswith(('!','*')) and not any(ord(x)<32 for x in dev),'LAN_INTERFACE')
    n=ip.IPv4Network(src);need(n.prefixlen>0 and a.ip not in n and dst not in n,'LAN_SCOPE')
    w,t=tag+'w',tag+'t';dst=str(dst)+'/32'
    scope={'in-interface':dev,'src-address':str(n),'dst-address':dst,'protocol':'tcp','dst-port':'443','dst-address-type':'!local'}
    items=[]
    def add(label,path,**f):
        if path!=c.TABLE:f['comment']=tag+'-'+label
        items.append(dict(label=label,path=path,match=f,id=None,attempted=False))
    add('warp',c.WG,name=w,mtu='1280',vrf='main',**{'listen-port':str(listen),'public-key':public})
    add('table',c.TABLE,name=t,fib='yes')
    add('peer',c.PEERS,interface=w,**{'public-key':server,'allowed-address':dst,'endpoint-address':endpoint,'endpoint-port':str(port),'persistent-keepalive':'25s'})
    add('address',c.ADDR,address=address,network=str(a.ip),interface=w)
    add('route',c.ROUTE,**{'dst-address':dst,'gateway':w+'@main','routing-table':t,'distance':'1'})
    add('blackhole',c.ROUTE,**{'dst-address':dst,'routing-table':t,'distance':'254','blackhole':'yes'})
    # No broad forward accept or changes to customer authentication rules.
    add('guard',c.FILTER,chain='forward',action='drop',**scope,**{'out-interface':'!'+w})
    add('input-guard',c.MANGLE,chain='input',action='drop',**{'in-interface':w})
    add('mark',c.MANGLE,chain='prerouting',action='mark-routing',passthrough='no',**scope,**{'new-routing-mark':t})
    add('nat',c.NAT,chain='srcnat',action='src-nat',**{'src-address':str(n),'dst-address':dst,'protocol':'tcp','dst-port':'443','out-interface':w,'to-addresses':str(a.ip)})
    return items

def validate(j,binding,planner=plan,mode='DISABLED_PRODUCTION_SHAPE'):
    need(j.get('schema')==1 and j.get('route_mode')==mode and j.get('peer')==c.PEER and j.get('binding')==binding,'JOURNAL_BINDING')
    wanted=planner(j['tag'],*j['args']);items=j['items']
    need(len(wanted)==len(items),'JOURNAL_SHAPE')
    for a,b in zip(items,wanted):
        need(all(a.get(k)==b[k] for k in ('label','path','match')) and type(a.get('attempted')) is bool and (a.get('id') is None or OID.fullmatch(a['id'])),'JOURNAL_OBJECT')
    f=j.get('foreign_order')
    need(isinstance(f,dict) and set(f)==set(c.MENUS) and all(isinstance(v,list) and len(v)==len(set(v)) and all(OID.fullmatch(i or '') for i in v) for v in f.values()),'JOURNAL_ORDER')
    return items

def row(reader,a):
    if a['path']==c.ROUTE:
        return exact.one(p.rows(reader,c.ROUTE,'comment,dst-address,gateway,routing-table,distance,blackhole,disabled,dynamic,active',['?comment='+a['match']['comment']]),'comment',a['match']['comment'])
    return c.fieldrow(reader,a['path'],a)

def verified(a,r):
    if a['label']=='blackhole':
        # RouterOS switch readback may be present-empty.
        if not p.switch_set(r,'blackhole'):return False
        if r.get('gateway') not in (None,'','blackhole'):return False
        aa=dict(a,match={k:v for k,v in a['match'].items() if k!='blackhole'})
        if not c.objmatch(aa,r):return False
    elif not c.objmatch(a,r):return False
    if a['path']==c.TABLE:return not p.switch_set(r,'invalid')
    # Positive disabled evidence required for every traffic-capable object.
    return c.disabled_flag(r)[0] is True and (a['path']!=c.ROUTE or not p.switch_set(r,'active'))

def require(a,r):
    if not r or not verified(a,r):
        emit('OBJECT_REVIEW',{'label':a['label'],'present':bool(r),'missing_fields':[k for k in a['match'] if not r or k not in r]})
        raise ValueError('DISABLED_IDENTITY')

def cleanup(j,journal,binding,reader,call,planner=plan,mode='DISABLED_PRODUCTION_SHAPE'):
    items=validate(j,binding,planner,mode)
    for a in items:
        if a['attempted']:
            r=row(reader,a)
            if r:require(a,r)
    removed=0
    for a in reversed(items):
        if not a['attempted']:continue
        r=row(reader,a)
        if r:
            require(a,r)
            name=a['match'].get('name')
            if a['path']==c.TABLE:
                need(not any(r.get('routing-table')==name for r in p.rows(reader,c.ROUTE,'routing-table')),'FOREIGN_TABLE_ROUTE')
                need(not any(r.get(k)==name for r in p.rows(reader,c.MANGLE,'routing-mark,new-routing-mark') for k in ('routing-mark','new-routing-mark')),'FOREIGN_TABLE_MARK')
                need(not any(r.get('table')==name or r.get('routing-mark')==name for r in p.rows(reader,p.RULE,'table,routing-mark')),'FOREIGN_TABLE_LOOKUP')
            if a['path']==c.WG:
                need(p.orphan_wg_proven({'items':[{'attempted':True}]+[{'attempted':False}]*4},a,dict(r,disabled='true'),reader),'FOREIGN_WG_DEPENDENCY')
                for menu in c.MENUS:
                    need(not any(any(x.get(k,'').lstrip('!')==name for k in ('in-interface','out-interface')) for x in p.rows(reader,menu,'in-interface,out-interface',['=all='])),'FOREIGN_WG_RULE')
            call(p.cmd(a['path'],'remove',{'.id':r['.id']}))
            need(row(reader,a) is None,'CLEANUP_READBACK');removed+=1
        a['attempted']=False;journal.save(j)
    need(not any(row(reader,a) for a in items),'CLEANUP_REMAINING')
    same=c.foreign(reader,items)==j['foreign_order'];journal.path.unlink()
    emit('CLEANUP',{'removed':removed,'remaining':0,'foreign_static_order_unchanged':same})
    need(same,'FOREIGN_ORDER_CHANGED')

def qualify(reader,base,target,endpoint,address,ports,feed):
    from durable_router_stage import Store
    j=Store(base.path.parent).load();need(j and not j.get('pending'),'BASE_JOURNAL_PENDING')
    _,wan=p.topology(reader,endpoint)
    scopes=pre.owned_scopes(j,reader)
    need(len(scopes)==1 and not pre.live_scope_summary(scopes,reader,wan)['source_network_blockers'],'LAN_SCOPE_REVIEW')
    dst=ip.IPv4Address(target);need(443 not in ports and dst!=ip.IPv4Address(endpoint),'GENIUS_PORT_OR_OUTER_OVERLAP')
    pi=stage.prefix_items(7,j);po=stage.port_items(j)['objects']
    base4=pre.net4([*feed,*(a['fields']['dst-address'] for a in pi if a['kind']=='ROUTE' and a['fields'].get('dst-address')!='0.0.0.0/0')])
    need(not any(dst in n for n in base4),'GENIUS_PREFIX_OVERLAP')
    owned={a['id'] for a in pi if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting'}
    owned.update(a['row']['.id'] for a in po if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting')
    lists={}
    for r in p.rows(reader,policy.AL,'list,address,disabled,dynamic,invalid'):
        if not p.switch_set(r,'disabled'):lists.setdefault(r.get('list'),[]).append(r)
    reports=policy.analyze(p.rows(reader,c.MANGLE,policy.RULE_FIELDS,['=all=']),owned,scopes,[(c.HOST,'tcp',443,ip.IPv4Network(target+'/32'),False)],lists)
    for r in reports:emit('CANDIDATE',r)
    need(all(r['possible_overlap']==0 for r in reports),'FOREIGN_MANGLE_OVERLAP')
    need(not any(r.get('action')=='fasttrack-connection' and not p.switch_set(r,'disabled') for r in c.rules(reader,c.FILTER)),'FASTTRACK_REVIEW')
    need(not any(not p.switch_set(r,'disabled') for r in c.rules(reader,c.RAW)),'RAW_POLICY_REVIEW')
    a=ip.IPv4Interface(address).ip
    need(p.nondefault_covering(p.rows(reader,c.ADDR,'address,interface,actual-interface,disabled'),a,'address')==(0,0) and p.nondefault_covering(p.rows(reader,c.ROUTE,'dst-address,routing-table,active,disabled'),a,'dst-address')==(0,0),'PROFILE_ADDRESS_COLLISION')
    dev,src=next(iter(scopes));return dev,str(src)

def add_fields(a,private,reader):
    f=dict(a['match'])
    if a['path']!=c.TABLE:f['disabled']='yes'
    if a['path']==c.WG:del f['public-key'];f['private-key']=private
    if a['path'] in c.MENUS:
        first=next((r for r in c.rules(reader,a['path']) if r.get('chain')==f['chain'] and not p.switch_set(r,'dynamic')),None)
        if first:f['place-before']=first['.id']
    return f

def static_order(reader,items):
    for a in items:
        if a['path'] not in c.MENUS:continue
        rs=[r for r in c.rules(reader,a['path']) if r.get('chain')==a['match']['chain'] and not p.switch_set(r,'dynamic')]
        need(rs and rs[0]['.id']==a['id'],'DISABLED_STATIC_ORDER')
    return True

def job(version,peer,binding,base,reader,call):
    need(version==7 and peer==c.PEER,'OPSS_ONLY')
    journal=Journal(base.path.with_name('r81-warp-router-pilot.json'))
    old=journal.load()
    if old:
        cleanup(old,journal,binding,reader,call);emit('RECOVERY_ONLY',True);return False
    data=json.loads((HERE/'production-stage.json').read_text())
    cfg=configparser.ConfigParser(interpolation=None,strict=True);cfg.read(Path(os.environ['CREDENTIALS_DIRECTORY'])/'warp-profile')
    address=str(ip.IPv4Interface(cfg['Interface']['Address'].split(',')[0].strip()))
    private=cfg['Interface']['PrivateKey'];public=p.pub(private)
    server=cfg['Peer']['PublicKey'];port=int(cfg['Peer']['Endpoint'].rsplit(':',1)[1])
    endpoint,target=data['endpoint'],data['target']
    dev,src=qualify(reader,base,target,endpoint,address,data['ports'],data['feed'])
    wg=p.rows(reader,c.WG,'name,public-key,listen-port')
    need(not any(r.get('public-key')==public for r in wg),'PROFILE_ACTIVE')
    used={r.get('listen-port') for r in wg}
    listen=next(n for n in range(49152+secrets.randbelow(12000),65536) if str(n) not in used)
    tag='g81dp'+secrets.token_hex(4);args=[public,server,address,endpoint,port,listen,dev,src,target]
    items=plan(tag,*args);baseline=c.foreign(reader,items)
    need(not any(row(reader,a) for a in items),'OBJECT_COLLISION')
    j=dict(schema=1,route_mode='DISABLED_PRODUCTION_SHAPE',peer=peer,binding=binding,tag=tag,args=args,items=items,foreign_order=baseline)
    validate(j,binding);journal.save(j)
    emit('PLAN',{'router':'OPSS','host':c.HOST,'scope_count':1,'exact_ipv4_tcp443':True,'objects':len(items),'activation':False,'domain_exclusivity_proven':False})
    interrupted=False;good=False;step='ADD'
    try:
        for a in items:
            step=a['label'];f=add_fields(a,private,reader)
            a['attempted']=True;journal.save(j)
            call(p.cmd(a['path'],'add',f))
            r=row(reader,a);require(a,r);a['id']=r['.id'];journal.save(j)
            emit('OBJECT',{'label':step,'disabled':a['path']!=c.TABLE,'present':True})
        for a in items:require(a,row(reader,a))
        need(c.foreign(reader,items)==baseline,'FOREIGN_ORDER_CHANGED')
        static_order(reader,items)
        emit('DISABLED_ORDER',{'static_rule_positions_proven':True,'active_dynamic_order_proven':False})
        good=True
    except (TimeoutError,ConnectionError,OSError):
        interrupted=True;raise
    except Exception as e:emit('REVIEW',{'stage':step,'reason':code(e)})
    finally:
        if not interrupted:cleanup(j,journal,binding,reader,call)
    return good

def worker():
    exact.TARGETS[7]=('OPSS',c.PEER,'unused');exact.exchange=p.exchange;exact.retry_lock=p.pilot_lock
    need(exact.run_v7(job),'STAGE_REVIEW')
    print(MARKER,flush=True)

def root():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    cfg=safe_profile();endpoint=resolve4(cfg['Peer']['Endpoint'].rsplit(':',1)[0].strip('[]'))
    target=resolve4(c.HOST)
    rows=[r for r in v7() if r[1:4]==('OPSS',c.PEER,c.DEV) and r[4] is not None and r[4]<180]
    need(len(rows)==1 and route_ok(7,c.PEER,c.DEV),'TARGET_NOT_READY')
    feed=pre.readjson(FEED)['destinations'];pre.net4(feed)
    with p.profile_lock():
        p.check_profile_journals()
        with tempfile.TemporaryDirectory(prefix='genius-ddos-stage-',dir='/run') as tmp:
            d=Path(tmp);d.chmod(0o755)
            for f in HERE.glob('*.py'):shutil.copyfile(f,d/f.name);(d/f.name).chmod(0o644)
            (d/'production-stage.json').write_text(json.dumps(dict(endpoint=endpoint,target=target,ports=port_config81.current_ports(),feed=feed)));(d/'production-stage.json').chmod(0o644)
            args=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=LoadCredential=warp-profile:'+str(PROFILE),'--property=RuntimeMaxSec=1200s','/usr/bin/python3','-B',str(d/Path(__file__).name),'--worker']
            passed=False
            with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1) as proc:
                for line in proc.stdout:
                    line=line.rstrip()
                    if line.startswith(('R81_DDOS_PRODUCTION_STAGE_','R81_WARP_ROUTER_LOCK_','R81_WARP_ROUTER_PROFILE_','R81_WARP_ROUTER_DEPENDENCIES=','R81_EXACT_CLEANUP_API_CONNECTED=','RESULT=')):print(line,flush=True)
                    passed|=line==MARKER
                need(proc.wait(timeout=15)==0 and passed,'STAGE_REVIEW')
if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:]==['--worker']:worker()
        else:need(not sys.argv[1:],'ARGUMENTS');root()
    except Exception as e:emit('REVIEW',code(e));sys.exit(1)
    finally:
        if '--worker' not in sys.argv:print('CUSTOMER_ROUTING_ACTIVATION=NO; EXISTING_RULE_EDITS=0; VPS_FIREWALL_WRITES=0; VPN_SERVICE_RESTARTS=0; IPV6_CONFIGURATION_WRITES=0; NEW_WARP_REGISTRATIONS=0',flush=True)
