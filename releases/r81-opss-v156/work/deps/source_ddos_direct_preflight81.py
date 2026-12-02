#!/usr/bin/env python3
"""Post-proof OPSS selective direct-WARP production topology audit.

Read-only on routers, VPS network and existing panel state. DNS observations
are candidates, never route authority. The proven single profile is not used
to start a tunnel; no registration and no production traffic changes.
"""
import collections, concurrent.futures, ipaddress as ip, json, os, re, shutil, stat, subprocess, sys, tempfile
from pathlib import Path
import ddos_protection81 as catalog
import source_wgcf_router_pilot81 as pilot
import source_failover_cleanup_exact81 as exact
import source_failover_router_stage81 as stage
from source_manual_audit81 import FEED, code
from r8125_disabled_stage import OID
import port_config81
HERE=Path(__file__).resolve().parent
MARKER='RESULT=R81_OPSS_DDOS_PRODUCTION_PREFLIGHT_COMPLETE'
NAME='OPSS';PEER='10.253.246.8'
MAP='/ip/firewall/mangle/';FILT='/ip/firewall/filter/'
need=pilot.need

def emit(key,d):
    print('R81_DDOS_DIRECT_'+key+'='+json.dumps(d,sort_keys=True),flush=True)

def readjson(path,max_bytes=16*1024*1024):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'r') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_size<=max_bytes and not st.st_mode&0o022,'STATE_FILE')
        return json.load(f)

def net4(values):
    out=set()
    for value in values:
        n=ip.IPv4Network(value,strict=False)
        need(n.prefixlen>0,'UNEXPECTED_DEFAULT_PREFIX')
        out.add(n)
    return tuple(sorted(ip.collapse_addresses(out),key=lambda n:(int(n.network_address),n.prefixlen)))

def resolve_host(host):
    # No connection to discovered websites; only bounded system DNS lookups.
    catalog.host_name(host)
    program='import socket,sys,json; print(json.dumps(sorted({x[4][0] for x in socket.getaddrinfo(sys.argv[1],443,socket.AF_UNSPEC,socket.SOCK_STREAM)})))'
    try:
        p=subprocess.run([sys.executable,'-B','-c',program,host],capture_output=True,text=True,timeout=6)
        if p.returncode or len(p.stdout)>16384:return (), 'DNS_UNAVAILABLE'
        parsed=json.loads(p.stdout)
        if not isinstance(parsed,list):return (), 'DNS_UNAVAILABLE'
        values=tuple(sorted({ip.ip_address(a) for a in parsed},key=lambda a:(a.version,int(a))))
        if not values or len(values)>64 or any(not a.is_global or a.is_multicast or a.is_unspecified or a.is_loopback for a in values):
            return (), 'NONPUBLIC_OR_UNBOUNDED'
        return tuple(map(str,values)), 'OK'
    except (OSError,ValueError,TypeError,subprocess.TimeoutExpired):
        return (), 'DNS_UNAVAILABLE'

def candidates(report, resolver=resolve_host):
    if report is None:
        rows=[{'category':c,'host':h} for c,h,_ in catalog.SEEDS]
        src='SEEDS_ONLY_STALE_CATALOG'
    else:
        rows=report['rows'];src='FRESH_DISCOVERY_CATALOG'
    hosts=sorted({catalog.host_name(r['host']) for r in rows})
    need(len(hosts)<=2048,'CATALOG_SIZE')
    # A bounded diagnostic, not automated routing. Prioritize IP checks/STUN.
    seeds={h for _,h,_ in catalog.SEEDS}
    chosen=sorted(hosts,key=lambda h:(h not in seeds,h))[:128]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        resolved=dict(zip(chosen,ex.map(resolver,chosen)))
    results=[]
    for r in rows:
        h=r['host'];c=r['category']
        if h not in resolved:continue
        vals,state=resolved[h]
        need(c in catalog.CATEGORIES and state in ('OK','DNS_UNAVAILABLE','NONPUBLIC_OR_UNBOUNDED'),'DNS_ROW')
        addrs=[ip.ip_address(s) for s in vals]
        need(len(addrs)<=64 and all(a.is_global and not a.is_multicast and not a.is_unspecified and not a.is_loopback for a in addrs),'DNS_NONPUBLIC')
        results.append({'host':h,'category':c,'state':state,'addresses':list(map(str,addrs))})
    return {'source':src,'catalog_hosts':len(hosts),'resolved_hosts_examined':len(chosen),'rows':results}

def dns_summary(data,base,ports,endpoint):
    counts={};overlap=set();outer=set();all4=set();all6=set();owners=collections.defaultdict(set)
    for r in data['rows']:
        d=counts.setdefault(r['category'],{'hosts':0,'dns_ok':0,'a_records':0,'aaaa_records':0,'genius_prefix_overlap':0})
        d['hosts']+=1;d['dns_ok']+=r['state']=='OK'
        for raw in r['addresses']:
            a=ip.ip_address(raw);owners[a].add(r['host'])
            if a.version==4:
                d['a_records']+=1;all4.add(a)
                if any(a in n for n in base):d['genius_prefix_overlap']+=1;overlap.add(a)
                if str(a)==endpoint:outer.add(a)
            else:d['aaaa_records']+=1;all6.add(a)
    # Public DNS answers are not proof that the domain owns the entire IP.
    return {'vantage':'VPS_SYSTEM_DNS_NOT_ROUTER_CLIENT','source':data['source'],
        'catalog_hosts':data['catalog_hosts'],'examined_hosts':data['resolved_hosts_examined'],'categories':counts,
        'unique_ipv4':len(all4),'unique_ipv6':len(all6),'genius_prefix_overlap_ipv4':len(overlap),
        'warp_outer_endpoint_overlap':len(outer),'multi_catalog_hostname_ips':sum(len(v)>1 for v in owners.values()),
        'genius_ports_overlap_with_common_stun_turn':[p for p in (3478,5349) if p in ports],
        'all_observations_candidate_only':True,'domain_exclusivity_proven':False,'route_writes':0}

def owned_scopes(j,reader):
    need(j.get('pending') is None,'BASE_JOURNAL_PENDING')
    p=stage.port_items(j)
    conn=[a for a in p['objects'] if a['kind']=='MANGLE' and a['fields'].get('action')=='mark-connection']
    need(conn and len(conn)<=2048,'PORT_SELECTOR_COUNT')
    scopes=collections.defaultdict(set)
    for item in conn:
        f=item['fields'];a={'kind':'MANGLE','fields':f,'id':item['row']['.id']}
        need(f.get('chain')=='prerouting' and f.get('protocol') in ('tcp','udp') and f.get('dst-port') and f.get('dst-address-type')=='!local','PORT_SELECTOR_SCOPE')
        device=f.get('in-interface')
        need(isinstance(device,str) and 0<len(device.encode())<=128 and not device.startswith(('!','*')) and not any(ord(c)<32 for c in device),'PORT_INTERFACE')
        source=ip.IPv4Network(f['src-address']);need(source.prefixlen>0,'PORT_SOURCE_PREFIX')
        stage.anchor_read(reader,a)
        scopes[(device,source)].add(f['protocol'])
    need(len(scopes)<=64 and all(protos=={'tcp','udp'} for protos in scopes.values()),'PORT_SOURCE_SCOPE_PROTOCOLS')
    return scopes

def live_scope_summary(scopes,reader,wan):
    interfaces=pilot.rows(reader,'/interface/','name,type,disabled,running')
    addrs=pilot.rows(reader,'/ip/address/','address,network,interface,actual-interface,disabled,invalid')
    blockers=[];kinds=collections.Counter()
    for dev,src in sorted(scopes,key=lambda d:(d[0],str(d[1]))):
        ir=[r for r in interfaces if r.get('name')==dev and not pilot.switch_set(r,'disabled')]
        if len(ir)!=1 or dev==wan or ir[0].get('type') in ('wg','l2tp-out','pptp-out','sstp-out','ovpn-out'):
            blockers.append('LAN_INTERFACE_UNPROVEN');continue
        kinds[ir[0].get('type','UNKNOWN') if ir[0].get('type') in ('bridge','ether','vlan','bonding','pppoe-in') else 'other']+=1
        owned=[]
        for r in addrs:
            if r.get('actual-interface')!=dev or any(pilot.switch_set(r,k) for k in ('disabled','invalid')):continue
            try:owned.append(ip.IPv4Interface(r['address']).network)
            except (ValueError,KeyError):pass
        if not any(src.subnet_of(n) for n in owned):blockers.append('LAN_SOURCE_NETWORK_UNPROVEN')
    return {'scopes':len(scopes),'interfaces':len({d for d,_ in scopes}),'types':dict(kinds),'source_network_blockers':sorted(set(blockers))}

def mangle_summary(j,reader):
    # Report only position and safe action categories, not customer rules.
    prefixes=stage.prefix_items(7,j);ports=stage.port_items(j)['objects']
    owned={a['id'] for a in prefixes if a['kind']=='MANGLE'}
    owned.update(a['row']['.id'] for a in ports if a['kind']=='MANGLE')
    rs=pilot.rows(reader,MAP,'chain,action,disabled,dynamic,invalid,connection-mark,new-connection-mark,new-routing-mark',['=all='])
    active=[r for r in rs if r.get('chain')=='prerouting' and not pilot.switch_set(r,'disabled')]
    indexes=[i for i,r in enumerate(active) if r.get('.id') in owned]
    need(indexes,'NO_OWNED_MANGLE_ANCHOR')
    before=active[:min(indexes)]
    actions={'accept','jump','drop','return','passthrough','mark-connection','mark-packet','mark-routing','route','change-mss','change-ttl','add-src-to-address-list','add-dst-to-address-list'}
    fs=pilot.rows(reader,FILT,'chain,action,connection-mark,hw-offload,disabled,dynamic',['=all='])
    ft=[r for r in fs if r.get('action')=='fasttrack-connection' and not pilot.switch_set(r,'disabled')]
    # All active WARP candidate connections will need their own independent
    # marks/guard, never a broad fasttrack change for non-selected traffic.
    return {'owned_anchors_present':len(indexes),'owned_anchor_ids_total':len(owned),
            'first_owned_prerouting_position':min(indexes),'foreign_preceding_rules':len(before),
            'preceding_action_counts':dict(collections.Counter(r.get('action') if r.get('action') in actions else 'other' for r in before)),
            'active_fasttrack':len(ft),'fasttrack_no_mark_only':sum(r.get('connection-mark')=='no-mark' for r in ft),
            'hw_offload_true':sum(pilot.switch_set(r,'hw-offload') for r in ft),'foreign_rules_not_changed':True}

def ipv6_summary(reader):
    s=reader('/ipv6/settings/','disable-ipv6,forward',[])
    a=pilot.rows(reader,'/ipv6/address/','address,interface,actual-interface,disabled,invalid,advertise')
    route=pilot.rows(reader,'/ipv6/route/','dst-address,routing-table,active,disabled,invalid,unreachable')
    global_count=0
    for row in a:
        if any(pilot.switch_set(row,k) for k in ('disabled','invalid')):continue
        try:global_count+=ip.IPv6Interface(row['address']).ip.is_global
        except (ValueError,KeyError):raise ValueError('IPV6_ADDRESS_FORMAT')
    defaults=[r for r in route if r.get('dst-address')=='::/0' and pilot.switch_set(r,'active') and not any(pilot.switch_set(r,k) for k in ('disabled','invalid','unreachable'))]
    nd=pilot.rows(reader,'/ipv6/nd/','disabled,interface')
    f=pilot.rows(reader,'/ipv6/firewall/filter/','chain,action,disabled,dynamic',['=all='])
    return {'settings_available':len(s)==1,'settings_disable_ipv6':s[0].get('disable-ipv6') if len(s)==1 else None,
            'settings_forward':s[0].get('forward') if len(s)==1 else None,'global_active_interface_addresses':global_count,
            'active_default_routes':len(defaults),'nd_enabled':sum(not pilot.switch_set(r,'disabled') for r in nd),
            'forward_filter_rules':sum(r.get('chain')=='forward' and not pilot.switch_set(r,'disabled') for r in f),
            'client_ipv6_leak_proven_closed':False,'client_ipv6_packet_test_required':True}

def job(version,peer,binding,base_journal,reader,call):
    need(version==7 and peer==PEER,'OPSS_SCOPE')
    from durable_router_stage import Store
    j=Store(base_journal.path.parent).load()
    need(j and j.get('ip')==peer and j.get('binding','')+':'+j.get('generation','')==binding,'JOURNAL_BINDING')
    need(not (base_journal.path.parent/'r81-warp-router-pilot.json').exists(),'PILOT_NOT_CLEAN')
    endpoint=(HERE/'warp-endpoint').read_text().strip()
    _,wan=pilot.topology(reader,endpoint)
    scopes=owned_scopes(j,reader)
    emit('LAN_SCOPE',live_scope_summary(scopes,reader,wan))
    emit('ORDER',mangle_summary(j,reader))
    actual=[a['fields']['dst-address'] for a in stage.prefix_items(7,j) if a['kind']=='ROUTE' and a['fields'].get('dst-address')!='0.0.0.0/0']
    data=readjson(HERE/'ddos-candidates.json')
    emit('DNS_ROUTER_OVERLAP',dns_summary(data,net4(actual),data['genius_ports'],endpoint))
    try:emit('IPV6',ipv6_summary(reader))
    except (TimeoutError,ConnectionError,OSError):raise
    except Exception as e:emit('IPV6',{'status':'REVIEW','reason':code(e),'client_ipv6_leak_proven_closed':False})
    frows=pilot.nv_firewall_rows(reader,pilot.FILTER)
    dynamic=[r for r in frows if r.get('chain')=='forward' and pilot.switch_set(r,'dynamic') and not pilot.switch_set(r,'disabled')]
    proofs=[pilot.nv_dynamic_forward_proof(frows,r)[0] for r in dynamic]
    emit('DYNAMIC_FORWARD',{'rules':len(proofs),'nonaccepting_proven':sum(proofs),'all_nonaccepting':all(proofs)})
    emit('GATE',{'router':NAME,'customer_routing_active':False,'production_activation_ready':False,'registered_new_profile':False,
        'router_client_stun_test':'PENDING','router_client_ipv6_test':'PENDING','router_writes':0,'production_fw_writes':0})
    return True

def root():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    from source_wgcf_packet_lab81 import safe_profile,resolve4
    from source_failover_probe81 import v7,route_ok
    cfg=safe_profile()
    endpoint=resolve4(cfg['Peer']['Endpoint'].rsplit(':',1)[0].strip('[]'))
    target=[r for r in v7() if r[1:4]==(NAME,PEER,'g-auto-v7') and r[4] is not None and r[4]<180]
    need(len(target)==1 and route_ok(7,PEER,'g-auto-v7'),'TARGET_NOT_READY')
    data=candidates(catalog.read_report());data['genius_ports']=list(port_config81.current_ports())
    feed=readjson(FEED)
    need(isinstance(feed.get('destinations'),list),'FEED_REVIEW')
    emit('DNS_HOST_OVERLAP',dns_summary(data,net4(feed['destinations']),data['genius_ports'],endpoint))
    with pilot.profile_lock():
        pilot.check_profile_journals()
        with tempfile.TemporaryDirectory(prefix='genius-ddos-direct-',dir='/run') as t:
            p=Path(t);p.chmod(0o755)
            for f in HERE.glob('*.py'):
                shutil.copyfile(f,p/f.name);(p/f.name).chmod(0o644)
            for name,doc in [('warp-endpoint',endpoint+'\n'),('ddos-candidates.json',json.dumps(data,sort_keys=True))]:
                (p/name).write_text(doc);(p/name).chmod(0o644)
            args=['systemd-run','--quiet','--wait','--pipe','--collect',
                  '--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes',
                  '--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes',
                  '--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18',
                  '--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key',
                  '--property=RuntimeMaxSec=1200s','/usr/bin/python3','-B',str(p/Path(__file__).name),'--worker']
            passed=False
            with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1) as proc:
                for line in proc.stdout:
                    line=line.rstrip('\r\n')
                    if line.startswith(('R81_DDOS_DIRECT_','R81_WARP_ROUTER_LOCK_','R81_EXACT_CLEANUP_API_CONNECTED=','RESULT=')):print(line,flush=True)
                    passed|=line==MARKER
                need(proc.wait(timeout=15)==0 and passed,'PREFLIGHT_REVIEW')

def main():
    if sys.argv[1:]==['--worker']:
        exact.TARGETS[7]=(NAME,PEER,'unused');exact.exchange=pilot.exchange;exact.retry_lock=pilot.pilot_lock
        need(exact.run_v7(job),'PREFLIGHT_REVIEW');print(MARKER,flush=True)
    else:
        need(not sys.argv[1:],'INVALID_ARGUMENTS');root()
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except Exception as e:emit('REVIEW',code(e));sys.exit(1)
    finally:
        if '--worker' not in sys.argv:print('ROUTER_CONFIGURATION_WRITES=0; VPS_FIREWALL_WRITES=0; SERVICE_RESTARTS=0; NEW_WARP_REGISTRATIONS=0; PRODUCTION_DDOS_ACTIVATION=NO',flush=True)
