#!/usr/bin/env python3
"""OPSS IPv4-only narrow WARP policy intent and foreign prerouting proof.

Read-only. No IPv6 queries, router writes, registration or packet relay.
Candidate DNS answers and foreign-rule disjointness are NOT permission to
activate: shared services, HotSpot, established flows, NAT and actual scoped
client TCP/UDP packet proof must still be verified.
"""
import collections, ipaddress as ip, json, os, re, sys
from pathlib import Path
import source_ddos_direct_preflight81 as pre
import source_wgcf_router_pilot81 as pilot
import source_failover_cleanup_exact81 as exact
import source_failover_router_stage81 as stage
from source_manual_audit81 import code
from r8125_disabled_stage import OID

NAME=pre.NAME;PEER=pre.PEER;HERE=Path(__file__).resolve().parent
need=pilot.need
MARKER='RESULT=R81_OPSS_IPV4_WARP_POLICY_INTENT_READBACK_COMPLETE'
MAP='/ip/firewall/mangle/'
AL='/ip/firewall/address-list/'
RULE_FIELDS='chain,action,disabled,dynamic,invalid,in-interface,in-interface-list,src-address,src-address-list,dst-address,dst-address-list,protocol,dst-port,connection-mark,new-connection-mark,new-routing-mark,passthrough'
# Only two fixed official service hostnames, protocol-specific. Never
# promote all discovered IPv4 addresses, shared CDN ranges or all STUN ports.
ENDPOINTS=(('api.ipify.org','tcp',443),('stun.cloudflare.com','udp',3478))

def emit(key,d):print('R81_DDOS_IPV4_'+key+'='+json.dumps(d,sort_keys=True),flush=True)
def v4network(s):
    try:return ip.IPv4Network(s,strict=False)
    except (ValueError,TypeError):return None

def network_disjoint(selector,net):
    # Do not infer disjointness from uncertain, ranged or negated syntax.
    if not selector or not isinstance(selector,str) or selector.startswith('!'):return False
    n=v4network(selector)
    if n is not None:return not n.overlaps(net)
    if '-' in selector:
        try:
            a,b=map(ip.IPv4Address,selector.split('-',1))
            if a>b:return False
            return b<net.network_address or a>net.broadcast_address
        except ValueError:pass
    return False

def ports_disjoint(text,port):
    if not text or not isinstance(text,str) or text.startswith('!'):return False
    intervals=[]
    for value in text.split(','):
        if not re.fullmatch(r'[0-9]{1,5}(?:-[0-9]{1,5})?',value):return False
        a,*b=map(int,value.split('-'));end=b[0] if b else a
        if not 1<=a<=end<=65535:return False
        intervals.append((a,end))
    return bool(intervals) and all(not a<=port<=b for a,b in intervals)

def interface_disjoint(value,device):
    # Actual RouterOS interface name, NOT .id, list, substring or negated.
    return bool(value and isinstance(value,str) and not value.startswith(('!','*')) and value!=device)

def address_list_disjoint(name,net,lists):
    if not name or name.startswith('!') or name not in lists:return False
    rows=lists[name]
    # Snapshot only. A dynamically learned or unresolved list is not
    # sufficient to authorize future activation. No disabled rows counted.
    return bool(rows) and all(not pilot.switch_set(r,'dynamic') and not pilot.switch_set(r,'invalid') and network_disjoint(r.get('address'),net) for r in rows)

def reason(rule,scope,dst,protocol,port,lists):
    dev,src=scope
    if pilot.switch_set(rule,'invalid'):return None
    if interface_disjoint(rule.get('in-interface'),dev):return 'interface'
    if network_disjoint(rule.get('src-address'),src):return 'source'
    if network_disjoint(rule.get('dst-address'),dst):return 'destination'
    p=rule.get('protocol')
    if p in ('tcp','udp','6','17') and {'6':'tcp','17':'udp'}.get(p,p)!=protocol:return 'protocol'
    if ports_disjoint(rule.get('dst-port'),port):return 'port'
    if address_list_disjoint(rule.get('src-address-list'),src,lists):return 'source-list'
    if address_list_disjoint(rule.get('dst-address-list'),dst,lists):return 'destination-list'
    return None

def policy_candidates(data,base,endpoint,extras):
    result=[]
    for host,proto,port in ENDPOINTS:
        rows=[r for r in data['rows'] if r['host']==host and r['state']=='OK']
        values=sorted({ip.IPv4Address(a) for r in rows for a in r['addresses'] if ip.ip_address(a).version==4})
        values=[a for a in values if a.is_global and not a.is_multicast and str(a)!=endpoint and not any(a in n for n in base)]
        # Fixed one exact IPv4 /32 per service for planning; no claim of
        # service ownership/exclusivity. DNS observations are VPS-side.
        if values:
            result.append((host,proto,port,ip.IPv4Network(str(values[0])+'/32'),port in extras))
    return result

def analyze(rows,owned,scopes,candidates,lists):
    active=[r for r in rows if r.get('chain')=='prerouting' and not pilot.switch_set(r,'disabled')]
    ids=[r.get('.id') for r in active if not pilot.switch_set(r,'dynamic')]
    need(all(OID.fullmatch(x or '') for x in ids) and len(set(ids))==len(ids),'MANGLE_IDS')
    positions=[i for i,r in enumerate(active) if r.get('.id') in owned]
    need(len(positions)==len(owned) and positions,'OWNED_PREROUTING_DRIFT')
    foreign=[r for r in active if r.get('.id') not in owned]
    before=active[:min(positions)];out=[]
    for host,proto,port,dst,overlap in candidates:
        for scope in scopes:
            reasons=collections.Counter();potential=collections.Counter();before_possible=0
            for row in foreign:
                why=reason(row,scope,dst,proto,port,lists)
                if why:reasons[why]+=1
                else:
                    a=row.get('action')
                    potential[a if a in ('mark-connection','mark-routing','jump','accept','drop','passthrough','mark-packet','change-mss','route') else 'other']+=1
                    if row in before:before_possible+=1
            out.append({'host':host,'protocol':proto,'port':port,'genius_port_overlap':overlap,
                        'foreign_prerouting_rules':len(foreign),'disjoint_snapshot':sum(reasons.values()),
                        'disjoint_reasons':dict(reasons),'possible_overlap':sum(potential.values()),
                        'possible_overlap_actions':dict(potential),'possible_before_owned':before_possible,
                        'foreign_priority_preserved':True,'candidate_only':True})
    return out

def job(version,peer,binding,base_journal,reader,call):
    need(version==7 and peer==PEER,'OPSS_SCOPE')
    from durable_router_stage import Store
    j=Store(base_journal.path.parent).load()
    need(j and j.get('ip')==peer and j.get('binding','')+':'+j.get('generation','')==binding,'JOURNAL_BINDING')
    need(not (base_journal.path.parent/'r81-warp-router-pilot.json').exists(),'PILOT_NOT_CLEAN')
    data=pre.readjson(HERE/'ddos-candidates.json');endpoint=(HERE/'warp-endpoint').read_text().strip()
    _,wan=pilot.topology(reader,endpoint)
    scopes=pre.owned_scopes(j,reader);s=pre.live_scope_summary(scopes,reader,wan)
    need(not s['source_network_blockers'],'LAN_SCOPE_REVIEW')
    emit('LAN',s)
    pi=stage.prefix_items(7,j);po=stage.port_items(j)['objects']
    owned={a['id'] for a in pi if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting'}
    owned.update(a['row']['.id'] for a in po if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting')
    raw=pilot.rows(reader,MAP,RULE_FIELDS,['=all='])
    al=pilot.rows(reader,AL,'list,address,disabled,dynamic,invalid')
    need(len(al)<=8192,'ADDRESS_LIST_LIMIT')
    lists=collections.defaultdict(list)
    for r in al:
        if not pilot.switch_set(r,'disabled') and isinstance(r.get('list'),str):lists[r['list']].append(r)
    base=pre.net4(a['fields']['dst-address'] for a in pi if a['kind']=='ROUTE' and a['fields'].get('dst-address')!='0.0.0.0/0')
    c=policy_candidates(data,base,endpoint,data['genius_ports'])
    need(len(c)==len(ENDPOINTS),'IPV4_CANDIDATE_UNAVAILABLE')
    reports=analyze(raw,owned,scopes,c,lists)
    for item in reports:emit('CANDIDATE',item)
    # A policy intent has a narrow exact public IPv4 destination and port
    # on proven source scope. It is not an activated firewall rule.
    emit('INTENT',{'router':NAME,'address_family':'IPv4','ipv6_requested':False,'ipv6_changed':False,
        'source_scopes':len(scopes),'candidate_selectors':len(reports),'owned_prerouting_rules':len(owned),
        'potential_foreign_overlaps':sum(x['possible_overlap'] for x in reports),'future_packet_proof_required':True,
        'dns_domain_exclusivity_proven':False,'production_activation_ready':False,'router_writes':0})
    return True

def worker():
    exact.TARGETS[7]=(NAME,PEER,'unused');exact.exchange=pilot.exchange;exact.retry_lock=pilot.pilot_lock
    need(exact.run_v7(job),'IPV4_POLICY_REVIEW')
    print(MARKER,flush=True)

def root():
    # Reuse the already verified credential-isolated read-only runner.
    # Its marker and DNS summaries are deliberately retained; only the
    # worker changes, avoids all IPv6 router queries.
    import shutil,subprocess,tempfile
    from source_wgcf_packet_lab81 import safe_profile,resolve4
    from source_failover_probe81 import v7,route_ok
    import port_config81,ddos_protection81 as catalog
    need(os.geteuid()==0,'ROOT_REQUIRED')
    cfg=safe_profile();endpoint=resolve4(cfg['Peer']['Endpoint'].rsplit(':',1)[0].strip('[]'))
    target=[r for r in v7() if r[1:4]==(NAME,PEER,'g-auto-v7') and r[4] is not None and r[4]<180]
    need(len(target)==1 and route_ok(7,PEER,'g-auto-v7'),'TARGET_NOT_READY')
    # Only fixed hosts, no full catalog re-resolution required.
    data={'rows':[],'genius_ports':list(port_config81.current_ports())}
    for host,_,_ in ENDPOINTS:
        vals,state=pre.resolve_host(host)
        data['rows'].append({'host':host,'addresses':list(vals),'state':state})
    with pilot.profile_lock():
        pilot.check_profile_journals()
        with tempfile.TemporaryDirectory(prefix='genius-ddos-ipv4-',dir='/run') as t:
            p=Path(t);p.chmod(0o755)
            for f in HERE.glob('*.py'):
                shutil.copyfile(f,p/f.name);(p/f.name).chmod(0o644)
            for n,doc in [('warp-endpoint',endpoint+'\n'),('ddos-candidates.json',json.dumps(data,sort_keys=True))]:
                (p/n).write_text(doc);(p/n).chmod(0o644)
            args=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5',
              '--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict',
              '--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18',
              '--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=1200s',
              '/usr/bin/python3','-B',str(p/Path(__file__).name),'--worker']
            passed=False
            with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1) as proc:
                for line in proc.stdout:
                    line=line.rstrip('\r\n')
                    if line.startswith(('R81_DDOS_IPV4_','R81_WARP_ROUTER_LOCK_','R81_EXACT_CLEANUP_API_CONNECTED=','RESULT=')):print(line,flush=True)
                    passed|=line==MARKER
                need(proc.wait(timeout=15)==0 and passed,'IPV4_POLICY_REVIEW')

if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:]==['--worker']:worker()
        else:need(not sys.argv[1:],'INVALID_ARGUMENTS');root()
    except Exception as e:emit('REVIEW',code(e));sys.exit(1)
    finally:
        if '--worker' not in sys.argv:print('ROUTER_CONFIGURATION_WRITES=0; VPS_FIREWALL_WRITES=0; SERVICE_RESTARTS=0; IPV6_CONFIGURATION_WRITES=0; NEW_WARP_REGISTRATIONS=0; PRODUCTION_DDOS_ACTIVATION=NO',flush=True)
