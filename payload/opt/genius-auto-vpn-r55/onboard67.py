"""Production-only, read-only topology proof and scoped v7 onboarding.
The legacy stage/cleanup ownership policy is NOT relaxed. No new IP feed,
router command, credential or external lookup is introduced here.
"""
import copy, hashlib, ipaddress, re
import ownership_read as rd
from ownership import inspect
from one_import import IFACE,TAG
from enrollment import POOL,ENDPOINT,PUBLIC_IPV4
from reconcile import ReviewRequired,canonical
from router_executor import preflight as legacy_preflight, resource_specs as legacy_specs

EXTRA=(
 ('R67_IF','/interface/print','=.proplist=name,type,running,disabled'),
 ('R67_DHCPC','/ip/dhcp-client/print','=.proplist=interface,disabled,status,invalid'),
 ('R67_DHCPS','/ip/dhcp-server/print','=.proplist=interface,disabled,invalid'),
 ('R67_HS','/ip/hotspot/print','=.proplist=interface,disabled,invalid'),
 ('R67_BRIDGE','/interface/bridge/port/print','=.proplist=interface,bridge,disabled,invalid'),
 ('R67_VRF','/ip/vrf/print','=.proplist=name,interfaces,disabled'),
 ('R67_RULE','/routing/rule/print','=.proplist=.id,disabled,dynamic,invalid,action,src-address,dst-address,interface,routing-mark,table,comment,min-prefix'),
)
# Fixed read-only queries; importing this module into a new worker extends
# the same allowlist used by its already identity-bound transport.
if not any(k=='R67_IF' for k,_,_ in rd.QUERIES):
    rd.QUERIES += EXTRA
TOPO=tuple(k for k,_,_ in EXTRA if k!='R67_RULE')
LEGACY={'list':'LAN'}
ALLOWED_IF_TYPES={'bridge','ether','vlan','bonding','wlan','wifi'}

def need(ok,reason):
    if not ok:raise ReviewRequired(reason)

def ipnet(a):
    try:return ipaddress.IPv4Interface(a).network
    except (ValueError,TypeError):raise ReviewRequired('ADDRESS_READBACK') from None

def enabled(row):
    return row.get('disabled','false')=='false' and row.get('invalid','false')=='false'

def id_ok(r):
    return bool(re.fullmatch(r'\*[0-9a-fA-F]+',r.get('.id','')))

def ownership_projection(rows,peer,server):
    """Only ignore uniquely verified unrelated static aliases and their own
    kernel-generated connected routes. Preserve all TAG claims, other peers,
    explicit routes, collisions and all addresses for overlap checks."""
    out=copy.deepcopy(rows);aliases={}
    for kind in ('ADDR','ROUTE'):
        ids=[r.get('.id') for r in rows[kind]]
        need(len(ids)==len(set(ids)),'MANAGEMENT_ROW_ID_COLLISION')
    for r in rows['ADDR']:
        if r.get('interface')!=IFACE or r.get('comment')==TAG:continue
        need(id_ok(r) and r.get('dynamic')=='false' and r.get('disabled')=='false','MANAGEMENT_ALIAS_REVIEW')
        n=ipnet(r.get('address'))
        need(n.prefixlen>0 and not n.overlaps(POOL) and ipaddress.IPv4Address(PUBLIC_IPV4) not in n
             and not any(n.overlaps(x) for x in aliases.values()),'MANAGEMENT_ALIAS_OVERLAP')
        need(r['.id'] not in aliases,'MANAGEMENT_ALIAS_DUPLICATE')
        aliases[r['.id']]=n
    out['ADDR']=[r for r in out['ADDR'] if r.get('.id') not in aliases]
    removed=set();seen=set()
    for r in rows['ROUTE']:
        if r.get('gateway')!=IFACE or r.get('comment'):continue
        match=[n for n in aliases.values() if r.get('dst-address')==str(n)]
        if not match:continue
        # A static user route or an unresolved route is NOT a derived alias.
        need(id_ok(r) and r.get('dynamic')=='true' and r.get('connect')=='true'
             and r.get('routing-table')=='main' and r.get('active')=='true'
             and r.get('inactive','false')=='false' and r.get('disabled','false')=='false'
             and r.get('immediate-gw',IFACE)==IFACE and match[0] not in seen
             and r['.id'] not in removed,'MANAGEMENT_ALIAS_ROUTE_REVIEW')
        seen.add(match[0]);removed.add(r['.id'])
    out['ROUTE']=[r for r in out['ROUTE'] if r.get('.id') not in removed]
    need(all(x=='MATCH' for x in inspect(out,peer,server).values()),'MANAGEMENT_OWNERSHIP')
    return out

def legacy_members(rows):
    return sorted({r.get('interface','') for r in rows['LIST'] if r.get('list')=='LAN'})

def legacy_ok(rows):
    members=legacy_members(rows)
    return bool(members) and all(x and x!=IFACE for x in members)

def good_name(v):
    return isinstance(v,str) and 0<len(v)<=128 and not v.startswith(('*','!')) and all(32<=ord(c)<127 for c in v) and ',' not in v

def inferred_interfaces(rows,topo):
    """Positive customer-facing proof: active DHCP server or Hotspot on an
    addressed, enabled, supported L3 interface. Not an interface-name guess.
    Exclude bound DHCP uplinks, default-route egress, tunnel and bridge ports.
    Unknown custom VRF or ambiguous candidate is review, not a broad fallback.
    """
    ifaces={}
    for r in topo['R67_IF']:
        n=r.get('name')
        need(good_name(n) and n not in ifaces,'LAN_INTERFACE_READBACK')
        ifaces[n]=r
    vrfs=topo['R67_VRF']
    need(len(vrfs)==1 and vrfs[0].get('name','main')=='main'
         and vrfs[0].get('interfaces')=='all' and enabled(vrfs[0]),'LAN_VRF_REVIEW')
    nets={}
    for r in rows['ADDR']:
        if not enabled(r):continue
        i=r.get('interface','')
        n=ipnet(r.get('address'))
        if n.prefixlen<32 and r.get('dynamic')=='false':
            nets.setdefault(i,[]).append(n)
    wan=set()
    for r in rows['LIST']:
        if r.get('list','').casefold()=='wan':wan.add(r.get('interface'))
    for r in topo['R67_DHCPC']:
        if enabled(r) and r.get('status')=='bound':wan.add(r.get('interface'))
        elif enabled(r) and not r.get('status'):
            wan.add(r.get('interface')) # ambiguous client, never assume LAN
    for r in rows['ROUTE']:
        if r.get('dst-address')!='0.0.0.0/0' or not enabled(r):continue
        # Check both configured and resolved next hop, including multipath.
        for key in ('gateway','immediate-gw'):
            for g in r.get(key,'').split(','):
                g=g.strip().split('@',1)[0]
                if '%' in g:
                    raw,iface=g.split('%',1);wan.add(iface);g=raw
                if g in ifaces:wan.add(g)
                else:
                    try:a=ipaddress.IPv4Address(g)
                    except ValueError:continue
                    for i,ns in nets.items():
                        if any(a in n for n in ns):wan.add(i)
    ports={}
    for r in topo['R67_BRIDGE']:
        if enabled(r):
            ports[r.get('interface')]=r.get('bridge')
    # A bridge that includes an identified WAN port is not a safe LAN.
    wan|={b for p,b in ports.items() if p in wan}
    positive={r.get('interface') for k in ('R67_DHCPS','R67_HS') for r in topo[k]
              if enabled(r) and r.get('disabled')=='false'}
    need(positive and len(positive)<=8,'LAN_EVIDENCE_REQUIRED')
    chosen=[]
    for i in sorted(positive,key=str):
        r=ifaces.get(i,{})
        need(good_name(i) and i!=IFACE and i not in wan and i not in ports
             and r.get('type') in ALLOWED_IF_TYPES and r.get('disabled')=='false'
             and r.get('running')=='true' and bool(nets.get(i)),
             'LAN_AMBIGUOUS_OR_UPLINK')
        # Overlapping management/other LAN prefixes make automatic routing
        # ambiguous. Non-RFC1918 local links are allowed, not auto-targeted.
        need(not any(n.overlaps(POOL) for n in nets[i]),'LAN_MANAGEMENT_OVERLAP')
        need(not any(a.overlaps(b) for j in chosen for a in nets[i] for b in nets[j]),'LAN_SUBNET_OVERLAP')
        chosen.append(i)
    need(bool(chosen),'LAN_EVIDENCE_REQUIRED')
    return chosen

def inferred_scope(rows,topo):
    interfaces=inferred_interfaces(rows,topo)
    sources={}
    for i in interfaces:
        ns=[ipnet(r['address']) for r in rows['ADDR']
            if r.get('interface')==i and enabled(r) and r.get('dynamic')=='false'
            and ipnet(r['address']).prefixlen<32]
        sources[i]=[str(x) for x in ipaddress.collapse_addresses(ns)]
        need(bool(sources[i]),'LAN_SOURCE_PROOF_REQUIRED')
    need(sum(map(len,sources.values()))<=32,'LAN_SOURCE_SCOPE_LIMIT')
    return {'interfaces':interfaces,'sources':sources}

def scope_for(rows,read):
    if legacy_ok(rows):return dict(LEGACY)
    need(not legacy_members(rows),'LAN_REVIEW')
    return inferred_scope(rows,read(TOPO))

def validate_scope(rows,read,scope):
    if scope==LEGACY:
        need(legacy_ok(rows),'LAN_DRIFT');return
    need(isinstance(scope,dict),'LAN_DRIFT')
    if set(scope)=={'interfaces'}:
        # Any older R67 journal retains its original interface-only selectors.
        need(inferred_interfaces(rows,read(TOPO))==scope['interfaces'],'LAN_DRIFT')
    else:
        need(inferred_scope(rows,read(TOPO))==scope,'LAN_SOURCE_DRIFT')

def rule_details(rows,read):
    if not rows['RULE']:return []
    rules=read(('R67_RULE',))['R67_RULE']
    old={r.get('.id'):r for r in rows['RULE']}
    new={r.get('.id'):r for r in rules}
    need(len(old)==len(rows['RULE'])==len(new)==len(rules) and set(old)==set(new)
         and all(id_ok(r) for r in rules)
         and all(all(new[i].get(k)==v for k,v in row.items()) for i,row in old.items()),
         'ROUTING_RULE_READBACK_DRIFT')
    return rules

def validate_rules(rows,read,scope,targets):
    """Keep existing rules intact. Accept explicitly disabled/invalid rules, or
    active rules demonstrably disjoint by destination, ingress or enforced source.
    Never treat missing API fields, unknown table IDs or priority as proof."""
    nets=[ipaddress.IPv4Network(p) for p in canonical(targets)]
    for r in rule_details(rows,read):
        if r.get('disabled')=='true' or r.get('invalid')=='true':continue
        if r.get('action') not in ('lookup','lookup-only-in-table','drop','unreachable'):
            raise ReviewRequired('ROUTING_RULE_ACTION_REVIEW')
        d=r.get('dst-address','')
        if d:
            try:n=ipaddress.IPv4Network(d,strict=False)
            except ValueError:raise ReviewRequired('ROUTING_RULE_DESTINATION_REVIEW') from None
            if not any(n.overlaps(x) for x in nets):continue
        i=r.get('interface','')
        if 'interfaces' in scope and good_name(i) and i not in scope['interfaces']:
            continue
        src=r.get('src-address','')
        if src and 'sources' in scope:
            try:n=ipaddress.IPv4Network(src,strict=False)
            except ValueError:raise ReviewRequired('ROUTING_RULE_SOURCE_REVIEW') from None
            # Only use this proof for the actual src-address match installed on
            # BOTH connection and route-mark rules. Interface-only legacy
            # scopes do not have a source restriction and cannot use it.
            if not any(n.overlaps(ipaddress.IPv4Network(t))
                       for v in scope['sources'].values() for t in v):
                continue
        raise ReviewRequired('ROUTING_RULE_OVERLAP')

def specs(bid,ip,prefixes,scope):
    r,ss=legacy_specs(bid,ip,prefixes)
    if scope==LEGACY:return r,ss
    need(isinstance(scope,dict) and set(scope) in ({'interfaces'},{'interfaces','sources'}) and
         isinstance(scope['interfaces'],list) and 1<=len(scope['interfaces'])<=8 and
         len(set(scope['interfaces']))==len(scope['interfaces']) and
         all(good_name(i) and i!=IFACE for i in scope['interfaces']),'LAN_SCOPE')
    old=r['mangle'];r['mangle']=[]
    sources=scope.get('sources')
    if sources is not None:
        need(isinstance(sources,dict) and set(sources)==set(scope['interfaces']) and
             all(isinstance(ns,list) and ns and ns==[str(n) for n in ipaddress.collapse_addresses(
               [ipaddress.IPv4Network(x) for x in ns])] and
               all(ipaddress.IPv4Network(x).prefixlen>0 for x in ns)
               for ns in sources.values()) and sum(map(len,sources.values()))<=32,'LAN_SOURCE_SCOPE')
    for i in scope['interfaces']:
        for src in (sources[i] if sources is not None else [None]):
            suffix=hashlib.sha256((i if src is None else i+'\0'+src).encode()).hexdigest()[:12]
            for m in old:
                x=dict(m);x.pop('in-interface-list');x['in-interface']=i
                if src is not None:x['src-address']=src
                x['comment']+='-'+suffix;r['mangle'].append(x)
    need(len({m['comment'] for m in r['mangle']})==len(r['mangle']),'LAN_TAG_COLLISION')
    return r,[(k,f) for k,f in ss if k!='MANGLE']+[('MANGLE',dict(m,disabled='false')) for m in r['mangle']]

def preflight(rows,read,p,server,bid,prefixes):
    projected=ownership_projection(rows,p,server)
    scope=scope_for(rows,read)
    validate_rules(rows,read,scope,prefixes)
    # Only the local projection is changed; no router-side list/rule edits.
    projected['RULE']=[]
    if scope!=LEGACY:projected['LIST']=projected['LIST']+[{'list':'LAN','interface':i} for i in scope['interfaces']]
    # Legacy local-overlap check must include ALL addresses (including alias).
    for a in rows['ADDR']:
        if not enabled(a):continue
        n=ipnet(a.get('address'))
        need(not any(n.overlaps(ipaddress.IPv4Network(t)) for t in prefixes),'LOCAL_OVERLAP')
    _,_,ft,nat=legacy_preflight(projected,p,server,bid,prefixes)
    r,ss=specs(bid,p['ip'],prefixes,scope)
    return r,ss,ft,nat,scope
