#!/usr/bin/env python3
"""R81.25B: deterministic, inert RouterOS port-route resource planner.

Only configured infrastructure networks and routes are read. Never learn an
observed destination, emit credentials, or execute a command. The resulting
resource shapes still require the production lifecycle/host ownership changes.
"""
import hashlib
import ipaddress as ip
import re

from r8125_port_policy import PORTS, exclusions, PROTOCOLS
from port_config81 import current_ports

WG='genius-auto-vpn-r16'
PPP='genius-l2tp-r70'
BRIDGE_INFERENCE_ABI=1

def need(ok,code):
    if not ok:raise ValueError(code)

def enabled(r):
    return r.get('disabled','false')=='false' and r.get('invalid','false')=='false'

def name(n):
    # These are RouterOS API attribute values, not shell/CLI fragments.
    # UTF-8 literal names are allowed; control and negation/ID prefixes are not.
    return isinstance(n,str) and 0<len(n.encode())<=128 and no_wire_controls(n) and not n.startswith(('*','!'))

def no_wire_controls(n):
    return all(ord(c)>=32 and not 127<=ord(c)<=159 for c in n)

def id_key(s):
    return s.upper() if isinstance(s,str) and re.fullmatch(r'\*[0-9a-fA-F]+',s) else s

def reference_index(topo):
    """Read-back name/ID mapping, not an assumed RouterOS identifier."""
    basic=topo['R67_IF'];detail=topo.get('R8125_IF_ID')
    ifaces={r['name']:r for r in basic}
    need(len(ifaces)==len(basic),'V7_INTERFACE_DUPLICATE')
    if detail is None:return ifaces,{},False
    keys=('name','type','running','disabled')
    def projection(rows):
        return sorted(tuple(r.get(k,'') for k in keys) for r in rows)
    need(projection(basic)==projection(detail),'V7_INTERFACE_SNAPSHOT_DRIFT')
    ids={}
    for row in detail:
        x=id_key(row.get('.id'))
        need(isinstance(x,str) and x and x not in ids,'V7_INTERFACE_ID_READBACK')
        ids[x]=row['name']
    return ifaces,ids,True

def resolve_ref(ref,ifaces,ids):
    if ref in ifaces:return ref
    return ids.get(id_key(ref))

def safe_selector(n):
    # Exact printable names are a single structured API attribute, including
    # when a literal name contains a comma. No CLI string is constructed.
    need(isinstance(n,str) and bool(n),'V7_SCOPE_NAME_EMPTY')
    need(len(n.encode())<=128,'V7_SCOPE_NAME_LENGTH')
    need(no_wire_controls(n),'V7_SCOPE_NAME_WIRE_CONTROL')
    need(not n.startswith(('!','*')),'V7_SCOPE_NAME_RESERVED_PREFIX')
    return n

def subtract(base,excluded):
    result=[ip.IPv4Network(x) for x in base]
    for cut in ip.collapse_addresses(ip.IPv4Network(x) for x in excluded):
        nxt=[]
        for net in result:
            if not net.overlaps(cut):nxt.append(net)
            elif cut.subnet_of(net) and cut!=net:nxt.extend(net.address_exclude(cut))
        result=nxt
    return tuple(str(x) for x in ip.collapse_addresses(result))

def foreign_exclusions(routes,owned,addresses):
    """All configured local and specific foreign prefixes, even inactive routes.
    An exact journal-owned feed route is the only route allowed to be ignored.
    """
    nets=[ip.IPv4Interface(a['address']).network for a in addresses if enabled(a)]
    for row in routes:
        if not enabled(row) or row.get('.id') in owned:continue
        n=ip.IPv4Network(row['dst-address'],strict=False)
        if n.prefixlen:nets.append(n)
    return tuple(str(x) for x in ip.collapse_addresses(nets))

def scopes_v7(rows,topo,scope,diagnostics=None,*,allow_inferred=False):
    legacy=scope=={'list':'LAN'}
    # A pre-R67 LAN interface list can legitimately contain many physical
    # ports, unlike an inferred R67 scope (which is limited to eight L3
    # interfaces). Read its complete flags and distinguish routed L3 ingress
    # from positively proven, unnumbered L2 members.
    members=topo.get('R8125_LIST',rows['LIST'])
    if 'R8125_LIST' in topo:
        need(sorted((r.get('list',''),r.get('interface','')) for r in members)==
             sorted((r.get('list',''),r.get('interface','')) for r in rows['LIST']),'V7_LIST_DRIFT')
    ifaces,ids,complete=reference_index(topo)
    # Older member rows may contain a RouterOS internal ID instead of a
    # name. Resolve against the complete stable readback. An orphan ID has
    # no current interface to select; never delete or route to such a member.
    if diagnostics is None:diagnostics={}
    diagnostics.update({'resolved_id_members':0,'orphan_id_members':0,
                        'skipped_inactive_members':0,'literal_comma_members':0,
                        'protected_unresolved_addresses':0,
                        'actual_interface_address_mappings':0,
                        'skipped_down_interfaces':0,'skipped_loopback_interfaces':0,
                        'skipped_foreign_wireguard_interfaces':0,
                        'orphan_topology_references':0,'inferred_bridge_masters':0})
    def orphan(ref):
        return complete and isinstance(ref,str) and bool(re.fullmatch(r'\*[0-9A-Fa-f]+',ref)) and resolve_ref(ref,ifaces,ids) is None
    def list_refs(label):
        found=set()
        for m in members:
            if (m.get('list')!='LAN' if label=='lan' else m.get('list','').casefold()!=label):continue
            if not enabled(m):
                diagnostics['skipped_inactive_members']+=1
                continue
            ref=m.get('interface','')
            dev=resolve_ref(ref,ifaces,ids)
            if dev is None:
                need(orphan(ref),'V7_LIST_REFERENCE_UNRESOLVED')
                diagnostics['orphan_id_members']+=1
                continue
            if dev!=ref:diagnostics['resolved_id_members']+=1
            if ',' in dev:diagnostics['literal_comma_members']+=1
            found.add(dev)
        return found
    if legacy:
        interfaces=sorted(list_refs('lan'))
        need(0<len(interfaces)<=128,'V7_LAN_LIST_COUNT')
    else:
        interfaces=scope['interfaces']
        need(0<len(interfaces)<=8,'V7_EXPLICIT_SCOPE_COUNT')
        need(len(set(interfaces))==len(interfaces) and all(name(i) and i in ifaces for i in interfaces),
             'V7_EXPLICIT_INTERFACE_REVIEW')
    vrfs=topo['R67_VRF']
    need(len(vrfs)==1 and vrfs[0].get('name','main')=='main' and vrfs[0].get('interfaces')=='all'
         and enabled(vrfs[0]),'V7_VRF')
    # RouterOS may retain invalid/dormant IPv4 address objects, and an
    # address configured on a bridge port can actually belong to the bridge.
    # Only actual-interface gives positive L3 proof. Unresolved addresses
    # remain protected by foreign_exclusions(), never become LAN selectors.
    detail=topo.get('R8125_ADDR',rows['ADDR'])
    if 'R8125_ADDR' in topo:
        keys=('.id','address','interface','disabled','dynamic','comment')
        def address_projection(items):
            return sorted(tuple(a.get(k,'') for k in keys) for a in items)
        need(address_projection(detail)==address_projection(rows['ADDR']),'V7_ADDRESS_SNAPSHOT_DRIFT')
    allnets={};staticnets={};unknown=[]
    for a in detail:
        if not enabled(a):continue
        net=ip.IPv4Interface(a['address']).network
        ref=a.get('actual-interface') or a.get('interface','')
        dev=resolve_ref(ref,ifaces,ids)
        if dev is None:
            unknown.append(net)
            diagnostics['protected_unresolved_addresses']+=1
            continue
        if a.get('actual-interface') and a['actual-interface']!=a.get('interface'):
            diagnostics['actual_interface_address_mappings']+=1
        allnets.setdefault(dev,[]).append(net)
        if a.get('dynamic')=='false' and net.prefixlen<32:
            staticnets.setdefault(dev,[]).append(net)
    wan=list_refs('wan')
    for d in topo['R67_DHCPC']:
        if not enabled(d):continue
        dev=resolve_ref(d['interface'],ifaces,ids)
        if dev is None and orphan(d['interface']):
            diagnostics['orphan_topology_references']+=1
            continue
        need(dev is not None,'V7_DHCP_INTERFACE_UNRESOLVED')
        wan.add(dev)
    main_default=[r for r in rows['ROUTE'] if enabled(r) and r.get('active')=='true'
                  and r.get('routing-table')=='main' and r.get('dst-address')=='0.0.0.0/0']
    need(bool(main_default),'V7_MAIN_DEFAULT')
    for r in main_default:
        hops=set();explicit=set();unknown_next_hop=False
        for key in ('gateway','immediate-gw'):
            for value in r.get(key,'').split(','):
                value=value.strip().split('@',1)[0]
                if '%' in value:
                    value,dev=value.split('%',1)
                    resolved=resolve_ref(dev,ifaces,ids)
                    if resolved is not None:hops.add(resolved);explicit.add(resolved)
                resolved=resolve_ref(value,ifaces,ids)
                if resolved is not None:hops.add(resolved);explicit.add(resolved)
                else:
                    try:a=ip.IPv4Address(value)
                    except ValueError:continue
                    hops|={dev for dev,ns in allnets.items() if any(a in n for n in ns)}
                    unknown_next_hop|=any(a in n for n in unknown)
        # Unresolved/ambiguous egress is not a reason to broaden LAN matching.
        need(hops and WG not in hops,'V7_WAN_PROOF')
        # For an unresolved network that overlaps the gateway, accept only
        # a single explicitly resolved next hop, not ambiguous multipath.
        need(not unknown_next_hop or (len(explicit)==1 and
             all(',' not in r.get(k,'') for k in ('gateway','immediate-gw'))),
             'V7_UNKNOWN_ADDRESS_WAN_OVERLAP')
        wan|=hops
    bridge={}
    for m in topo['R67_BRIDGE']:
        if not enabled(m):continue
        dev=resolve_ref(m['interface'],ifaces,ids);master=resolve_ref(m['bridge'],ifaces,ids)
        if dev is None and orphan(m['interface']):
            diagnostics['orphan_topology_references']+=1
            continue
        need(dev is not None and master is not None and dev not in bridge,'V7_BRIDGE_REFERENCE_REVIEW')
        bridge[dev]=master
    wan|={b for n,b in bridge.items() if n in wan}
    # A legacy LAN list can contain every physical L2 port but omit its
    # master. Resolve that omission ONLY when the complete, identity-read
    # topology proves a pure LAN bridge and a real static L3 source there.
    # Do not edit RouterOS interface lists or infer any explicit scope.
    if legacy:
        original=set(interfaces)
        inferred={bridge[n] for n in original if n in bridge
                  and not allnets.get(n) and bridge[n] not in original}
        for master in sorted(inferred):
            children={n for n,b in bridge.items() if b==master}
            need(allow_inferred and complete and 'R8125_LIST' in topo and 'R8125_ADDR' in topo
                 and not diagnostics['orphan_topology_references']
                 and children and children<=original
                 and master not in bridge and master not in wan and master!=WG
                 and ifaces[master].get('type')=='bridge' and enabled(ifaces[master])
                 and ifaces[master].get('running')=='true' and staticnets.get(master)
                 and all(n!=WG and n not in wan and not allnets.get(n)
                         and ifaces[n].get('type') in ('ether','wlan','wifi','vlan','bonding')
                         and enabled(ifaces[n]) for n in children),
                 'V7_UNPROVEN_BRIDGE_MASTER')
        interfaces=sorted(original|inferred)
        diagnostics['inferred_bridge_masters']=len(inferred)
    result=[];l2=[]
    for dev in interfaces:
        r=ifaces[dev]
        need(dev not in wan and dev!=WG and bridge.get(dev) not in wan,'V7_LAN_WAN_OVERLAP')
        if legacy and dev in bridge and not allnets.get(dev):
            # A bridge slave is not a separate routed source. Its master
            # must itself be listed and positively proven below.
            need(bridge[dev] in interfaces and bridge[dev]!=dev,'V7_UNPROVEN_BRIDGE_MASTER')
            l2.append((dev,bridge[dev]));continue
        if legacy and (not enabled(r) or r.get('running')=='false'):
            # No current forwarded ingress; configured prefixes stay
            # protected. Re-evaluate when the link returns.
            diagnostics['skipped_down_interfaces']+=1
            continue
        if legacy and r.get('type')=='loopback' and dev not in bridge:
            diagnostics['skipped_loopback_interfaces']+=1
            continue
        # A legacy LAN list can also include an unrelated WG tunnel for
        # INPUT/management access. Do not extend the new port-only policy
        # to that tunnel: its inner source addresses are not ordinary LAN
        # clients. Preserve its configured addresses and specific routes as
        # destination exclusions. The owned VPN and any WAN overlap are
        # still rejected above; an explicit scope remains strictly proven.
        # A static routed subnet on a foreign WG is not silently excluded:
        # that scope requires a deliberate policy decision.
        if legacy and r.get('type')=='wg' and dev not in bridge and not staticnets.get(dev):
            diagnostics['skipped_foreign_wireguard_interfaces']+=1
            continue
        safe_selector(dev)
        typ=r.get('type','')
        diagnostics['scope_blocked']={'type':typ if re.fullmatch(r'[A-Za-z0-9_-]{1,32}',typ) else 'unknown',
            'running':r.get('running')=='true','enabled':enabled(r),'bridge_slave':dev in bridge,
            'configured_l3':len(allnets.get(dev,[])),'static_l3':len(staticnets.get(dev,[]))}
        need(dev not in bridge and enabled(r) and r.get('running')=='true'
             and r.get('type') in ('bridge','ether','vlan','bonding','wlan','wifi'),'V7_LAN_INTERFACE_REVIEW')
        nets=staticnets.get(dev,[])
        ns=tuple(str(n) for n in ip.collapse_addresses(nets))
        need(ns and not any(ip.IPv4Network(n).overlaps(ip.IPv4Network('10.253.246.0/24')) for n in ns),'V7_LAN_SOURCE')
        if 'sources' in scope:need(list(ns)==scope['sources'].get(dev),'V7_SCOPE_DRIFT')
        need(not any(ip.IPv4Network(n).overlaps(ip.IPv4Network(old)) for _,old in result for n in ns),'V7_LAN_SUBNET_OVERLAP')
        result.extend((dev,n) for n in ns)
        diagnostics.pop('scope_blocked',None)
    need(all(master in {dev for dev,_ in result} for _,master in l2),'V7_UNPROVEN_BRIDGE_MASTER')
    need(0<len(result)<=(64 if legacy else 32),'V7_SCOPE_LIMIT')
    return tuple(result)

def preserve_rules(scopes,rules):
    """Never override a foreign policy rule with a broad mangle route.
    Destination-defined policies become exclusions. Source-only policies
    remove the corresponding LAN source slices from the new feature only.
    Rules with unknown semantics require review instead of a blind override.
    """
    kept=list(scopes);destinations=[];source_excluded=0;foreign=0
    for r in rules:
        if not enabled(r):continue
        need(r.get('action') in ('lookup','lookup-only-in-table','drop','unreachable'),'RULE_ACTION')
        if r.get('routing-mark') not in (None,'','main'):continue
        iface=r.get('interface','')
        need(not iface or name(iface),'RULE_INTERFACE')
        try:src=ip.IPv4Network(r.get('src-address') or '0.0.0.0/0',strict=False)
        except ValueError:raise ValueError('RULE_SOURCE') from None
        try:dst=ip.IPv4Network(r.get('dst-address') or '0.0.0.0/0',strict=False)
        except ValueError:raise ValueError('RULE_DEST') from None
        matching=[(n,s) for n,s in kept if (not iface or n==iface) and ip.IPv4Network(s).overlaps(src)]
        if not matching:continue
        foreign+=1
        if dst.prefixlen:
            destinations.append(str(dst));continue
        new=[]
        for n,s in kept:
            if (n,s) in matching:
                source_excluded+=1
                new.extend((n,x) for x in subtract((s,),(str(src),)))
            else:new.append((n,s))
        kept=new
    need(kept and len(kept)<=64,'FOREIGN_POLICY_COVERS_LAN')
    return tuple(kept),tuple(destinations),source_excluded,foreign

def chunks(values,n=12):
    return tuple(','.join(map(str,values[i:i+n])) for i in range(0,len(values),n))

def intent(version,identity,peer,endpoint,scopes,protected,*,fasttrack=None,other_marking=False):
    need(version in (6,7),'VERSION')
    need(isinstance(identity,str) and re.fullmatch('[a-f0-9]{12,64}',identity),'IDENTITY')
    peer=str(ip.IPv4Address(peer));tag='g8125-'+hashlib.sha256((str(version)+':'+identity).encode()).hexdigest()[:12]
    need(0<len(scopes)<=64 and all(name(dev) and ip.IPv4Network(src).prefixlen>0 for dev,src in scopes),'SOURCE_SCOPE')
    need(len(set(scopes))==len(scopes),'SOURCE_DUPLICATE')
    if fasttrack is not None:
        need(version==7 and not other_marking,'FOREIGN_CONNECTION_MARK_FASTTRACK_REVIEW')
        need(fasttrack.get('connection-mark','')=='no-mark' or fasttrack.get('connection-mark','').startswith('!g47-'),'FASTTRACK_REVIEW')
    cuts=tuple(str(n) for n in exclusions(endpoint, foreign_routes=protected))
    allowed=subtract(('0.0.0.0/0',),cuts)
    need(0<len(allowed)<=2048,'PROTECTED_COVERAGE_LIMIT')
    lst=tag+'-admit'
    iface=WG if version==7 else PPP
    resources=[]
    configured=current_ports()
    if version==7:resources.append(('TABLE',{'name':tag,'fib':'true'}))
    route={'dst-address':'0.0.0.0/0','gateway':iface,'comment':tag+'-route','disabled':'true'}
    route['routing-table' if version==7 else 'routing-mark']=tag
    resources.append(('ROUTE',route))
    for dev,src in scopes:
        suffix=hashlib.sha256((dev+'\0'+src).encode()).hexdigest()[:12]
        common={'chain':'prerouting','in-interface':dev,'src-address':src,'dst-address-type':'!local','disabled':'true'}
        for proto in PROTOCOLS:
            for i,ports in enumerate(chunks(configured)):
                resources.append(('MANGLE',dict(common,action='mark-connection',protocol=proto,
                    **{'connection-state':'new','connection-mark':'no-mark','new-connection-mark':tag,
                       'dst-address-list':lst,'dst-port':ports,'passthrough':'true',
                       'comment':f'{tag}-conn-{suffix}-{proto}-{i}'})))
            resources.append(('MANGLE',dict(common,action='mark-routing',protocol=proto,
                **{'connection-mark':tag,'new-routing-mark':tag,'passthrough':'false',
                   'comment':f'{tag}-route-{suffix}-{proto}'})))
    if version==7:
        for proto in PROTOCOLS:
            resources.append(('NAT',{'chain':'srcnat','action':'src-nat','out-interface':WG,
                'connection-mark':tag,'protocol':proto,'to-addresses':peer,'comment':tag+'-nat-'+proto,'disabled':'true'}))
    need(len({(k,r.get('comment',r.get('name'))) for k,r in resources})==len(resources),'RESOURCE_COLLISION')
    return {'resources':resources,'timed_static_admission_prefixes':allowed,'protected_networks':cuts,
            'lease_list':lst,'separate_mark':tag,'wg_allowed_address_change_required':version==7,
            'fasttrack_change_required':fasttrack is not None and fasttrack.get('connection-mark')!='no-mark',
            'existing_prefix_path_unchanged':True,'execute':False}

def summary(plan):
    return {'candidate_resources':len(plan['resources']),
            'mangle_rules':sum(k=='MANGLE' for k,_ in plan['resources']),
            'protected_networks':len(plan['protected_networks']),
            'static_admission_prefixes':len(plan['timed_static_admission_prefixes']),
            'wg_allowed_address_change_required':plan['wg_allowed_address_change_required'],
            'fasttrack_change_required':plan['fasttrack_change_required'],
            'execute':False}
