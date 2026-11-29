"""Fresh topology proof for production port policy; no learned IPs."""
import json
import r8125_router_intent as planner
from r8125_router_intent import scopes_v7,foreign_exclusions,preserve_rules,reference_index,resolve_ref,enabled,intent,need

def extend_queries(rd):
    if not any(k=='R8125_LIST' for k,_,_ in rd.QUERIES):
        rd.QUERIES += (('R8125_LIST','/interface/list/member/print','=.proplist=interface,list,disabled,invalid,dynamic'),
            ('R8125_IF_ID','/interface/print','=.proplist=.id,name,type,running,disabled'),
            ('R8125_ADDR','/ip/address/print','=.proplist=.id,address,interface,comment,disabled,dynamic,invalid,actual-interface,network'))
def v7(router,now,endpoint,topo_keys,rule_details):
    topo=router.read((*topo_keys,'R8125_LIST','R8125_IF_ID','R8125_ADDR'))
    verify=router.read(('R8125_LIST','R8125_IF_ID','R8125_ADDR'))
    def stable(rows):return sorted(json.dumps(r,sort_keys=True) for r in rows)
    need(all(stable(topo[k])==stable(verify[k]) for k in verify),'PORT_TOPOLOGY_DRIFT')
    info={}
    kwargs={'allow_inferred':True} if getattr(planner,'BRIDGE_INFERENCE_ABI',0)==1 else {}
    scopes=scopes_v7(now,topo,router.scope(),info,**kwargs)
    if info.get('inferred_bridge_masters'):
        # Only inferred bridges need a second proof of member/WAN topology.
        # A changed topology remains a peer-local review, not a fleet halt.
        proof=router.read(('R67_BRIDGE','R67_DHCPC','R67_VRF','ROUTE'))
        need(all(stable(topo[k])==stable(proof[k]) for k in ('R67_BRIDGE','R67_DHCPC','R67_VRF')),'PORT_BRIDGE_TOPOLOGY_DRIFT')
        def defaults(rs):
            return stable([r for r in rs if enabled(r) and r.get('routing-table')=='main' and r.get('dst-address')=='0.0.0.0/0'])
        need(defaults(now['ROUTE'])==defaults(proof['ROUTE']),'PORT_BRIDGE_WAN_DRIFT')
    ifaces,ids,_=reference_index(topo);rules=[]
    for r in rule_details(now,router.read):
        r=dict(r)
        if enabled(r) and r.get('interface'):
            r['interface']=resolve_ref(r['interface'],ifaces,ids)
            need(r['interface'] is not None,'PORT_RULE_INTERFACE')
        rules.append(r)
    scopes,rule_nets,_,_=preserve_rules(scopes,rules)
    owned={a['id'] for a in router.j['objects'] if a['kind']=='ROUTE'}
    mid={a['id'] for a in router.j['objects'] if a['kind']=='MANGLE'}
    protected=foreign_exclusions(now['ROUTE'],owned,now['ADDR'])
    foreign=[r for r in now['MANGLE'] if enabled(r) and r.get('.id') not in mid]
    need(not any(r.get('chain')=='prerouting' and r.get('action') in ('accept','jump','return') for r in foreign),'PORT_FOREIGN_MANGLE_ORDER')
    other=any(r.get('action')=='mark-connection' for r in foreign)
    return intent(7,router.bid,router.ip,endpoint,scopes,(*protected,*rule_nets),fasttrack=router.j.get('fasttrack'),other_marking=other)
