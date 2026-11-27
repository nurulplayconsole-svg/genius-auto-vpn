"""Structured RouterOS v7 resource intents, not executable API calls.
Derived from R46 accepted route/mangle/NAT shape. New behavior (drain) is untested live.
"""
from reconcile import canonical,GATEWAY
from enrollment import address
import re,hashlib
WG='genius-auto-vpn-r16'

def resources(bid,ip,prefixes):
    if not re.fullmatch('[0-9a-f]{64}',bid):raise ValueError('BINDING')
    ip=address(ip);prefixes=canonical(prefixes);tag='g47-'+bid[:16];lst=tag+'-dst'
    routes=[dict(dst_address=p,gateway=WG,routing_table=tag,comment=tag+'-r-'+hashlib.sha256(p.encode()).hexdigest()[:16]) for p in prefixes]
    mangle=[];nat=[]
    for proto in ('tcp','udp'):
        mangle.append({'chain':'prerouting','action':'mark-connection','in-interface-list':'LAN','dst-address-type':'!local','connection-state':'new','connection-mark':'no-mark','new-connection-mark':tag,'dst-address-list':lst,'protocol':proto,'passthrough':'true','comment':tag+'-conn-'+proto})
        # Established marked packets must not depend on latest destination list.
        mangle.append({'chain':'prerouting','action':'mark-routing','in-interface-list':'LAN','dst-address-type':'!local','connection-mark':tag,'new-routing-mark':tag,'protocol':proto,'passthrough':'false','comment':tag+'-route-'+proto})
        nat.append({'chain':'srcnat','action':'src-nat','out-interface':WG,'connection-mark':tag,'protocol':proto,'to-addresses':ip,'comment':tag+'-nat-'+proto})
    return {'tag':tag,'table':{'name':tag,'fib':'true'},'routes':routes,'mangle':mangle,'nat':nat,'peer_allowed':(GATEWAY,*prefixes),'list':lst,'fasttrack_exclusion':'!'+tag,'requires_existing_rule_review':True,'admission_initially_empty':True,'execute':False}
