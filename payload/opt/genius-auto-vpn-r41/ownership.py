"""R16 expected configuration ownership readback; not authority to delete.
No secret key, passwords, arbitrary queries or mutations.
"""
from enrollment import address,public_key,GATEWAY,ENDPOINT,PORT
from one_import import IFACE,TAG

def inspect(rows,peer,server):
    ip=address(peer['ip']); key=public_key(peer['public_key']);server=public_key(server)
    candidates={
        'WG':[r for r in rows['WG'] if r.get('name')==IFACE or r.get('comment')==TAG],
        'PEER':[r for r in rows['PEER'] if r.get('interface')==IFACE or r.get('comment')==TAG],
        'ADDR':[r for r in rows['ADDR'] if r.get('interface')==IFACE or r.get('comment')==TAG],
        'ROUTE':[r for r in rows['ROUTE'] if r.get('gateway')==IFACE or r.get('comment')==TAG],
    }
    expected={
        'WG':dict(name=IFACE,comment=TAG,**{'public-key':key,'disabled':'false'}),
        'PEER':dict(interface=IFACE,comment=TAG,**{'public-key':server,'allowed-address':GATEWAY+'/32','endpoint-address':ENDPOINT,'endpoint-port':str(PORT),'disabled':'false'}),
        'ADDR':dict(interface=IFACE,comment=TAG,address=ip+'/32',disabled='false',dynamic='false'),
        'ROUTE':dict(gateway=IFACE,comment=TAG,**{'dst-address':GATEWAY+'/32','disabled':'false','dynamic':'false','routing-table':'main'}),
    }
    result={kind: ('MATCH' if len(c)==1 and c[0].get('.id','').startswith('*') and all(c[0].get(k)==v for k,v in expected[kind].items()) else 'REVIEW_REQUIRED') for kind,c in candidates.items() if kind!='ROUTE'}
    route=expected['ROUTE'].copy();route.pop('disabled')
    candidates_route=candidates['ROUTE']
    # Dynamic connected route is a dependency, never an owned delete target.
    derived=[r for r in candidates_route if r.get('gateway')==IFACE and r.get('dst-address')==ip+'/32' and r.get('dynamic')=='true' and r.get('connect')=='true' and r.get('routing-table')=='main' and not r.get('comment') and r.get('.id','').startswith('*')]
    explicit=[r for r in candidates_route if r not in derived]
    def route_ok(r):
        return (r.get('.id','').startswith('*') and all(r.get(k)==v for k,v in route.items()) and (r.get('disabled')=='false' or ('disabled' not in r and r.get('active')=='true')) and r.get('active','true')=='true')
    result['ROUTE']='MATCH' if len(explicit)==1 and len(derived)<=1 and route_ok(explicit[0]) else 'REVIEW_REQUIRED'
    return result

def dependency_counts(rows):
    """Advisory fixed-field reference scan; not a comprehensive dependency proof."""
    groups={'FILTER':('in-interface','out-interface'),'MANGLE':('in-interface','out-interface'),'NAT':('in-interface','out-interface'),'RAW':('in-interface','out-interface'),'LIST':('interface',),'BRIDGE':('interface','bridge'),'RULE':('interface',),'QTREE':('parent',),'VRF':('interfaces',),'DHCP':('interface',),'HOTSPOT':('interface',)}
    def matches(v):return IFACE in [x.strip().lstrip('!') for x in v.split(',')]
    counts={n:sum(any(matches(r.get(k,'')) for k in keys) for r in rows[n]) for n,keys in groups.items()}
    lists={r.get('list') for r in rows['LIST'] if matches(r.get('interface','')) and r.get('list')}
    for n in ('FILTER','MANGLE','NAT','RAW'):
        counts[n+'_LIST_REFERENCE']=sum(any(r.get(k,'').lstrip('!') in lists for k in ('in-interface-list','out-interface-list')) for r in rows[n])
    return counts
