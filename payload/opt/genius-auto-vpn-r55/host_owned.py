"""Root gate resource lifecycle. Current live entrypoint is intentionally unarmed.
Never adds to r36_armed, never modifies persisted guard, never accepts nft text
from an unprivileged caller. All mutations are fixed generated batches.
"""
import ipaddress,re
from copy import deepcopy
from host_plan import TABLE,identity,create_intent,replace_intent,LEASE
from gate_attest import normalize
from reconcile import canonical,ReviewRequired

def expected_rules(bid,ip):
    prefix='insert rule '+TABLE+' forward '
    return [normalize(x[len(prefix):].replace('ct mark 0 ','ct mark 0x00000000 ')) for x in create_intent(bid,ip).splitlines() if x.startswith(prefix)]

def contents(rows,name):
    matches=[x['set'] for x in rows if x.get('set',{}).get('name')==name]
    if len(matches)!=1:raise ReviewRequired('SET_READBACK')
    s=matches[0]
    external=[x['element'] for x in rows if 'element' in x]
    if any(x.get('name')!=name or x.get('family')!='inet' or x.get('table')!='genius_auto_vpn_r8' for x in external):raise ReviewRequired('ELEMENT_READBACK')
    out=list(s.get('elem',[]))
    for x in external:out.extend(x.get('elem',[]))
    return out

def timed_coverage(elements,lease):
    nets=[]
    for x in elements:
        if not isinstance(x,dict) or set(x)!={'elem'}:raise ReviewRequired('UNTIMED_OR_UNKNOWN_ELEMENT')
        e=x['elem']
        if set(e)-{'val','timeout','expires'} or not {'val','timeout','expires'}<=set(e):raise ReviewRequired('ELEMENT_METADATA')
        timeout,expires=e['timeout'],e['expires']
        # nft JSON versions may represent seconds or milliseconds; accept only
        # a value consistent with the exact requested lease and finite expiry.
        if type(timeout) is not int or type(expires) is not int or timeout not in (lease,lease*1000) or not 0<expires<=timeout:raise ReviewRequired('ELEMENT_LEASE')
        v=e['val']
        if isinstance(v,str):nets.append(ipaddress.IPv4Network(v,strict=True))
        elif isinstance(v,dict) and set(v)=={'prefix'}:
            p=v['prefix']
            if set(p)!={'addr','len'}:raise ReviewRequired('ELEMENT_PREFIX')
            nets.append(ipaddress.IPv4Network((p['addr'],p['len']),strict=True))
        elif isinstance(v,dict) and set(v)=={'range'}:
            low,high=map(ipaddress.IPv4Address,v['range'])
            nets.extend(ipaddress.summarize_address_range(low,high))
        else:raise ReviewRequired('ELEMENT_VALUE')
    return tuple(str(x) for x in ipaddress.collapse_addresses(nets))

def partition(rows,bid,ip):
    name,_=identity(bid,ip);comments={name+'-new',name+'-retry'}
    base=[];own=[];elements=[]
    for x in rows:
        if 'metainfo' in x:continue
        if x.get('set',{}).get('name')==name:
            s=deepcopy(x['set']);s.pop('elem',None)
            if s.get('family')!='inet' or s.get('table')!='genius_auto_vpn_r8' or s.get('type')!='ipv4_addr' or set(s.get('flags',[]))!={'interval','timeout'}:raise ReviewRequired('OWNED_SET_SHAPE')
            own.append({'set':s})
        elif x.get('rule',{}).get('comment') in comments:
            r=x['rule']
            if r.get('family')!='inet' or r.get('table')!='genius_auto_vpn_r8' or r.get('chain')!='forward' or type(r.get('handle')) is not int or r['handle']<=0:raise ReviewRequired('OWNED_RULE_SHAPE')
            own.append(deepcopy(x))
        elif x.get('element',{}).get('name')==name:elements.append(x)
        else:base.append(deepcopy(x))
    if sum('set' in x for x in own)!=1 or sum('rule' in x for x in own)!=2 or {x['rule']['comment'] for x in own if 'rule' in x}!=comments:raise ReviewRequired('OWNED_OBJECT_COUNT')
    if len({x['rule']['handle'] for x in own if 'rule' in x})!=2:raise ReviewRequired('OWNED_RULE_ID')
    return base,own

class HostReview:
    def __init__(self,store,read,read_set,read_rules,apply,closed):
        self.store,self.read,self.read_set,self.read_rules,self.apply,self.closed=store,read,read_set,read_rules,apply,closed
    def unarmed(self):
        for name in ('r36_armed','r36_tcp','r36_udp'):
            if contents(self.read_set(name),name):raise ReviewRequired('BASE_GATE_ARMED')
    def inspect(self,j,known=True):
        self.unarmed()
        base,own=partition(self.read(),j['binding'],j['ip'])
        if base!=j['baseline']:raise ReviewRequired('HOST_BASELINE_DRIFT')
        name,_=identity(j['binding'],j['ip'])
        rules=[normalize(x.strip()) for x in self.read_rules().splitlines() if any('comment "'+name+'-'+suffix+'"' in x for suffix in ('new','retry'))]
        if sorted(rules)!=sorted(expected_rules(j['binding'],j['ip'])):raise ReviewRequired('HOST_RULE_CONTENT')
        if known and own!=j['owned']:raise ReviewRequired('HOST_OWNERSHIP_DRIFT')
        return own
    def create(self,bid,ip):
        self.closed();self.unarmed()
        prior=self.store.load()
        if prior and prior.get('state')!='CLEAN':raise ReviewRequired('HOST_RECOVERY_REQUIRED')
        baseline=[x for x in self.read() if 'metainfo' not in x]
        j={'schema':1,'state':'CREATE_INTENT','binding':bid,'ip':ip,'baseline':baseline,'owned':[]}
        self.store.save(j)
        # No arm command here. Even populated new set cannot admit traffic.
        self.apply(create_intent(bid,ip))
        j['owned']=self.inspect(j,known=False)
        name,_=identity(bid,ip)
        if contents(self.read_set(name),name):raise ReviewRequired('NEW_SET_NOT_EMPTY')
        j['state']='VERIFIED';self.store.save(j)
        return j
    def replace(self,j,prefixes,lease=LEASE):
        self.inspect(j)
        desired=tuple(str(x) for x in ipaddress.collapse_addresses(ipaddress.IPv4Network(x) for x in canonical(prefixes)))
        j['state']='REPLACE_INTENT';self.store.save(j)
        self.apply(replace_intent(j['binding'],j['ip'],desired,lease))
        self.inspect(j)
        name,_=identity(j['binding'],j['ip'])
        if timed_coverage(contents(self.read_set(name),name),lease)!=desired:raise ReviewRequired('HOST_COVERAGE_READBACK')
        j['state']='VERIFIED';self.store.save(j)
        return True
    def close(self):
        j=self.store.load()
        if not j or j.get('state')=='CLEAN':return
        self.unarmed()
        rows=[x for x in self.read() if 'metainfo' not in x]
        if rows==j['baseline']:
            self.closed();j['state']='CLEAN';self.store.save(j);return
        if not j.get('owned'):raise ReviewRequired('HOST_CREATE_AMBIGUOUS_EMPTY_GATE_REVIEW')
        own=self.inspect(j)
        name,_=identity(j['binding'],j['ip'])
        handles=[x['rule']['handle'] for x in own if 'rule' in x]
        j['state']='REMOVE_INTENT';self.store.save(j)
        self.apply(f'flush set {TABLE} {name}\n'+''.join(f'delete rule {TABLE} forward handle {h}\n' for h in handles)+f'delete set {TABLE} {name}\n')
        self.closed()
        if [x for x in self.read() if 'metainfo' not in x]!=j['baseline']:raise ReviewRequired('HOST_BASELINE_NOT_RESTORED')
        j['state']='CLEAN';self.store.save(j)
