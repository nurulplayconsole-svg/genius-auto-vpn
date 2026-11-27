"""Lease renewal/withdrawal controller for injected, identity-bound adapters.
No live write entrypoint. Two rotating timed lists avoid set-timeout and duplicate
address assumptions on dynamic RouterOS list rows. Journal callback must persist
each intent before the API call and each confirmed ID after exact readback.
"""
import ipaddress,re
from reconcile import canonical,ReviewRequired
from router_executor import identifier,expected_row,words
LIST_PATH='/ip/firewall/address-list/'
TTL='5m'
def prefix(v):
    try:return str(ipaddress.IPv4Network(v,strict=False))
    except (TypeError,ValueError):raise ReviewRequired('LIST_ADDRESS') from None

def seconds(v):
    # RouterOS compact duration: 4m58s, 00:04:58, 1h2m3s. Refuse unknown.
    if not isinstance(v,str):raise ReviewRequired('LIST_TIMEOUT')
    if re.fullmatch(r'\d{2}:\d{2}:\d{2}',v):
        h,m,s=map(int,v.split(':'))
        if m>=60 or s>=60:raise ReviewRequired('LIST_TIMEOUT')
        return h*3600+m*60+s
    m=re.fullmatch(r'(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?',v)
    if not m or not any(x is not None for x in m.groups()):raise ReviewRequired('LIST_TIMEOUT')
    h,mi,s=(int(x or 0) for x in m.groups());return h*3600+mi*60+s

class Controller:
    def __init__(self,tag,read_rules,read_list,call,record,state):
        if not re.fullmatch(r'g47-[0-9a-f]{16}',tag):raise ReviewRequired('TAG')
        self.tag=tag;self.slots=(tag+'-dst',tag+'-dst-b')
        self.read_rules,self.read_list,self.call,self.record=read_rules,read_list,call,record
        self.state=state
        if state['active'] not in self.slots or set(state['entries'])!=set(self.slots):raise ReviewRequired('LEASE_STATE')
        if set(state['rules'])!={'tcp','udp'}:raise ReviewRequired('LEASE_RULE_STATE')
        if len({identifier(x) for x in state['rules'].values()})!=2:raise ReviewRequired('DUPLICATE_RULE_ID')
        for proto,r in state['rules'].items():
            required={'chain':'prerouting','action':'mark-connection','protocol':proto,'connection-state':'new','connection-mark':'no-mark','new-connection-mark':tag,'dst-address-list':state['active'],'in-interface-list':'LAN','dst-address-type':'!local','comment':tag+'-conn-'+proto,'passthrough':'true'}
            if not expected_row(r,required) or r.get('disabled','false')!='false':raise ReviewRequired('LEASE_RULE_STATE')
    def rule(self,proto,expected):
        found=[r for r in self.read_rules() if r.get('comment')==self.tag+'-conn-'+proto]
        if len(found)!=1 or found[0]!=expected:raise ReviewRequired('LEASE_RULE_DRIFT')
        identifier(found[0]);return found[0]
    def listed(self,slot,known,min_remaining=1):
        if slot not in self.slots:raise ReviewRequired('LEASE_SLOT')
        rows=self.read_list(slot);out={}
        if len(rows)>128:raise ReviewRequired('LEASE_LIST_LIMIT')
        for r in rows:
            oid=identifier(r);p=prefix(r.get('address'))
            if oid in out or p in out.values() or known.get(oid)!=p or r.get('list')!=slot or r.get('comment')!=slot or r.get('dynamic')!='true' or r.get('disabled','false')!='false' or not min_remaining<=seconds(r.get('timeout'))<=300:raise ReviewRequired('LEASE_LIST_OWNERSHIP')
            out[oid]=p
        return out
    def remove_owned(self,slot,known):
        for oid,p in tuple(self.listed(slot,known).items()):
            now=self.listed(slot,known)
            if oid not in now:continue # expired before remove
            self.record('LIST_REMOVE_INTENT',{'slot':slot,'id':oid,'prefix':p})
            self.call([LIST_PATH+'remove','=.id='+oid])
            if oid in self.listed(slot,known):raise ReviewRequired('LIST_REMOVE_UNVERIFIED')
            self.record('LIST_REMOVE_VERIFIED',{'slot':slot,'id':oid})
        if self.listed(slot,known):raise ReviewRequired('LIST_NOT_EMPTY')
        known.clear()
    def rotate(self,desired):
        desired=canonical(desired)
        old=self.state['active'];new=next(x for x in self.slots if x!=old)
        entries=self.state['entries'];rules=self.state['rules']
        for proto,r in rules.items():self.rule(proto,r)
        self.listed(old,entries[old]);self.remove_owned(new,entries[new])
        self.record('ROTATE_INTENT',{'old':old,'new':new,'desired':desired})
        for p in desired:
            before=self.listed(new,entries[new])
            self.record('LIST_ADD_INTENT',{'slot':new,'prefix':p,'timeout':TTL})
            self.call([LIST_PATH+'add','=list='+new,'=address='+p,'=timeout='+TTL,'=comment='+new])
            # Never adopt an ambiguous call: an exception leaves durable intent.
            rows=self.read_list(new)
            extra=[r for r in rows if identifier(r) not in entries[new]]
            if len(extra)!=1 or prefix(extra[0].get('address'))!=p:raise ReviewRequired('LIST_ADD_READBACK')
            oid=identifier(extra[0]);candidate=dict(entries[new],**{oid:p})
            seen=self.listed(new,candidate)
            if seen.get(oid)!=p or not set(before)<=set(seen):raise ReviewRequired('LIST_ADD_READBACK')
            self.record('LIST_ADD_VERIFIED',{'slot':new,'id':oid,'prefix':p})
            entries[new][oid]=p
        def full():
            seen=self.listed(new,entries[new],min_remaining=90)
            if set(seen.values())!=set(desired):raise ReviewRequired('LEASE_INCOMPLETE')
        full()
        for proto in ('tcp','udp'):
            original=rules[proto];self.rule(proto,original);full()
            updated=dict(original,**{'dst-address-list':new})
            self.record('RULE_SWITCH_INTENT',{'protocol':proto,'before':original,'after':updated})
            self.call(words('MANGLE','set',{'.id':identifier(original),'dst-address-list':new}))
            self.rule(proto,updated)
            self.record('RULE_SWITCH_VERIFIED',{'protocol':proto,'row':updated})
            rules[proto]=updated
        full()
        self.state['active']=new
        self.record('ROTATE_SWITCHED',{'active':new})
        self.remove_owned(old,entries[old])
        self.record('ROTATE_COMPLETE',{'active':new,'desired':desired})
        return True
