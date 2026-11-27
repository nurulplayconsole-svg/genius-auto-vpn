"""Bounded, customer-inert active-empty review followed by unreferenced timed B slot.
Ambiguous mutations leave durable intent and no admission; never replay blindly.
"""
from durable_router_stage import Stage,KEYS,verify_projection
from router_activation import Activation
from router_executor import identifier
from router_lease import LIST_PATH,TTL,prefix,seconds
from reconcile import ReviewRequired,canonical

class Review:
    def __init__(self,store,read,call,lists,connections,gate,side_fence=lambda:None,emit=None):
        self.store,self.read,self.call,self.lists,self.connections,self.gate=store,read,call,lists,connections,gate
        self.side_fence=side_fence
        self.emit=emit or (lambda msg:print(msg,flush=True))
    def timed(self,j,targets):
        slot=j['list']+'-b'
        def fence():
            self.gate();self.side_fence()
            rows=self.read(KEYS);verify_projection(j,rows)
            if self.lists(j['list']) or self.connections():raise ReviewRequired('R53_UNEXPECTED_ADMISSION')
            if any(slot in str(v) for rr in rows.values() for r in rr for v in r.values()):raise ReviewRequired('R53_SLOT_REFERENCED')
            if any(a['kind']=='MANGLE' and a['fields'].get('disabled')!='true' for a in j['objects']):raise ReviewRequired('R53_MANGLE_NOT_DISABLED')
        def listed(known):
            out={}
            for r in self.lists(slot):
                i=identifier(r);p=prefix(r.get('address'))
                if i in out or p in out.values() or known.get(i)!=p or r.get('comment')!=slot or r.get('list')!=slot or r.get('dynamic')!='true' or r.get('disabled','false')!='false' or not 1<=seconds(r.get('timeout'))<=300:raise ReviewRequired('R53_TIMED_LIST_READBACK')
                out[i]=p
            return out
        fence()
        if self.lists(slot):raise ReviewRequired('R53_SLOT_COLLISION')
        j.update(state='TIMED_PROBE',list_entries={},list_intent=None);self.store.save(j)
        for p in targets:
            fence();known=j['list_entries'];before=listed(known)
            j['list_intent']={'op':'add','prefix':p};self.store.save(j)
            self.call([LIST_PATH+'add','=list='+slot,'=address='+p,'=timeout='+TTL,'=comment='+slot])
            extra=[r for r in self.lists(slot) if identifier(r) not in known]
            if len(extra)!=1:raise ReviewRequired('R53_TIMED_LIST_ADD')
            oid=identifier(extra[0]);candidate=dict(known,**{oid:p})
            if listed(candidate)!=dict(before,**{oid:p}):raise ReviewRequired('R53_TIMED_LIST_ADD')
            j['list_entries']=candidate;j['list_intent']=None;self.store.save(j)
        if set(listed(j['list_entries']).values())!=set(targets):raise ReviewRequired('R53_TIMED_LIST_INCOMPLETE')
        self.emit('R53_REAL_TIMED_LIST_READBACK=PASS COUNT='+str(len(targets)))
        for oid,p in list(j['list_entries'].items()):
            fence();present=listed(j['list_entries'])
            if oid not in present:raise ReviewRequired('R53_TIMED_ENTRY_EXPIRED_BEFORE_EXPLICIT_REMOVE')
            j['list_intent']={'op':'remove','id':oid,'prefix':p};self.store.save(j)
            self.call([LIST_PATH+'remove','=.id='+oid])
            if oid in listed(j['list_entries']):raise ReviewRequired('R53_TIMED_REMOVE_UNVERIFIED')
            del j['list_entries'][oid];j['list_intent']=None;self.store.save(j)
        fence()
        if self.lists(slot):raise ReviewRequired('R53_TIMED_LIST_REMAINS')
        j['state']='STAGED';self.store.save(j)
        self.emit('R53_REAL_TIMED_LIST_WITHDRAWAL=PASS')
    def run(self,bid,p,server,generation,targets):
        targets=canonical(targets)
        if len(targets)!=2:raise ReviewRequired('R53_EXACTLY_TWO_PREFIXES')
        stage=Stage(self.store,self.read,self.call,self.lists,self.gate)
        act=Activation(self.store,self.read,self.call,self.lists,self.connections,self.gate)
        self.gate();self.side_fence()
        if self.connections():raise ReviewRequired('R53_MARKS_EXIST')
        stage.run(bid,p,server,generation,targets,retain=True)
        try:
            act.activate(bid,p,server,generation,targets)
            self.emit('R53_REAL_ACTIVE_EMPTY_ROUTES=PASS COUNT=2')
            act.restore_disabled(bid,generation)
            self.emit('R53_REAL_ACTIVATION_RESTORE_DISABLED=PASS')
            self.timed(self.store.load(),targets)
        finally:
            j=self.store.load()
            # No retry, no automatic action on uncertain state. An exact clean
            # STAGED snapshot can be safely rolled back; both slots and marks empty.
            if j and j['state']=='STAGED' and not j.get('intent') and not j.get('list_intent'):
                act.fenced(j);stage.cleanup(bid,generation)
        if self.store.load()['state']!='CLEAN':raise ReviewRequired('R53_CLEANUP_NOT_VERIFIED')
        self.gate()
        if self.connections():raise ReviewRequired('R53_MARKS_EXIST')
        self.emit('R53_REAL_ROUTER_BASELINE_RESTORED=PASS')
