"""Journaled staged-to-active router controller for injected adapters only.
Initial activation keeps BOTH admission slots empty, and requires an independent
host-unarmed proof and zero managed connections. No live mutation transport.
"""
from copy import deepcopy
import time
from reconcile import canonical,ReviewRequired,GATEWAY
from router_executor import preflight,identifier,expected_row,PATH,words
from durable_router_stage import KEYS,verify_projection,matches
from router_plan import WG

def one(rows,kind,oid):
    found=[r for r in rows[kind] if r.get('.id')==oid]
    if len(found)!=1:raise ReviewRequired('ACTIVATION_ID_DRIFT')
    return found[0]

def without(row,keys):return {k:v for k,v in row.items() if k not in keys}

class Activation:
    def __init__(self,store,read,call,read_list,connections,host_unarmed):
        self.store,self.read,self.call,self.read_list,self.connections,self.host_unarmed=store,read,call,read_list,connections,host_unarmed
    def fenced(self,j):
        if self.host_unarmed() is not True:raise ReviewRequired('HOST_NOT_UNARMED')
        if self.read_list(j['list']) or self.read_list(j['list']+'-b') or self.connections():raise ReviewRequired('ADMISSION_OR_MARK_EXISTING')
    def attest(self,j):
        view=dict(j,baseline=j.get('active_base',j['baseline']))
        now=self.read(KEYS);verify_projection(view,now)
        return now
    def edit(self,j,kind,old,field,value,accept,commit):
        self.fenced(j)
        rows=self.attest(j);oid=identifier(old)
        if one(rows,kind,oid)!=old:raise ReviewRequired('ACTIVATION_OBJECT_DRIFT')
        j['intent']={'kind':kind,'id':oid,'field':field,'before':old,'after':value};self.store.save(j)
        if value is None:
            if kind!='FILTER' or field!='connection-mark':raise ReviewRequired('UNSET_NOT_ALLOWED')
            w=[PATH[kind]+'unset','=.id='+oid,'=value-name='+field]
        else:w=words(kind,'set',{'.id':oid,field:value})
        self.call(w)
        new=one(self.read((kind,)),kind,oid)
        if kind=='ROUTE' and field=='disabled' and value=='false':
            for _ in range(5):
                if accept(old,new):break
                time.sleep(0.5)
                new=one(self.read((kind,)),kind,oid)
        if not accept(old,new):raise ReviewRequired('ACTIVATION_READBACK')
        commit(new);j['intent']=None;self.store.save(j);self.attest(j)
        return new
    def base_edit(self,j,kind,old,field,value):
        def accept(a,b):
            if without(a,{field})!=without(b,{field}):return False
            if field=='allowed-address':return set(b.get(field,'').split(','))==set(value.split(','))
            return b.get(field)==value
        def commit(row):
            rr=j['active_base'][kind];rr[rr.index(old)]=row
        return self.edit(j,kind,old,field,value,accept,commit)
    def toggle(self,j,a,enabled):
        kind=a['kind'];fields=a['fields'];row=one(self.attest(j),kind,a['id'])
        value='false' if enabled else 'true'
        after=dict(fields,disabled=value)
        volatile={'disabled','active','inactive','immediate-gw'} if kind=='ROUTE' else {'disabled'}
        def accept(old,new):
            if without(old,volatile)!=without(new,volatile) or not expected_row(new,after):return False
            if kind=='ROUTE' and enabled:return new.get('active')=='true' and new.get('inactive','false')=='false' and new.get('immediate-gw')==WG
            return True
        def commit(_):a['fields']=after
        self.edit(j,kind,row,'disabled',value,accept,commit)
    def activate(self,bid,p,server,generation,prefixes):
        j=self.store.load()
        if not j or j.get('state')!='STAGED' or (j['binding'],j['generation'])!=(bid,generation):raise ReviewRequired('STAGED_BINDING_REQUIRED')
        self.fenced(j);self.attest(j)
        r,ss,ft,_=preflight(j['baseline'],p,server,bid,canonical(prefixes))
        if j['list']!=r['list'] or [(a['kind'],dict(a['fields'],**({'disabled':'false'} if a['kind']!='TABLE' else {}))) for a in j['objects']]!=ss:raise ReviewRequired('STAGED_POLICY_MISMATCH')
        peer=[x for x in j['baseline']['PEER'] if x.get('interface')==WG]
        if len(peer)!=1:raise ReviewRequired('PEER_BASELINE')
        j['active_base']=deepcopy(j['baseline']);j['state']='ACTIVATING';j['intent']=None
        j['peer_id']=identifier(peer[0]);j['fasttrack_id']=identifier(ft) if ft else None;self.store.save(j)
        self.base_edit(j,'PEER',peer[0],'allowed-address',','.join((GATEWAY,*canonical(prefixes))))
        if ft and ft.get('connection-mark','')!='no-mark':self.base_edit(j,'FILTER',ft,'connection-mark','!'+r['tag'])
        # Enable destination routes before packet rules, conn marking LAST.
        for kind in ('ROUTE','NAT','MANGLE'):
            items=[a for a in j['objects'] if a['kind']==kind]
            if kind=='MANGLE':items.sort(key=lambda a:a['fields']['action']=='mark-connection')
            for a in items:self.toggle(j,a,True)
        self.fenced(j);self.attest(j)
        j['state']='ACTIVE_EMPTY';self.store.save(j)
        return True
    def restore_disabled(self,bid,generation):
        j=self.store.load()
        if not j or j.get('state')!='ACTIVE_EMPTY' or j.get('intent') or (j['binding'],j['generation'])!=(bid,generation):raise ReviewRequired('ACTIVE_EMPTY_BINDING_REQUIRED')
        self.fenced(j);self.attest(j)
        j['state']='RESTORING';self.store.save(j)
        for kind in ('MANGLE','NAT','ROUTE'):
            items=[a for a in j['objects'] if a['kind']==kind]
            if kind=='MANGLE':items.sort(key=lambda a:a['fields']['action']!='mark-connection')
            for a in items:self.toggle(j,a,False)
        for kind,oid,field in (('FILTER',j['fasttrack_id'],'connection-mark'),('PEER',j['peer_id'],'allowed-address')):
            if oid is None:continue
            base=one(j['baseline'],kind,oid);now=one(j['active_base'],kind,oid)
            if now!=base:
                self.base_edit(j,kind,now,field,base.get(field))
                if one(j['active_base'],kind,oid)!=base:raise ReviewRequired('BASELINE_EDIT_RESTORE')
        self.fenced(j);self.attest(j)
        if j['active_base']!=j['baseline']:raise ReviewRequired('BASELINE_DRIFT')
        j.pop('active_base');j['state']='STAGED';self.store.save(j)
        return True
