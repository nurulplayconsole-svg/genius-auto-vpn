"""Durable per-router add/withdrawal. Fixed R46/R47 shapes, exact binding,
journal before every API mutation, timed admission, no default route."""
from copy import deepcopy
import time,ipaddress,sys,re
from pathlib import Path
if "/opt/genius-fast77" not in sys.path:sys.path.append("/opt/genius-fast77")
import port_runtime81 as port
import port_plan_live81 as portplan
import ownership_read as _rd
from onboard67 import TOPO
from enrollment import PUBLIC_IPV4
portplan.extend_queries(_rd)
from router_executor import PATH,words,identifier,expected_row
from onboard67 import LEGACY,ownership_projection,preflight,specs,validate_scope,validate_rules,rule_details
from router_plan import resources,WG
from router_lease import LIST_PATH,prefix,seconds
from durable_router_stage import KEYS
from reconcile import ReviewRequired,canonical,GATEWAY
from withdrawal_drain import assess

TTL='15m'
TTL_SECONDS=900
RENEW_BELOW=600

def need(ok,msg):
    if not ok:raise ReviewRequired(msg)
def same_except(a,b,keys):return {k:v for k,v in a.items() if k not in keys}=={k:v for k,v in b.items() if k not in keys}
def one(rows,oid):
    r=[x for x in rows if x.get('.id')==oid];need(len(r)==1,'OBJECT_ID_DRIFT');return r[0]
def key(k,f):return ('name',f['name']) if k=='TABLE' else ('comment',f['comment'])
def find(rows,k,f):
    a,b=key(k,f);return [r for r in rows if r.get(a)==b]
def peer_values(v):return set((v or '').split(','))
def route_active(r):return r.get('active')=='true' and r.get('inactive','false')=='false' and r.get('immediate-gw')==WG


def domain_migration_allowed(ip):
    # Read a root-authorized, time-bounded migration permit. No API scope
    # expansion: only this exact journaled peer and public DNS name.
    import json, os, stat, socket
    from pathlib import Path
    p=Path("/etc/genius-r81-v7-domain-migration.json")
    try:
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,"r") as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_size>4096:return False
            d=json.load(f)
        if set(d)!={"schema","expires","ips"} or d["schema"]!=1 or not time.time()<d["expires"]<=time.time()+1800 or ip not in d["ips"]:return False
        return {x[4][0] for x in socket.getaddrinfo("bgp.geniusapps.store",None,socket.AF_INET,socket.SOCK_STREAM)}=={"34.2.142.71"}
    except (OSError,ValueError,TypeError,KeyError):return False

class Router:
    def __init__(self,store,bid,ip,generation,read,call,lists,connections,guard):
        self.s,self.bid,self.ip,self.gen,self.read,self.call,self.lists,self.connections,self.guard=store,bid,ip,generation,read,call,lists,connections,guard
        r=resources(bid,ip,());self.tag,self.slot=r['tag'],r['list']
    def save(self):self.s.save(self.j)
    def mutate(self,w,kind,detail,check,commit):
        self.guard()
        need(not self.j.get('pending'),'PENDING_WRITE_REVIEW')
        self.j['pending']={'words':w,'kind':kind,'detail':detail};self.save()
        self.call(w)
        result=check()
        commit(result);self.j['pending']=None;self.save()
        return result
    def current(self,k,oid):return one(self.read((k,))[k],oid)
    def obj(self,k,f):
        v=[a for a in self.j['objects'] if a['kind']==k and key(k,a['fields'])==key(k,f)]
        need(len(v)<=1,'JOURNAL_DUPLICATE')
        return v[0] if v else None
    def verify_obj(self,a):
        k,f=a['kind'],a['fields'];rs=find(self.read((k,))[k],k,f)
        need(len(rs)==1 and identifier(rs[0])==a['id'] and expected_row(rs[0],f),'OWNED_OBJECT_DRIFT')
        if k=='ROUTE':need(route_active(rs[0]),'OWNED_ROUTE_INACTIVE')
        return rs[0]
    def add(self,k,f):
        a=self.obj(k,f)
        if a:
            need(a['fields']==f,'RESOURCE_SPEC_CHANGED');return
        need(not find(self.read((k,))[k],k,f),'RESOURCE_COLLISION')
        args=dict(f)
        if k=='NAT':args['place-before']=self.j['nat_anchor']
        def check():
            for n in range(7):
                rs=find(self.read((k,))[k],k,f)
                if len(rs)==1 and expected_row(rs[0],f) and (k!='ROUTE' or route_active(rs[0])):
                    if k=='NAT':
                        ids=[identifier(r) for r in self.read(('NAT',))['NAT']]
                        need(ids.index(identifier(rs[0]))<ids.index(self.j['nat_anchor']),'NAT_ORDER')
                    return rs[0]
                if n<6:time.sleep(.5)
            raise ReviewRequired('ADD_ROUTE_OR_RULE_READBACK')
        self.mutate(words(k,'add',args),'ADD',{'kind':k,'fields':f},check,lambda r:self.j['objects'].append({'kind':k,'fields':f,'id':identifier(r),'row':r}))
    def base_edit(self,k,field,value):
        bkey='peer' if k=='PEER' else 'fasttrack'
        old=self.j[bkey];need(old is not None,'BASE_MISSING')
        current=self.current(k,identifier(old));need(current==old,'BASE_DRIFT')
        if (peer_values(old.get(field))==peer_values(value) if k=='PEER' else old.get(field)==value):return
        def check():
            r=self.current(k,identifier(old))
            need(same_except(old,r,{field}),'BASE_FIELD_DRIFT')
            need(peer_values(r.get(field))==peer_values(value) if k=='PEER' else r.get(field)==value,'BASE_EDIT_READBACK')
            return r
        w=words(k,'set',{'.id':identifier(old),field:value})
        self.mutate(w,'BASE',{'kind':k,'field':field,'before':old,'after':value},check,lambda r:self.j.__setitem__(bkey,r))
    def restore_fasttrack(self):
        old=self.j['fasttrack'];orig=self.j['original_fasttrack']
        if old==orig:return
        need(old is not None and orig is not None and same_except(old,orig,{'connection-mark'}),'FASTTRACK_RESTORE_DRIFT')
        if 'connection-mark' in orig:
            self.base_edit('FILTER','connection-mark',orig['connection-mark'])
            need(self.j['fasttrack']==orig,'FASTTRACK_RESTORE_READBACK')
            return
        need(self.current('FILTER',identifier(old))==old,'FASTTRACK_RESTORE_DRIFT')
        def check():
            r=self.current('FILTER',identifier(old));need(r==orig,'FASTTRACK_UNSET_READBACK');return r
        self.mutate([PATH['FILTER']+'unset','=.id='+identifier(old),'=value-name=connection-mark'],'FASTTRACK_UNSET',{'before':old,'after':orig},check,lambda r:self.j.__setitem__('fasttrack',r))
    def remove_owned(self,a):
        k=a['kind'];need(k in ('TABLE','MANGLE','NAT'),'RETIRE_RESOURCE_TYPE')
        self.verify_obj(a)
        if k=='TABLE':
            now=self.read(KEYS)
            need(not any(a['fields']['name'] in str(v) for kk,rs in now.items() for row in rs if not (kk=='TABLE' and row.get('.id')==a['id']) for v in row.values()),'RETIRE_TABLE_DEPENDENCY')
        def check():need(not find(self.read((k,))[k],k,a['fields']),'RETIRE_REMOVE_READBACK');return True
        self.mutate([PATH[k]+'remove','=.id='+a['id']],'OWNED_REMOVE',a,check,lambda _:self.j['objects'].remove(a))
    def refresh_entries(self):
        known=self.j['entries'];rs=self.lists(self.slot);found={}
        for r in rs:
            oid=identifier(r);p=prefix(r.get('address'))
            need(oid not in found and p not in [x[0] for x in found.values()] and known.get(oid)==p and r.get('list')==self.slot and r.get('comment')==self.tag and r.get('dynamic')=='true' and r.get('disabled','false')=='false','LIST_OWNERSHIP')
            ttl=seconds(r.get('timeout'));need(0<ttl<=TTL_SECONDS,'LIST_TTL')
            found[oid]=(p,ttl)
        updated={i:p for i,(p,_) in found.items()}
        if updated!=self.j['entries']:self.j['entries']=updated;self.save()
        return found
    def remove_entry(self,oid,p):
        known=self.refresh_entries()
        if oid not in known:return
        need(known[oid][0]==p,'LIST_ID_DRIFT')
        def check():
            rs=self.lists(self.slot);need(not any(r.get('.id')==oid for r in rs),'LIST_REMOVE_READBACK');return True
        self.mutate([LIST_PATH+'remove','=.id='+oid],'LIST_REMOVE',{'id':oid,'prefix':p},check,lambda _:self.j['entries'].pop(oid,None))
    def add_entry(self,p):
        before=self.refresh_entries()
        if any(v[0]==p for v in before.values()):return
        def check():
            found=[r for r in self.lists(self.slot) if prefix(r.get('address'))==p]
            need(len(found)==1,'LIST_ADD_READBACK');r=found[0];i=identifier(r)
            need(i not in before and r.get('list')==self.slot and r.get('comment')==self.tag and r.get('dynamic')=='true' and r.get('disabled','false')=='false' and 0<seconds(r.get('timeout'))<=TTL_SECONDS,'LIST_ADD_READBACK')
            return i
        self.mutate([LIST_PATH+'add','=list='+self.slot,'=address='+p,'=timeout='+TTL,'=comment='+self.tag],'LIST_ADD',{'prefix':p},check,lambda i:self.j['entries'].__setitem__(i,p))
    def remove_route(self,a):
        self.verify_obj(a)
        def check():need(not find(self.read(('ROUTE',))['ROUTE'],'ROUTE',a['fields']),'ROUTE_REMOVE_READBACK');return True
        self.mutate([PATH['ROUTE']+'remove','=.id='+a['id']],'ROUTE_REMOVE',a,check,lambda _:self.j['objects'].remove(a))
    def routes(self):return canonical(a['fields']['dst-address'] for a in self.j['objects'] if a['kind']=='ROUTE')
    def scope(self):
        return self.j.get("lan_scope",LEGACY)
    def active_specs(self,prefixes):
        r,ss=specs(self.bid,self.ip,prefixes,self.scope())
        q=self.j.get('quarantine')
        if not q or q['phase']!='EMPTY':return r,ss
        alt=self.tag+'-vpn'
        def switch(k,f):
            x=dict(f)
            if k=='TABLE':x['name']=alt
            elif k=='ROUTE':x['routing-table']=alt
            elif k=='MANGLE' and x.get('action')=='mark-routing':x['new-routing-mark']=alt
            return k,x
        return r,[switch(k,f) for k,f in ss]

    def historical_rule_snapshot(self):
        if 'rules_at_enroll' in self.j:return self.j['rules_at_enroll']
        # Exact previous verified read-only evidence for the already-staged
        # R67.1 Shahaniya journal. No other legacy router is auto-adopted.
        if (self.ip,self.tag,self.peer_row['name'])==('10.253.246.3','g47-332dd6ab4764e7be','Shahaniya'):
            return [
                {'.id':'*1','action':'lookup','src-address':'144.172.88.233/32','table':'*400'},
                {'.id':'*2','action':'lookup','src-address':'10.10.10.2/32','table':'*400'},
            ]
        return []

    def quarantine_candidate(self,desired):
        """Recognize only an exact, pre-existing dangling lookup rule rebound
        by RouterOS to our newly-created table ID. Never edit that rule.
        No live admissions or marked flows may exist during isolation."""
        need(not self.j.get('quarantine') and not self.j.get('pending'),'ISOLATION_ALREADY_STARTED')
        need('sources' in self.scope(),'ISOLATION_SOURCE_SCOPE_REQUIRED')
        tables=[a for a in self.j['objects'] if a['kind']=='TABLE' and a['fields']['name']==self.tag]
        need(len(tables)==1,'ISOLATION_TABLE_OWNERSHIP')
        a=tables[0];now=self.read(KEYS)
        hist=self.historical_rule_snapshot()
        need(hist and not self.j['entries'] and not self.lists(self.slot) and not self.connections(),'ISOLATION_ADMISSION_NOT_EMPTY')
        live=[r for r in rule_details(now,self.read) if r.get('table')==self.tag]
        old=[r for r in hist if r.get('table')==a['id']]
        need(live and len(old)==len(live) and all(r.get('action')=='lookup' and r.get('src-address') for r in old),'ISOLATION_UNPROVEN_REBIND')
        project=[dict(r,table=self.tag) for r in old]
        def norm(r):return {k:v for k,v in r.items() if k!='invalid'}
        need(sorted(map(norm,live),key=lambda r:r['.id'])==sorted(map(norm,project),key=lambda r:r['.id']),'ISOLATION_RULE_CHANGED')
        q={'phase':'ISOLATING','table':deepcopy(a),'rules':deepcopy(live)}
        # Validate the full journal, actual rules, source scope and all other
        # references with this precise provisional exception, read-only.
        self.j['quarantine']=q
        try:self.attest(desired,isolation_cleanup=True)
        finally:self.j.pop('quarantine')
        return q

    def quarantine_verify(self,now,owned,isolation_cleanup):
        q=self.j.get('quarantine')
        if not q:return set()
        need(q['phase'] in ('ISOLATING','EMPTY'),'ISOLATION_PHASE')
        a=q['table'];name=a['fields']['name'];oid=a['id']
        need(a['kind']=='TABLE' and name==self.tag,'ISOLATION_TABLE_BINDING')
        rs=find(now['TABLE'],'TABLE',a['fields'])
        need(len(rs)==1 and identifier(rs[0])==oid and expected_row(rs[0],a['fields']) and
             rs[0]==a['row'],'ISOLATION_TABLE_DRIFT')
        current=[r for r in rule_details(now,self.read) if r.get('table')==name]
        def norm(r):return {k:v for k,v in r.items() if k!='invalid'}
        need(sorted(map(norm,current),key=lambda r:r['.id'])==sorted(map(norm,q['rules']),key=lambda r:r['.id']),'ISOLATION_RULE_DRIFT')
        need(all(r.get('action')=='lookup' for r in current),'ISOLATION_RULE_ACTION')
        if q['phase']=='ISOLATING':
            need(isolation_cleanup and ('TABLE',oid) in owned,'ISOLATION_NOT_READY')
        else:
            need(('TABLE',oid) not in owned and
                 not any(r.get('routing-table')==name for r in now['ROUTE']) and
                 not any(r.get('new-routing-mark')==name or r.get('routing-mark')==name for k in ('MANGLE','FILTER','RULE') for r in now[k]),
                 'ISOLATION_TABLE_NOT_EMPTY')
        return {('TABLE',oid),*(('RULE',r['.id']) for r in current)}

    def finish_isolation(self,desired):
        q=self.j['quarantine']
        need(q['phase']=='ISOLATING' and not self.j['entries']
             and not self.lists(self.slot) and not self.connections(),'ISOLATION_NOT_EMPTY')
        self.attest(desired,isolation_cleanup=True)
        # The rebound rules must lose all GENIUS routes before the alternate
        # table is created. Remove only exact durable owned objects; do not
        # remove this table, since the pre-existing user rules reference it.
        for a in list(self.j['objects']):
            if a['kind']=='ROUTE':self.remove_route(a)
        for a in list(self.j['objects']):
            if a['kind']=='MANGLE':self.remove_owned(a)
        self.base_edit('PEER','allowed-address',self.j['original_peer']['allowed-address'])
        self.attest(desired,isolation_cleanup=True)
        need(not self.routes() and not self.lists(self.slot) and not self.connections(),'ISOLATION_FINAL_NOT_EMPTY')
        need(q['table'] in self.j['objects'],'ISOLATION_TABLE_JOURNAL_MISSING')
        self.j['objects'].remove(q['table'])
        q['phase']='EMPTY';self.save()
        self.attest(desired)

    def recover_or_attest(self,desired):
        q=self.j.get('quarantine')
        if q and q['phase']=='ISOLATING':self.finish_isolation(desired)
        try:return self.attest(desired)
        except ReviewRequired as exc:
            if str(exc)!='FOREIGN_TAG_REFERENCE' or self.j.get('quarantine'):raise
            q=self.quarantine_candidate(desired)
            self.j['quarantine']=q;self.save()
            self.finish_isolation(desired)
            return self.attest(desired)

    def attest(self,desired=(),isolation_cleanup=False):
        # One full snapshot, rather than a connection for each object.
        now=self.port_engine().project(self.read(KEYS))
        for k,bkey in (('PEER','peer'),('FILTER','fasttrack')):
            if self.j[bkey] is not None:need(one(now[k],identifier(self.j[bkey]))==self.j[bkey],'BASE_DRIFT')
        owned=set()
        for a in self.j['objects']:
            k,f,i=a['kind'],a['fields'],a['id'];rs=find(now[k],k,f)
            need(len(rs)==1 and identifier(rs[0])==i and expected_row(rs[0],f),'OWNED_OBJECT_DRIFT')
            if k=='ROUTE':need(route_active(rs[0]),'OWNED_ROUTE_INACTIVE')
            if 'row' in a:
                skip={'active','inactive','immediate-gw','scope','target-scope','disabled','dynamic','connect'} if k=='ROUTE' else set()
                need(same_except(a['row'],rs[0],skip),'OWNED_ROW_CHANGED')
            owned.add((k,i))
        quarantined=self.quarantine_verify(now,owned,isolation_cleanup)
        # An unexpected like-named object or independent routing rule is not adopted.
        for k,rs in now.items():
            for row in rs:
                if any(self.tag in str(v) for v in row.values()):
                    allowed=(k,row.get('.id')) in owned or (k,row.get('.id')) in quarantined or (k=='FILTER' and self.j['fasttrack'] and row==self.j['fasttrack'])
                    need(allowed,'FOREIGN_TAG_REFERENCE')
        fast=[x for x in now['FILTER'] if x.get('disabled','false')=='false' and x.get('dynamic','false')=='false' and x.get('action')=='fasttrack-connection']
        need(fast==([self.j['fasttrack']] if self.j['fasttrack'] else []),'FASTTRACK_DRIFT')
        # Per-interface pairs use stable comments; legacy journals keep their
        # original comments and exact specs.
        r,_=specs(self.bid,self.ip,(),self.scope())
        for m in r['mangle']:
            if m['action']!='mark-connection':continue
            c=m['comment'];mark=c.replace(self.tag+'-conn-',self.tag+'-route-',1)
            conn=[i for i,x in enumerate(now['MANGLE']) if x.get('comment')==c]
            route=[i for i,x in enumerate(now['MANGLE']) if x.get('comment')==mark]
            if conn and route:need(conn[0]<route[0],'MANGLE_ORDER')
        projected=deepcopy(now)
        projected['ROUTE']=[r for r in projected['ROUTE'] if ('ROUTE',r.get('.id')) not in owned]
        for r in projected['PEER']:
            if r.get('.id')==self.j['peer']['.id']:
                r['allowed-address']=self.j['original_peer']['allowed-address']
        ownership_projection(projected,self.peer_row,self.server_key)
        validate_scope(now,self.read,self.scope())
        validate_rules(now,self.read,self.scope(),canonical(set(self.routes())|set(desired)))
        need(not any(r.get('disabled','false')=='false' and r.get('action') in ('mark-routing','route','fasttrack-connection') and ('MANGLE',r.get('.id')) not in owned for r in now['MANGLE']),'NEW_ROUTING_CONFLICT')
        return now
    def bootstrap_nat(self):
        rows=self.read(('NAT_FULL',))['NAT_FULL']
        need(len(rows)<=1,'BOOTSTRAP_NAT_COLLISION')
        if not rows:return None
        r=rows[0];expected={'chain':'srcnat','action':'masquerade','out-interface':WG,'comment':'GENIUS-R64-WG-MASQUERADE'}
        need(all(r.get(k)==v for k,v in expected.items()) and set(r)<=set(expected)|{'.id','disabled','invalid','dynamic'} and all(r.get(k,'false')=='false' for k in ('disabled','dynamic','invalid')),'BOOTSTRAP_NAT_DRIFT')
        identifier(r);return r
    def remove_bootstrap(self):
        r=self.bootstrap_nat()
        if not r:return
        def check():
            need(self.bootstrap_nat() is None and not any(x.get('.id')==r['.id'] for x in self.read(('NAT',))['NAT']),'BOOTSTRAP_NAT_READBACK')
            return True
        self.mutate([PATH['NAT']+'remove','=.id='+identifier(r)],'BOOTSTRAP_NAT_REMOVE',r,check,lambda _:None)

    def finish_domain_migration(self,d,r):
        # Recover only the exact intended endpoint-only edit. Preserve both
        # current and original peer rows so later retire restores correctly.
        field="endpoint-address";domain="bgp.geniusapps.store";old="34.2.142.71"
        before=d["before"];original=d["original"]
        need(self.j["peer"]==before and self.j["original_peer"]==original
             and before[field]==original[field]==old
             and identifier(before)==identifier(original),"DOMAIN_JOURNAL_DRIFT")
        after=dict(before,**{field:domain})
        need(r==before or r==after,"DOMAIN_PEER_DRIFT")
        if r==after:
            self.j["peer"]=r
            self.j["original_peer"]=dict(original,**{field:domain})
    def migrate_domain(self):
        field="endpoint-address";old="34.2.142.71";domain="bgp.geniusapps.store"
        before=self.j["peer"];original=self.j["original_peer"]
        if before.get(field)==domain:
            need(original.get(field)==domain,"DOMAIN_JOURNAL_DRIFT")
            return
        if not domain_migration_allowed(self.ip):return
        need(before.get(field)==original.get(field)==old and identifier(before)==identifier(original),"DOMAIN_JOURNAL_DRIFT")
        need(self.current("PEER",identifier(before))==before,"DOMAIN_PEER_DRIFT")
        detail={"before":before,"original":original}
        def check():
            r=self.current("PEER",identifier(before))
            need(r==dict(before,**{field:domain}),"DOMAIN_READBACK")
            return r
        self.mutate(words("PEER","set",{".id":identifier(before),field:domain}),
                    "ENDPOINT_DOMAIN",detail,check,lambda r:self.finish_domain_migration(detail,r))

    def resolve_pending(self):
        """Exact before/after recovery for confirmed-ID mutations; unknown adds
        deliberately block, never silently adopt an unjournaled new resource."""
        i=self.j.get('pending')
        if not i:return
        k=i['kind'];d=i['detail']
        if k=='BASE':
            bk='peer' if d['kind']=='PEER' else 'fasttrack';before=d['before'];r=self.current(d['kind'],identifier(before))
            if r!=before:
                need(same_except(before,r,{d['field']}) and (peer_values(r.get(d['field']))==peer_values(d['after']) if bk=='peer' else r.get(d['field'])==d['after']),'PENDING_BASE_DRIFT')
                self.j[bk]=r
        elif k=='ENDPOINT_DOMAIN':
            need(set(d)=={'before','original'},'DOMAIN_INTENT_SHAPE')
            need(i['words']==words('PEER','set',{'.id':identifier(d['before']),'endpoint-address':'bgp.geniusapps.store'}),'DOMAIN_INTENT_WORDS')
            self.finish_domain_migration(d,self.current('PEER',identifier(d['before'])))
        elif k=='FASTTRACK_UNSET':
            r=self.current('FILTER',identifier(d['before']))
            need(r in (d['before'],d['after']),'PENDING_FASTTRACK_RESTORE_DRIFT')
            self.j['fasttrack']=r
        elif k in ('ROUTE_REMOVE','OWNED_REMOVE'):
            kind=d['kind'];need(kind in ('ROUTE','TABLE','MANGLE','NAT'),'PENDING_REMOVE_KIND')
            rs=find(self.read((kind,))[kind],kind,d['fields'])
            if not rs:self.j['objects'].remove(d)
            else:need(len(rs)==1 and identifier(rs[0])==d['id'] and expected_row(rs[0],d['fields']),'PENDING_ROUTE_DRIFT')
        elif k=='BOOTSTRAP_NAT_REMOVE':
            r=self.bootstrap_nat()
            need(r==d or (r is None and not any(x.get('.id')==d['.id'] for x in self.read(('NAT',))['NAT'])),'PENDING_BOOTSTRAP_DRIFT')
        elif k=='LIST_REMOVE':
            rs=self.lists(self.slot)
            if not any(r.get('.id')==d['id'] for r in rs):self.j['entries'].pop(d['id'],None)
            else:need(any(r.get('.id')==d['id'] and prefix(r.get('address'))==d['prefix'] and r.get('comment')==self.tag for r in rs),'PENDING_LIST_DRIFT')
        elif k=='ADD':
            need(not find(self.read((d['kind'],))[d['kind']],d['kind'],d['fields']),'PENDING_ADD_UNKNOWN_ID_REVIEW')
        elif k=='LIST_ADD':
            need(not any(prefix(r.get('address'))==d['prefix'] for r in self.lists(self.slot)),'PENDING_LIST_ADD_UNKNOWN_ID_REVIEW')
        else:raise ReviewRequired('PENDING_UNKNOWN')
        self.j['pending']=None;self.save()
    def port_engine(self):
        return port.Runtime(self.j,self.save,lambda k:self.read((k,))[k],self.call,self.guard,self.lists,
            prepare=self.prepare_ports,nat_anchor=self.j.get('nat_anchor'),rules=lambda:self.read(('R67_RULE',))['R67_RULE'],finish_withdraw=self.finish_port_withdraw)
    def prepare_ports(self):
        p=port.state(self.j)
        if not p['expanded']:
            p['ft_before']=self.j['fasttrack']['connection-mark'] if self.j['fasttrack'] and 'connection-mark' in self.j['fasttrack'] else None
            p['expanded']=True;self.save()
        self.base_edit('PEER','allowed-address','0.0.0.0/0')
        if self.j['fasttrack']:self.base_edit('FILTER','connection-mark','no-mark')
    def prefix_allowed(self,prefixes):
        p=port.state(self.j)
        return '0.0.0.0/0' if p and p.get('expanded') else ','.join((GATEWAY,*prefixes))
    def finish_port_withdraw(self,p):
        if not p.get('expanded'):return
        # Restore peer capability while the durable port journal still exists.
        # An interrupted restore is then recovered as an exact base edit.
        want=','.join((GATEWAY,*self.routes())) if self.routes() else self.j['original_peer']['allowed-address']
        self.base_edit('PEER','allowed-address',want)
        prev=p.get('ft_before')
        if self.j['fasttrack']:
            if prev is not None:self.base_edit('FILTER','connection-mark',prev)
            else:self.restore_fasttrack()
    def withdraw_ports(self):
        if port.state(self.j):self.port_engine().withdraw()
    def sync(self,p,server,desired,port_enabled=False):
        desired=canonical(desired);self.guard();self.peer_row=p;self.server_key=server
        self.j=self.s.load()
        if not self.j:
            if not desired:return {'routes':0,'admitted':0,'draining':0}
            base=self.read(KEYS);r,ss,ft,nat,scope=preflight(base,self.read,p,server,self.bid,desired)
            need(not self.lists(self.slot) and not self.connections(),'INITIAL_ADMISSION_COLLISION')
            peers=[x for x in base['PEER'] if x.get('interface')==WG];need(len(peers)==1,'PEER')
            self.j={'schema':1,'binding':self.bid,'generation':self.gen,'ip':self.ip,'tag':self.tag,'state':'OWNED','lan_scope':scope,'rules_at_enroll':rule_details(base,self.read),'objects':[],'entries':{},'peer':peers[0],'fasttrack':ft,'original_peer':peers[0],'original_fasttrack':ft,'nat_anchor':identifier(nat),'pending':None}
            self.save()
        need((self.j['binding'],self.j['generation'],self.j['ip'],self.j['tag'])==(self.bid,self.gen,self.ip,self.tag),'JOURNAL_BINDING_CHANGED')
        need(self.j['state']=='OWNED','ROUTER_RETIRE_IN_PROGRESS')
        self.resolve_pending()
        self.port_engine().resolve()
        if not port_enabled:self.withdraw_ports()
        now=self.recover_or_attest(desired)
        if desired and domain_migration_allowed(self.ip):
            self.migrate_domain()
            now=self.attest(desired)
        for a in now['ADDR']:
            if a.get('disabled')=='true':continue
            net=ipaddress.ip_interface(a['address']).network
            if net.version==4:need(not any(net.overlaps(ipaddress.IPv4Network(x)) for x in desired),'LOCAL_OVERLAP')
        for oid,(pref,_) in list(self.refresh_entries().items()):
            if pref not in desired:self.remove_entry(oid,pref)
        old=self.routes();union=canonical(set(old)|set(desired))
        r,ss=self.active_specs(union)
        # Validate table references immediately after creating a table, before
        # installing any active route into it. This prevents future dangling
        # lookup rules from accidentally pointing at a populated GENIUS table.
        for k,f in ss:
            if k=='TABLE':self.add(k,f)
        self.recover_or_attest(desired)
        # Recovery may have selected the alternate table. Recompute exact
        # specs, create it, and prove no foreign references before adding routes.
        old=self.routes();union=canonical(set(old)|set(desired))
        r,ss=self.active_specs(union)
        for k,f in ss:
            if k=='TABLE':self.add(k,f)
        self.attest(desired)
        for k,f in ss:
            if k=='ROUTE':self.add(k,f)
        if union:self.base_edit('PEER','allowed-address',self.prefix_allowed(union))
        if self.j['fasttrack'] and self.j['fasttrack'].get('connection-mark','')!='no-mark':
            self.base_edit('FILTER','connection-mark','!'+self.tag)
        for k,f in ss:
            if k=='NAT':self.add(k,f)
        for k,f in ss:
            if k=='MANGLE':self.add(k,f)
        self.attest(desired)
        # Only admit desired prefix rows, after exact route and peer readiness.
        # Existing flow mark rules do not depend on the newest address list.
        for oid,(pref,ttl) in list(self.refresh_entries().items()):
            if ttl<RENEW_BELOW:
                self.remove_entry(oid,pref);self.add_entry(pref)
        existing={v[0] for v in self.refresh_entries().values()}
        for pref in desired:
            if pref not in existing:self.add_entry(pref)
        actual=self.refresh_entries()
        need({v[0] for v in actual.values()}==set(desired),'FINAL_ADMISSION')
        draining=0
        if set(union)!=set(desired):
            try:result=assess(self.connections(),self.tag,union,desired)
            except (ReviewRequired,ValueError):draining=-1;result=None
            if result:
                draining=result['withdrawn_busy']
                if result['drained']:
                    need({v[0] for v in self.refresh_entries().values()}==set(desired),'DRAIN_ADMISSION_DRIFT')
                    for a in list(self.j['objects']):
                        if a['kind']=='ROUTE' and a['fields']['dst-address'] not in desired:self.remove_route(a)
                    self.base_edit('PEER','allowed-address',self.prefix_allowed(desired))
        now=self.attest(desired)
        result={'routes':len(self.routes()),'admitted':len(desired),'draining':draining}
        if port_enabled:
            try:
                draft=portplan.v7(self,now,PUBLIC_IPV4,TOPO,rule_details)
                self.port_engine().sync(7,draft)
                self.attest(desired)
                result['port_ready']=True
            except Exception as exc:
                # The root controller will not renew this peer's separate
                # port lease. Prefix proof was completed independently.
                result['port_ready']=False
                reason=str(exc)
                result['port_review']=reason if re.fullmatch('[A-Z0-9_]{1,100}',reason) else type(exc).__name__
        return result

    def retire(self,p,server):
        """Only after a host-fenced request. Offline/unknown never counts as clean."""
        self.guard();self.peer_row=p;self.server_key=server;self.j=self.s.load()
        if not self.j:
            # Never delete unknown lookalikes even if the journal was lost.
            now=self.read(KEYS)
            _,_,ft,nat,scope=preflight(now,self.read,p,server,self.bid,())
            need(not self.lists(self.slot) and not self.connections(),'UNTRACKED_RETIRE_ADMISSION')
            if not self.bootstrap_nat():return {'routes':0,'admitted':0,'draining':0,'retire_ready':True}
            peers=[x for x in now['PEER'] if x.get('interface')==WG];need(len(peers)==1,'PEER')
            self.j={'schema':1,'binding':self.bid,'generation':self.gen,'ip':self.ip,'tag':self.tag,'state':'RETIRING','lan_scope':scope,'objects':[],'entries':{},'peer':peers[0],'fasttrack':ft,'original_peer':peers[0],'original_fasttrack':ft,'nat_anchor':identifier(nat),'pending':None}
            self.save()
        need((self.j['binding'],self.j['generation'],self.j['ip'],self.j['tag'])==(self.bid,self.gen,self.ip,self.tag),'JOURNAL_BINDING_CHANGED')
        if self.j['state']=='OWNED':
            result=self.sync(p,server,())
            if result['routes'] or result['draining']!=0:return dict(result,retire_ready=False)
            need(not self.refresh_entries() and not self.connections(),'RETIRE_ACTIVE_CONNECTIONS')
            self.j['state']='RETIRING';self.save()
        need(self.j['state'] in ('RETIRING','RETIRED_ROUTING'),'RETIRE_STATE')
        self.resolve_pending();self.attest()
        need(not self.routes() and not self.refresh_entries() and not self.connections(),'RETIRE_NOT_DRAINED')
        # Remove exact journaled route-layer objects only. Restore original
        # FastTrack field before removing table, which must have no references.
        for kind in ('MANGLE','NAT'):
            for a in list(self.j['objects']):
                if a['kind']==kind:self.remove_owned(a)
        self.restore_fasttrack()
        self.base_edit('PEER','allowed-address',self.j['original_peer']['allowed-address'])
        for a in list(self.j['objects']):self.remove_owned(a)
        self.attest()
        need(not self.j['objects'] and not self.refresh_entries() and not self.connections() and self.j['fasttrack']==self.j['original_fasttrack'] and self.j['peer']==self.j['original_peer'],'RETIRE_FINAL_READBACK')
        self.remove_bootstrap()
        self.j['state']='RETIRED_ROUTING';self.save()
        return {'routes':0,'admitted':0,'draining':0,'retire_ready':True}

def permit(store,w,generation,guard):
    guard()
    j=store.load()
    need(j and j.get('generation')==generation and ((j.get('pending') and j['pending']['words']==w) or port.permit(j,w)),'NONJOURNALED_PRODUCTION_WRITE')
