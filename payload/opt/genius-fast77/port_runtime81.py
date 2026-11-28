"""R81.25H router-side port resource and lease transaction core.

All API calls are identity-bound by the caller. The containing existing
R55/R71 journal is fsynced before any write. Separate tag/mark/table and
lease list; existing prefix resources are never adopted or modified here.
"""
import copy,ipaddress,re,time
from r8125_disabled_stage import OID,TAG,stable as stage_stable,equal as stage_equal,need,command
from r8125_port_policy import PORTS
PATHS={'TABLE':'/routing/table/','ROUTE':'/ip/route/','MANGLE':'/ip/firewall/mangle/','NAT':'/ip/firewall/nat/','LEASE':'/ip/firewall/address-list/'}
KEYS=('TABLE','ROUTE','MANGLE','NAT')
TTL=900
RENEW=300
def code_fields(f):
    return ['='+k+'='+('yes' if v=='true' else 'no' if v=='false' else v) for k,v in sorted(f.items())]
def words(k,op,f):
    return [PATHS[k]+op]+code_fields(f)
def key(k,f):return f['name' if k=='TABLE' else 'comment']
def stable(k,r):
    if k=='LEASE':
        z={a:b for a,b in r.items() if a not in ('timeout','creation-time','bytes','packets')}
        z['address']=str(ipaddress.IPv4Network(z['address'],strict=False))
        return z
    return stage_stable(k,r)
def equal(k,a,b):
    if k=='address':
        try:return ipaddress.IPv4Network(a,strict=False)==ipaddress.IPv4Network(b,strict=False)
        except (TypeError,ValueError):return False
    return stage_equal(k,a,b)
def valid_row(k,r,f,disabled=None):
    need(OID.fullmatch(r.get('.id','')),'PORT_OBJECT_ID')
    if disabled is not None:need(r.get('disabled','false')==disabled,'PORT_OBJECT_DISABLED')
    need(all(equal(a,r.get(a),v) if a!='disabled' else r.get(a,'false')==v for a,v in f.items()),'PORT_OBJECT_FIELDS')
    need(r.get('dynamic','false')==('true' if k=='LEASE' else 'false'),'PORT_OBJECT_DYNAMIC')
    if f.get('disabled')=='false':need(r.get('invalid','false')=='false','PORT_OBJECT_INVALID')
    if k=='ROUTE':
        if f.get('disabled')=='false':need(r.get('active')=='true','PORT_ROUTE_INACTIVE')
        else:need(r.get('active','false')!='true','PORT_ROUTE_NOT_INERT')
def seconds(v):
    if re.fullmatch(r'\d+:\d\d:\d\d',v or ''):
        h,m,s=map(int,v.split(':'));return h*3600+m*60+s
    m=re.fullmatch(r'(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?',v or '')
    need(m and any(m.groups()),'PORT_LEASE_TTL')
    h,m,s=map(lambda x:int(x or '0'),m.groups());return h*3600+m*60+s
def lease_spec(p,cidr):
    return {'list':p['tag']+'-admit','address':cidr,'comment':p['tag']+'-lease','disabled':'false'}
def desired(draft):
    # Existing marked packets must also be in the current static coverage.
    # The tested match is supported on mark-connection rules; require exact
    # readback on route marks before adding any admission.
    out=[]
    for k,f in draft['resources']:
        f=dict(f)
        if k=='MANGLE' and f['action']=='mark-routing':f['dst-address-list']=draft['lease_list']
        out.append({'kind':k,'fields':f})
    return out
def same_key(k,row,f):
    return row.get('name' if k=='TABLE' else 'comment')==key(k,f)
def lease_key(r):return str(ipaddress.IPv4Network(r['address'],strict=False))
def state(j):
    p=j.get('port81')
    if p is not None:
        need(p.get('schema')==1 and TAG.fullmatch(p.get('tag','')) and p.get('version') in (6,7)
             and p.get('phase') in ('PREPARE','ACTIVE','WITHDRAW')
             and isinstance(p.get('objects'),list) and isinstance(p.get('entries'),dict),'PORT_JOURNAL')
    return p

class Runtime:
    def __init__(self,j,save,read,write,guard,lists,prepare=lambda:None,nat_anchor=None,rules=None,finish_withdraw=lambda p:None):
        self.j,self.save,self.read,self.write,self.guard,self.lists=j,save,read,write,guard,lists
        self.prepare,self.nat_anchor,self.rules=prepare,nat_anchor,rules
        self.finish_withdraw=finish_withdraw
    @property
    def p(self):return state(self.j)
    def row(self,k,f):
        found=[r for r in self.read(k) if same_key(k,r,f)]
        need(len(found)<=1,'PORT_OBJECT_DUPLICATE')
        return found[0] if found else None
    def rows(self):return {k:self.read(k) for k in KEYS if self.p['version']==7 or k!='TABLE'}
    def mutate(self,k,op,f,detail):
        p=self.p;need(p.get('pending') is None,'PORT_PENDING')
        w=words(k,op,f)
        p['pending']={'kind':k,'op':op,'words':w,'detail':detail};self.save()
        self.guard();self.write(w)
    def done(self):
        self.p['pending']=None;self.save()
    def checked(self,k,row,f):
        need(row is not None,'PORT_ADD_MISSING');valid_row(k,row,f)
        return stable(k,row)
    def wait_checked(self,k,f):
        for delay in (0,.15,.35,.75,1.5,3):
            if delay:time.sleep(delay)
            r=self.row(k,f)
            try:return self.checked(k,r,f)
            except (ValueError,KeyError):
                if delay==3:raise
    def resolve(self):
        """A fresh authenticated snapshot reconciles only exact pending intent.
        No unknown active object or third-party rule is ever removed."""
        p=self.p
        if not p or not p.get('pending'):return
        x=p['pending'];k,op,d=x['kind'],x['op'],x['detail']
        if k=='LEASE':
            found=[r for r in self.lists(p['tag']+'-admit') if lease_key(r)==d['prefix']]
            need(len(found)<=1,'PORT_LEASE_DUPLICATE')
            if op=='add':
                if found:
                    r=found[0];valid_row(k,r,lease_spec(p,d['prefix']))
                    need(0<seconds(r['timeout'])<=TTL,'PORT_LEASE_TIMEOUT')
                    p['entries'][r['.id']]=d['prefix']
            else:
                need(op=='remove','PORT_PENDING_OP')
                if found:need(found[0]['.id']==d['id'],'PORT_LEASE_ID_DRIFT')
                else:p['entries'].pop(d['id'],None)
        else:
            item=p['objects'][d['index']];need(item['kind']==k,'PORT_PENDING_KIND')
            f=item['fields'];r=self.row(k,f)
            if op=='add':
                # A disabled add was authorized only after exact absence.
                if r:item['row']=self.checked(k,r,f)
            elif op=='set':
                need(r and r['.id']==item['row']['.id'],'PORT_PENDING_ID')
                before=item['row'];after=dict(f,disabled=d['disabled'])
                sr=stable(k,r)
                if sr!=before:
                    valid_row(k,r,after)
                    need(all(sr.get(a)==b for a,b in before.items() if a!='disabled'),'PORT_PENDING_SET_DRIFT')
                    item['row']=sr
            elif op=='remove':
                if r:need(stable(k,r)==item['row'],'PORT_PENDING_REMOVE_DRIFT')
                else:item['row']=None
            else:raise ValueError('PORT_PENDING_OP')
        self.done()
    def project(self,now):
        """Return original prefix view only after exact new ownership proof."""
        p=self.p
        if not p:return now
        need(not p.get('pending'),'PORT_PENDING')
        z={k:list(rs) for k,rs in now.items()}
        owned=set()
        for a in p['objects']:
            k,f,old=a['kind'],a['fields'],a.get('row')
            if k not in z:continue
            hits=[r for r in z[k] if same_key(k,r,f)]
            if old is None:need(not hits,'PORT_UNREGISTERED_OBJECT');continue
            need(len(hits)==1 and stable(k,hits[0])==old,'PORT_OWNERSHIP_DRIFT')
            owned.add((k,old['.id']))
        for k,rs in z.items():
            for r in rs:
                if any(p['tag'] in str(value) for value in r.values()):
                    need((k,r.get('.id')) in owned,'PORT_FOREIGN_TAG_REFERENCE')
        return {k:[r for r in rs if (k,r.get('.id')) not in owned] for k,rs in z.items()}
    def new(self,version,draft):
        need(draft.get('execute') is False and TAG.fullmatch(draft['separate_mark']),'PORT_DRAFT')
        from r8125_disabled_stage import validate_draft
        validate_draft(version,draft['separate_mark'],draft['resources'])
        specs=desired(draft);cov=list(draft['timed_static_admission_prefixes'])
        need(0<len(cov)<=2048 and all(str(ipaddress.IPv4Network(x))==x and x!='0.0.0.0/0' for x in cov),'PORT_COVERAGE')
        self.j['port81']={'schema':1,'version':version,'tag':draft['separate_mark'],'phase':'PREPARE','objects':[dict(x,row=None) for x in specs],
                          'coverage':cov,'entries':{},'pending':None,'expanded':False}
        self.save()
    def add(self,i):
        a=self.p['objects'][i];k,f=a['kind'],a['fields']
        if a.get('row') is not None:return
        need(not self.row(k,f),'PORT_ADD_COLLISION')
        args=dict(f)
        if k=='NAT' and self.nat_anchor:
            args['place-before']=self.nat_anchor
        if k=='TABLE' and self.rules:
            from r8125_disabled_stage import dangling_table_references
            need(not dangling_table_references(self.read('TABLE'),self.rules()),'PORT_DANGLING_TABLE')
        self.mutate(k,'add',args,{'index':i})
        a['row']=self.wait_checked(k,f);self.done()
        if k=='TABLE' and self.rules:
            need(not any(r.get('table') in (f['name'],a['row']['.id']) for r in self.rules()),'PORT_TABLE_REBOUND')
    def enable(self,i):
        a=self.p['objects'][i];k,f=a['kind'],a['fields']
        if k=='TABLE':return
        r=self.row(k,f);need(r and stable(k,r)==a['row'],'PORT_ENABLE_DRIFT')
        if r.get('disabled','false')=='false':
            valid_row(k,r,dict(f,disabled='false'));return
        self.mutate(k,'set',{'.id':r['.id'],'disabled':'false'},{'index':i,'disabled':'false'})
        new=self.wait_checked(k,dict(f,disabled='false'))
        need(all(new.get(a)==b for a,b in self.p['objects'][i]['row'].items() if a!='disabled'),'PORT_ENABLE_FIELDS_DRIFT')
        a['row']=new;self.done()
    def leases(self):
        p=self.p;out={}
        for r in self.lists(p['tag']+'-admit'):
            i=r.get('.id');pref=lease_key(r)
            need(p['entries'].get(i)==pref and pref not in [x[0] for x in out.values()],'PORT_LEASE_OWNERSHIP')
            valid_row('LEASE',r,lease_spec(p,pref))
            ttl=seconds(r.get('timeout'));need(0<ttl<=TTL,'PORT_LEASE_TIMEOUT')
            out[i]=(pref,ttl)
        actual={i:x[0] for i,x in out.items()}
        if actual!=p['entries']:p['entries']=actual;self.save()
        return out
    def drop_lease(self,i,pref):
        p=self.p
        self.mutate('LEASE','remove',{'.id':i},{'id':i,'prefix':pref})
        need(not any(r.get('.id')==i for r in self.lists(p['tag']+'-admit')),'PORT_LEASE_REMOVE')
        p['entries'].pop(i,None);self.done()
    def add_lease(self,pref):
        p=self.p;args=dict(lease_spec(p,pref),timeout='15m')
        self.mutate('LEASE','add',args,{'prefix':pref})
        found=[r for r in self.lists(p['tag']+'-admit') if lease_key(r)==pref]
        need(len(found)==1,'PORT_LEASE_ADD_READBACK');r=found[0]
        valid_row('LEASE',r,lease_spec(p,pref));need(0<seconds(r.get('timeout'))<=TTL,'PORT_LEASE_TTL')
        p['entries'][r['.id']]=pref;self.done()
    def withdraw(self):
        p=self.p
        if not p:return
        self.resolve();self.project(self.rows())
        p['phase']='WITHDRAW';self.save()
        for i,(pref,_) in self.leases().items():self.drop_lease(i,pref)
        need(not self.leases(),'PORT_WITHDRAW_LEASE')
        # Router resources are removed in reverse dependency order.
        order={'MANGLE':0,'NAT':1,'ROUTE':2,'TABLE':3}
        for i,a in sorted(enumerate(p['objects']),key=lambda x:order[x[1]['kind']]):
            k,f,old=a['kind'],a['fields'],a.get('row')
            if old is None:continue
            r=self.row(k,f);need(r and stable(k,r)==old,'PORT_REMOVE_DRIFT')
            if k=='TABLE':
                refs={f['name'],old['.id']}
                need(not any(t.get('table') in refs for t in self.rules()),'PORT_TABLE_RULE_DEPENDENCY')
                for kk in ('ROUTE','MANGLE'):
                    need(not any(any(v in refs for v in t.values()) for t in self.read(kk)),'PORT_TABLE_DEPENDENCY')
            self.mutate(k,'remove',{'.id':old['.id']},{'index':i})
            need(not self.row(k,f),'PORT_REMOVE_READBACK');a['row']=None;self.done()
        need(not self.leases(),'PORT_FINAL_LEASE')
        self.finish_withdraw(p)
        self.j.pop('port81');self.save()
    def sync(self,version,draft):
        self.resolve()
        p=self.p
        if p:
            self.project(self.rows())
            old=[{k:a[k] for k in ('kind','fields')} for a in p['objects']]
            if p['phase']=='WITHDRAW' or old!=desired(draft) or p['coverage']!=list(draft['timed_static_admission_prefixes']):
                self.withdraw();p=None
        if not p:
            tag=draft['separate_mark']
            for k in KEYS:
                if version==6 and k=='TABLE':continue
                need(not any(tag in str(x) for r in self.read(k) for x in r.values()),'PORT_NEW_TAG_COLLISION')
            need(not self.lists(draft['lease_list']),'PORT_NEW_LEASE_COLLISION')
            self.new(version,draft)
            self.project(self.rows())
        p=self.p
        # Create all inert resources before enabling the peer capability,
        # then enable route/NAT/rules with no admission until complete.
        for i,a in enumerate(p['objects']):self.add(i)
        self.project(self.rows())
        self.prepare()
        order={'TABLE':0,'ROUTE':1,'NAT':2,'MANGLE':3}
        for i,a in sorted(enumerate(p['objects']),key=lambda x:order[x[1]['kind']]):self.enable(i)
        self.project(self.rows())
        # Prefix matching stays first; exact port NAT must precede any
        # pre-existing general srcnat anchor on v7.
        mangle=self.read('MANGLE');indices={r.get('.id'):i for i,r in enumerate(mangle)}
        portids=[a['row']['.id'] for a in p['objects'] if a['kind']=='MANGLE']
        known=self.j.get('objects',[])
        prior=[a['id'] for a in known if a.get('kind')=='MANGLE'] if isinstance(known,list) else [a['row']['.id'] for a in known.values() if a.get('path')==PATHS['MANGLE']]
        need(all(x in indices for x in prior+portids) and [indices[x] for x in portids]==sorted(indices[x] for x in portids) and (not prior or max(indices[x] for x in prior)<min(indices[x] for x in portids)),'PORT_MANGLE_PRIORITY')
        if self.nat_anchor:
            rows=self.read('NAT');indices={r.get('.id'):i for i,r in enumerate(rows)}
            need(self.nat_anchor in indices and all(a['row']['.id'] in indices and indices[a['row']['.id']]<indices[self.nat_anchor] for a in p['objects'] if a['kind']=='NAT'),'PORT_NAT_PRIORITY')
        wanted=set(p['coverage'])
        for i,(pref,ttl) in self.leases().items():
            if pref not in wanted or ttl<RENEW:self.drop_lease(i,pref)
        existing={x[0] for x in self.leases().values()}
        for pref in p['coverage']:
            if pref not in existing:self.add_lease(pref)
        need({x[0] for x in self.leases().values()}==wanted,'PORT_ADMISSION_COVERAGE')
        self.project(self.rows())
        p['phase']='ACTIVE';self.save()
        return True

def permit(j,w):
    p=state(j)
    if not p or not p.get('pending') or p['pending']['words']!=w:return False
    x=p['pending'];k,op,d=x['kind'],x['op'],x['detail']
    if k=='LEASE':
        if op=='add':
            if d['prefix'] not in p['coverage']:return False
            f=dict(lease_spec(p,d['prefix']),timeout='15m')
        elif op=='remove':
            if p['entries'].get(d['id'])!=d['prefix']:return False
            f={'.id':d['id']}
        else:return False
    else:
        a=p['objects'][d['index']]
        if a['kind']!=k:return False
        if op=='add':
            f=dict(a['fields'])
            if k!='TABLE' and f.get('disabled')!='true':return False
            if k=='NAT' and j.get('nat_anchor'):f['place-before']=j['nat_anchor']
        elif op=='set':
            if k=='TABLE' or d.get('disabled')!='false' or not a.get('row'):return False
            f={'.id':a['row']['.id'],'disabled':'false'}
        elif op=='remove':
            if not a.get('row'):return False
            f={'.id':a['row']['.id']}
        else:return False
    return w==words(k,op,f)
