"""R71: bounded plain API over bound PPP, source-scoped v6 routing, exact durable ownership."""
import hashlib, ipaddress as ip, json, re, secrets, socket, time, contextlib, sys
if "/opt/genius-fast77" not in sys.path:sys.path.append("/opt/genius-fast77")
import port_runtime81 as port
import r8125_router_intent as portplan
from pathlib import Path
import fleet as f
import api_read as wire
ROUTE='/ip/route/'; NAT='/ip/firewall/nat/'; MANGLE='/ip/firewall/mangle/'; LIST='/ip/firewall/address-list/'
PATHS=(ROUTE,NAT,MANGLE,LIST)
IFACE='genius-l2tp-r70'; TTL=600
need=f.need
def active(x):return x.get('disabled','false')=='false' and x.get('invalid','false')=='false'
def oid(x):
    i=x.get('.id');need(isinstance(i,str) and re.fullmatch(r'\*[0-9a-fA-F]+',i),'OBJECT_ID');return i
def prefix(s):return str(ip.IPv4Network(s,strict=False))
def seconds(s):
    if re.fullmatch(r'\d\d:\d\d:\d\d',s or ''):
        h,m,z=map(int,s.split(':'));need(m<60 and z<60,'TIMEOUT');return h*3600+m*60+z
    m=re.fullmatch(r'(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?',s or '')
    need(m and any(m.groups()),'TIMEOUT')
    h,m,z=map(lambda x:int(x or 0),m.groups());return h*3600+m*60+z
def stable(path,r):
    omit={'bytes','packets'}
    if path==ROUTE:omit|={'active','inactive','gateway-status','immediate-gw','age'}
    if path==LIST:omit|={'timeout','creation-time'}
    out={k:v for k,v in r.items() if k not in omit}
    if path==LIST:out['address']=prefix(out['address'])
    return out
def field_equal(k,actual,expected):
    if actual==expected:return True
    # RouterOS may print a host as bare IPv4 or /32. Never equate
    # ranges, address lists, negation, IPv6, or different networks.
    if k in ('address','src-address','dst-address') and isinstance(actual,str) and isinstance(expected,str):
        try:return ip.IPv4Network(actual)==ip.IPv4Network(expected)
        except ValueError:return False
    return False
def mismatch(row,spec):
    return sorted(k for k,v in spec.items() if not field_equal(k,row.get(k,'false' if k=='disabled' else None),v))
def match(row,spec):
    return not mismatch(row,spec)
def shape(path,x,spec):
    oid(x)
    need(match(stable(path,x),spec) and active(x),'ADD_SHAPE')
    need((x.get('dynamic')=='true' and 0<seconds(x['timeout'])<=TTL) if path==LIST else x.get('dynamic','false')=='false','DYNAMIC_SHAPE')
def key16(p):return hashlib.sha256(p.encode()).hexdigest()[:16]
def expected_add(j,path,spec):
    """Accept only specs this engine could have durably generated."""
    tag=j['tag'];lst=tag+'-d'
    need(isinstance(spec,dict) and path in PATHS,'JOURNAL_REVIEW')
    if path==ROUTE:
        p=spec.get('dst-address','')
        need(p==str(ip.IPv4Network(p)) and p!='0.0.0.0/0','JOURNAL_REVIEW')
        want={'dst-address':p,'gateway':IFACE,'routing-mark':tag,'distance':'1','comment':tag+'-r-'+key16(p),'disabled':'false'}
    elif path==LIST:
        p=spec.get('address','')
        need(p==str(ip.IPv4Network(p)) and p!='0.0.0.0/0','JOURNAL_REVIEW')
        want={'list':lst,'address':p,'comment':tag+'-l-'+key16(p),'disabled':'false'}
    elif path==NAT:
        want={'chain':'srcnat','action':'masquerade','out-interface':IFACE,'comment':tag+'-nat','disabled':'false'}
    else:
        n=spec.get('in-interface');net=spec.get('src-address');proto=spec.get('protocol')
        need([n,net] in (j['scope'] or []) and proto in ('tcp','udp'),'JOURNAL_REVIEW')
        want={'chain':'prerouting','action':'mark-routing','in-interface':n,'src-address':net,'dst-address-list':lst,'dst-address-type':'!local','protocol':proto,'new-routing-mark':tag,'passthrough':'false','comment':tag+'-m-'+key16(n+' '+net+' '+proto),'disabled':'false'}
    need(spec==want,'JOURNAL_REVIEW')
    return spec['comment']
def bounded(s,words,limit=4096):
    data=b''.join(wire.encode_len(len(w.encode()))+w.encode() for w in words)+b'\0';s.sendall(data);rows=[];end=time.monotonic()+15;trap=False
    for _ in range(limit+2):
        sentence=[]
        for _ in range(128):
            w=wire.read_word(s,end)
            if w is None:break
            sentence.append(w)
        else:raise ValueError('WORD_LIMIT')
        need(bool(sentence),'EMPTY_REPLY')
        if sentence[0]=='!done':
            need(not trap and (words[0]!='/login' or not any(w.startswith('=ret=') for w in sentence[1:])),'API_REJECTED');return rows
        if sentence[0]=='!trap':trap=True;continue
        if sentence[0]=='!empty':continue
        need(sentence[0]=='!re' and not trap and len(rows)<limit,'API_RESPONSE')
        d={}
        for w in sentence[1:]:
            need(w.startswith('=') and '=' in w[1:],'API_FIELD')
            k,v=w[1:].split('=',1);need(k not in d,'API_FIELD');d[k]=v
        rows.append(d)
    raise ValueError('ROW_LIMIT')
class Client:
    def __init__(self,r,iface):self.r=r;self.iface=iface;self.s=None
    def __enter__(self):
        r=self.r;a=r['api'];u,pw=f.decrypt(r)
        raw=f.api_socket(r,a['port'],self.iface)
        try:
            self.s=raw;bounded(self.s,['/login','=name='+u,'=password='+pw])
            i=self.read('/system/identity/','name');v=self.read('/system/resource/','version,board-name')
            need(len(i)==len(v)==1 and i[0]['name']==a['identity'] and v[0].get('board-name','')==a['board'] and v[0]['version'].startswith('6.49.'),'IDENTITY_DRIFT')
            roles=self.read('/user/','group',['?name='+u]);need(len(roles)==1,'API_USER')
            g=self.read('/user/group/','policy',['?name='+roles[0]['group']])
            need(len(g)==1 and {'read','write','api'}<=set(g[0]['policy'].split(',')),'API_WRITE_REQUIRED')
            return self
        except BaseException:
            if self.s:self.s.close()
            raw.close();raise
    def __exit__(self,*a):self.s.close()
    def read(self,path,fields=None,q=()):
        return bounded(self.s,[path+'print']+(['=.proplist='+fields] if fields else [])+list(q))
    def write(self,path,op,fields):
        need(path in PATHS and op in ('add','remove'),'WRITE_SCOPE')
        return bounded(self.s,[path+op]+['='+k+'='+v for k,v in fields.items()])
def safe_name(n):return isinstance(n,str) and 1<=len(n)<=128 and not n.startswith(('*','!')) and all(32<=ord(c)<127 for c in n) and ',' not in n
def scope(c,r,targets,tag):
    ps=[ip.IPv4Network(x) for x in targets]
    conn=c.read('/interface/l2tp-client/','name,connect-to,add-default-route,use-peer-dns,use-ipsec,disabled,running,comment,user',['?name='+IFACE])
    need(len(conn)==1 and conn[0].get('use-ipsec') in ('no','false') and conn[0].get('add-default-route') in ('no','false') and conn[0].get('use-peer-dns') in ('no','false') and match(conn[0],{'name':IFACE,'connect-to':f.PUBLIC,'running':'true','comment':'GENIUS-R70-L2TP','user':f.login(r['slot']),'disabled':'false'}),'L2TP_INTERFACE_BINDING')
    aa=[x for x in c.read('/ip/address/','address,interface,disabled,invalid,dynamic') if active(x)]
    need(any(x.get('interface')==IFACE and x.get('address')==f.peer(r['slot'])+'/32' for x in aa),'VPN_ADDRESS')
    allnets=[ip.IPv4Interface(x['address']).network for x in aa]
    need(not any(n.overlaps(p) for n in allnets for p in ps),'LOCAL_TARGET_OVERLAP')
    routes=c.read(ROUTE)
    defaults=[x for x in routes if active(x) and x.get('active')=='true' and x.get('dst-address')=='0.0.0.0/0' and not x.get('routing-mark')]
    need(defaults and all(IFACE not in x.get('gateway','') for x in defaults),'DEFAULT_ROUTE')
    # Do not overwrite an existing specific user route to a target.
    for x in routes:
        if not active(x) or x.get('comment','').startswith(tag+'-') or x.get('dst-address')=='0.0.0.0/0':continue
        need(not any(ip.IPv4Network(x['dst-address'],strict=False).overlaps(p) for p in ps),'FOREIGN_ROUTE_OVERLAP')
    members=c.read('/interface/list/member/','interface,list,disabled,invalid')
    lan={x['interface'] for x in members if active(x) and x['list']=='LAN'}
    wan={x['interface'] for x in members if active(x) and x['list']=='WAN'}
    wan|={x['interface'] for x in c.read('/ip/dhcp-client/','interface,disabled,invalid') if active(x)}
    if not lan:
        for path in ('/ip/dhcp-server/','/ip/hotspot/'):
            lan|={x['interface'] for x in c.read(path,'interface,disabled,invalid') if active(x)}
    for x in defaults:
        for g in x['gateway'].split(','):
            wan.add(g.split('%')[-1])
            try:a=ip.IPv4Address(g.split('%')[0])
            except ValueError:continue
            wan|={y['interface'] for y in aa if a in ip.IPv4Interface(y['address']).network}
    ifaces={x['name']:x for x in c.read('/interface/','name,type,running,disabled')}
    ports={x['interface']:x['bridge'] for x in c.read('/interface/bridge/port/','interface,bridge,disabled,invalid') if active(x)}
    wan|={b for p,b in ports.items() if p in wan}
    need(lan and len(lan)<=8 and not lan&(wan|{IFACE}|set(ports)),'LAN_SCOPE_REVIEW')
    out=[]
    for n in sorted(lan):
        x=ifaces.get(n,{});need(safe_name(n) and active(x) and x.get('running')=='true' and x.get('type') in ('bridge','ether','vlan','bonding','wlan'),'LAN_INTERFACE')
        ns=[ip.IPv4Interface(a['address']).network for a in aa if a['interface']==n and a.get('dynamic','false')=='false' and ip.IPv4Interface(a['address']).network.prefixlen<32]
        need(ns and not any(y.overlaps(f.POOL) for y in ns),'LAN_NETWORK')
        out.extend((n,str(y)) for y in ip.collapse_addresses(ns))
    need(len(out)<=16,'LAN_SCOPE_LIMIT')
    need(not any(active(x) for x in c.read('/ip/route/rule/','disabled,invalid')),'EXISTING_ROUTING_RULE')
    track=c.read('/ip/firewall/connection/tracking/','enabled');need(len(track)==1 and track[0]['enabled'] in ('yes','auto'),'CONNTRACK_REQUIRED')
    for path,bad in (('/ip/firewall/filter/',{'fasttrack-connection'}),('/ip/firewall/raw/',{'notrack'}),(MANGLE,{'mark-routing','route','fasttrack-connection'})):
        for x in c.read(path,'action,chain,disabled,invalid,comment'):
            if active(x) and not x.get('comment','').startswith(tag+'-'):
                need(x.get('action') not in bad,'EXISTING_PATH_POLICY')
                if path==MANGLE and x.get('chain')=='prerouting':need(x.get('action') not in ('accept','jump','return'),'MANGLE_ORDER_REVIEW')
    return out
class Sync:
    def __init__(self,r,c,path,guard):self.r=r;self.c=c;self.path=path;self.guard=guard
    def save(self):f.atomic(self.path,json.dumps(self.j,separators=(',',':'),sort_keys=True))
    def load(self):
        a=self.r['api'];key=[self.r['slot'],self.r['name'],a['transport'],a['identity'],a['board']]
        if self.path.exists():
            self.j=json.loads(f.read(self.path))
            need(self.j['schema']==1 and self.j['binding']==key,'JOURNAL_REVIEW')
        else:self.j={'schema':1,'binding':key,'tag':'g71-'+secrets.token_hex(6),'objects':{},'pending':None,'scope':None};self.save()
        self.tag=self.j['tag'];need(re.fullmatch(r'g71-[0-9a-f]{12}',self.tag),'TAG');self.lst=self.tag+'-d'
        if self.j['pending']:self.recover_pending()
    def recover_view(self,pend):
        """Read all owned paths; permit precisely the pending operation.
        Any unrelated foreign reference, duplicate or drift remains REVIEW.
        Expired timed entries are handled only as in normal ownership checks.
        """
        known=self.j['objects'];path=pend['path'];op=pend['op']
        need(isinstance(known,dict) and path in PATHS,'JOURNAL_REVIEW')
        if op=='add':
            need(set(pend)=={'op','path','spec'},'JOURNAL_REVIEW')
            cm=expected_add(self.j,path,pend['spec'])
            need(cm not in known,'JOURNAL_REVIEW')
        elif op=='remove':
            need(set(pend)=={'op','path','row'} and isinstance(pend['row'],dict),'JOURNAL_REVIEW')
            cm=pend['row'].get('comment','')
            need(cm.startswith(self.tag+'-') and known.get(cm)=={'path':path,'row':pend['row']},'JOURNAL_REVIEW')
            oid(pend['row'])
        else:raise ValueError('JOURNAL_REVIEW')
        seen={}
        for p in PATHS:
            for x in self.rows(p):
                c=x.get('comment','')
                if not (c.startswith(self.tag+'-') or any(self.tag in str(v) for k,v in x.items() if k!='comment')):continue
                need(c not in seen,'TAG_DUPLICATE')
                norm=stable(p,x)
                if op=='add' and c==cm:
                    need(p==path,'FOREIGN_OR_DRIFTED_OBJECT')
                    try:shape(p,x,pend['spec'])
                    except (ValueError,KeyError):
                        fields=mismatch(norm,pend['spec'])
                        print('R72_4_PENDING_READBACK_FIELDS SLOT='+str(self.r['slot'])+' PATH='+p+' FIELDS='+','.join(fields),flush=True)
                        raise
                else:
                    need(known.get(c)=={'path':p,'row':norm},'FOREIGN_OR_DRIFTED_OBJECT')
                    oid(x)
                    if p==LIST:need(active(x) and x.get('dynamic')=='true' and 0<seconds(x['timeout'])<=TTL,'LIST_LEASE')
                seen[c]={'path':p,'row':norm}
        for c,v in known.items():
            if c not in seen:
                need(v['path']==LIST or (op=='remove' and c==cm),'OWNED_OBJECT_MISSING')
        # No replay of an ambiguous write: only reconcile its proven result.
        # A timed list candidate may already have expired; normal sync can renew.
        if op=='add':need(cm in seen or path==LIST,'PENDING_ADD_NOT_FOUND')
        else:need(cm not in seen,'PENDING_REMOVE_NOT_CONFIRMED')
        return seen
    def recover_pending(self):
        pend=self.j['pending']
        need(isinstance(pend,dict) and pend.get('op') in ('add','remove') and pend.get('path') in PATHS,'JOURNAL_REVIEW')
        # The previous worker's API connection has closed. Re-read twice on
        # a fresh bound connection; never adopt a mismatched object.
        self.guard()
        first=self.recover_view(pend)
        time.sleep(.25)
        second=self.recover_view(pend)
        need(first==second,'PENDING_READBACK_CHANGED')
        self.guard()
        self.j['objects']=second;self.j['pending']=None;self.save()
        print('R72_4_PENDING_RECOVERED SLOT='+str(self.r['slot'])+' OP='+pend['op']+' PATH='+pend['path'],flush=True)
    def rows(self,path):
        return self.c.read(path,None,['?list='+self.lst] if path==LIST else [])
    def owned(self,path):
        rows=self.rows(path);owned={};known=self.j['objects']
        for x in rows:
            c=x.get('comment','');linked=c.startswith(self.tag+'-') or any(self.tag in str(v) for k,v in x.items() if k!='comment')
            if not linked:continue
            need(c in known and known[c]['path']==path and stable(path,x)==known[c]['row'],'FOREIGN_OR_DRIFTED_OBJECT')
            need(c not in owned,'TAG_DUPLICATE')
            if path==LIST:need(active(x) and x.get('dynamic')=='true' and 0<seconds(x['timeout'])<=TTL,'LIST_LEASE')
            owned[c]=x
        for c,v in list(known.items()):
            if v['path']==path and c not in owned:
                need(path==LIST,'OWNED_OBJECT_MISSING')
                known.pop(c);self.save()
        return rows,owned
    def add(self,path,spec,place=None):
        c=expected_add(self.j,path,spec);rows,_=self.owned(path);need(not any(x.get('comment')==c for x in rows),'TAG_COLLISION')
        self.guard();self.j['pending']={'op':'add','path':path,'spec':spec};self.save()
        args=dict(spec)
        if place:args['place-before']=place
        if path==LIST:args['timeout']='10m'
        self.c.write(path,'add',args)
        # Read-only retry after one acknowledged add. RouterOS can expose
        # incomplete/asynchronous fields immediately after creating a rule.
        for delay in (0,.15,.35,.75,1.5,3):
            if delay:time.sleep(delay)
            hits=[x for x in self.rows(path) if x.get('comment')==c]
            need(len(hits)<=1,'TAG_DUPLICATE')
            try:
                need(len(hits)==1,'ADD_READBACK')
                x=hits[0];shape(path,x,spec)
                normalized=stable(path,x)
                break
            except (ValueError,KeyError) as e:
                if delay==3:
                    fields=mismatch(stable(path,hits[0]),spec) if hits and (path!=LIST or 'address' in hits[0]) else []
                    print('R72_4_READBACK_REVIEW SLOT='+str(self.r['slot'])+' PATH='+path+' FIELDS='+','.join(fields),flush=True)
                    raise
        self.guard()
        self.j['objects'][c]={'path':path,'row':normalized};self.j['pending']=None;self.save()
    def remove(self,path,c):
        _,owned=self.owned(path)
        if c not in owned:return
        x=owned[c];self.guard();self.j['pending']={'op':'remove','path':path,'row':stable(path,x)};self.save()
        self.c.write(path,'remove',{'.id':oid(x)})
        for delay in (0,.15,.35,.75,1.5,3):
            if delay:time.sleep(delay)
            if not any(y.get('comment')==c for y in self.rows(path)):break
        else:raise ValueError('REMOVE_READBACK')
        self.guard()
        del self.j['objects'][c];self.j['pending']=None;self.save()
    def ensure(self,path,spec,place=None,owned=None):
        if owned is None:_,owned=self.owned(path)
        c=spec['comment']
        if c not in owned:self.add(path,spec,place)
        else:need(match(stable(path,owned[c]),spec) and active(owned[c]),'RULE_DRIFT')
    def port_engine(self):
        inv={v:k for k,v in port.PATHS.items()}
        def call(w):
            need(port.permit(self.j,w),'PORT_NONJOURNALED_WRITE')
            self.guard()
            return bounded(self.c.s,w)
        def listed(name):return self.c.read(LIST,None,['?list='+name])
        return port.Runtime(self.j,self.save,lambda k:self.c.read(port.PATHS[k]),call,self.guard,listed)
    def port_view(self,engine):
        # Full exact verification before projecting only exact comments from
        # reduced-proplist queries used by the legacy scope check.
        if not port.state(self.j):return self.c
        engine.project(engine.rows())
        owned={a['fields']['comment']:a['row'] for a in engine.p['objects'] if a.get('row') is not None}
        c=self.c
        class View:
            def read(_,path,fields=None,q=()):
                rows=c.read(path,fields,q)
                if path not in (ROUTE,MANGLE,NAT):return rows
                out=[]
                for row in rows:
                    cm=row.get('comment')
                    if cm not in owned:out.append(row);continue
                    before=owned[cm]
                    need(all(row.get(k)==v for k,v in before.items() if k in row and k not in ('active','inactive','gateway-status','immediate-gw','age','scope','target-scope','bytes','packets')),'PORT_PROJECTED_ROW_DRIFT')
                return out
        return View()
    def sync(self,targets,port_enabled=False):
        self.load();engine=self.port_engine();engine.resolve()
        self.port_ready=False;self.port_review=None
        if not port_enabled:engine.withdraw()
        for path in PATHS:self.owned(path)
        sc=scope(self.port_view(engine),self.r,targets,self.tag)
        if self.j['scope'] is None:self.j['scope']=[list(x) for x in sc];self.save()
        need(self.j['scope']==[list(x) for x in sc],'LAN_SCOPE_DRIFT')
        # Marked table has explicit feed routes only, never a default route.
        key=lambda p:hashlib.sha256(p.encode()).hexdigest()[:16]
        desired={self.tag+'-r-'+key(p):{'dst-address':p,'gateway':IFACE,'routing-mark':self.tag,'distance':'1','comment':self.tag+'-r-'+key(p),'disabled':'false'} for p in targets}
        leases={self.tag+'-l-'+key(p):{'list':self.lst,'address':p,'comment':self.tag+'-l-'+key(p),'disabled':'false'} for p in targets}
        _,old=self.owned(LIST)
        for c,x in old.items():
            if c not in leases or seconds(x['timeout'])<180:self.remove(LIST,c)
        _,old=self.owned(ROUTE)
        for c in old:
            if c not in desired:self.remove(ROUTE,c)
        _,existing=self.owned(ROUTE)
        for spec in desired.values():self.ensure(ROUTE,spec,owned=existing)
        nat,owned=self.owned(NAT)
        ns={'chain':'srcnat','action':'masquerade','out-interface':IFACE,'comment':self.tag+'-nat','disabled':'false'}
        anchor=next((x for x in nat if x.get('chain')=='srcnat' and active(x) and x.get('comment')!=ns['comment']),None)
        if anchor:need(anchor.get('dynamic','false')=='false','DYNAMIC_SRCNAT_ANCHOR')
        self.ensure(NAT,ns,oid(anchor) if anchor else None)
        nat,_=self.owned(NAT);first=next(x for x in nat if x.get('chain')=='srcnat' and active(x))
        need(first.get('comment')==ns['comment'],'NAT_ORDER')
        _,existing_m=self.owned(MANGLE)
        want_m=set()
        for n,net in sc:
            for proto in ('tcp','udp'):
                cm=self.tag+'-m-'+key(n+' '+net+' '+proto)
                want_m.add(cm)
                self.ensure(MANGLE,{'chain':'prerouting','action':'mark-routing','in-interface':n,'src-address':net,'dst-address-list':self.lst,'dst-address-type':'!local','protocol':proto,'new-routing-mark':self.tag,'passthrough':'false','comment':cm,'disabled':'false'},owned=existing_m)
        _,existing_l=self.owned(LIST)
        for spec in leases.values():self.ensure(LIST,spec,owned=existing_l)
        _,rr=self.owned(ROUTE);_,ll=self.owned(LIST)
        need(set(rr)==set(desired) and all(x.get('active')=='true' for x in rr.values()),'ROUTE_ACTIVE_READBACK')
        need(set(ll)==set(leases) and all(seconds(x['timeout'])>60 for x in ll.values()),'LIST_READBACK')
        need(set(self.owned(MANGLE)[1])==want_m and set(self.owned(NAT)[1])=={ns['comment']},'RULE_COUNT')
        if port_enabled:
            try:
                projected=engine.project(engine.rows()) if engine.p else {k:self.c.read(port.PATHS[k]) for k in ('ROUTE','MANGLE','NAT')}
                ids={x['.id'] for x in rr.values()}
                protected=portplan.foreign_exclusions(projected['ROUTE'],ids,self.c.read('/ip/address/','address,interface,disabled,invalid,dynamic'))
                draft=portplan.intent(6,self.tag[4:],f.peer(self.r['slot']),f.PUBLIC,sc,protected)
                self.port_ready=engine.sync(6,draft)
                engine.project(engine.rows())
            except Exception as exc:
                self.port_ready=False;z=str(exc)
                self.port_review=z if re.fullmatch('[A-Z0-9_]{1,100}',z) else type(exc).__name__
        return len(rr)
