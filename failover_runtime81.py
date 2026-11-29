"""Journaled strict failover overlay. No unrestricted RouterOS writes.

The caller holds the existing peer reconciliation lock. Persist exact intent
before every mutation; project only verified, journaled filter/mangle IDs.
Any unverified or stale overlay is a peer-local review, not a fleet stop.
"""
import copy,hashlib,ipaddress,json,re,time,stat
from pathlib import Path
from failover_lease_guard81 import PATHS,tag_for,need,static_entry,rule_plan
from failover_strict81 import strengthen
from failover_production_plan81 import owned_journal,canonical,MATCH,port_set
from r8125_disabled_stage import equal,OID

MARKER=Path('/opt/genius-fast77/failover-enabled')
CANARY=Path('/opt/genius-fast77/failover-canary81.json')
CONN='/ip/firewall/connection/'
CONN_FIELDS='=.proplist=.id,protocol,src-address,dst-address,src-port,dst-port,connection-mark,fasttrack,hw-offload'
NO_L3HW={'CCR2004-16G-2S+':{'Marvell-88E6191X'},'RB4011iGS+':{'Realtek-RTL8367'},'RB5009UG+S+':{'Marvell-88E6393X'}}
FIELDS={
 'FILTER':'.id,chain,action,comment,disabled,dynamic,invalid,in-interface,in-interface-list,out-interface,out-interface-list,src-address,dst-address,src-address-list,dst-address-list,dst-address-type,protocol,dst-port,src-port,connection-mark,hw-offload,icmp-options,content,connection-state,connection-nat-state,packet-mark,routing-mark,ipsec-policy,packets',
 'MANGLE':'.id,chain,action,comment,disabled,dynamic,invalid,in-interface,in-interface-list,out-interface,out-interface-list,src-address,dst-address,src-address-list,dst-address-list,dst-address-type,protocol,dst-port,src-port,connection-mark,new-connection-mark,new-routing-mark,passthrough,connection-state,connection-nat-state,packet-mark,routing-mark,ipsec-policy',
 'LIST':'.id,list,address,comment,disabled,dynamic,timeout',
 'SCHED':'.id,name,comment,disabled,interval,policy,start-time',
}
EXTRA={
 '/interface/wireguard/peers/print':'=.proplist=.id,interface,disabled,persistent-keepalive,last-handshake',
 '/interface/l2tp-client/print':'=.proplist=.id,name,running,disabled',
 '/interface/ethernet/switch/print':'=.proplist=.id,name,type,l3-hw-offloading',
 '/system/resource/print':'=.proplist=board-name,version',
 '/interface/ethernet/switch/port/print':'=.proplist=.id,name,l3-hw-offloading',
 '/ip/route/print':'=.proplist=.id,dst-address,routing-table,active,hw-offloaded',
}
def flag(v):return v in ('true','yes')
def enabled():
    try:
        s=MARKER.lstat()
        return stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and MARKER.read_text().strip() in ('R81_STRICT_FAILOVER_V1','R81_STRICT_FAILOVER_V2')
    except OSError:return False

def canary_allows(peer):
    try:
        st=CANARY.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<4096,'CANARY_FILE')
        d=json.loads(CANARY.read_text())
        need(isinstance(d,list) and all(isinstance(x,str) and ipaddress.IPv4Address(x) for x in d),'CANARY_FORMAT')
        return peer in d
    except FileNotFoundError:return True

def sched_script_words(t):
    return [PATHS['SCHED']+'print','=.proplist=.id,name,on-event','?name='+t]

def conn_words(proto=None,oid=None):
    if oid:
        need(OID.fullmatch(oid),'FT_CONN_ID')
        return [CONN+'print',CONN_FIELDS,'?.id='+oid]
    need(proto in ('tcp','udp'),'FT_CONN_PROTO')
    return [CONN+'print',CONN_FIELDS,'?protocol='+proto]

def conn_tuple(r):
    def endpoint(a,k):
        v=r.get(a,'');p=r.get(k)
        if ':' in v:
            v,x=v.rsplit(':',1)
            need(not p or p==x,'FT_CONN_PORT_DRIFT')
            p=x
        need(isinstance(p,str) and p.isdigit() and 1<=int(p)<=65535,'FT_CONN_PORT')
        return ipaddress.IPv4Address(v),int(p)
    need(r.get('protocol') in ('tcp','udp','6','17'),'FT_CONN_PROTO')
    src,sp=endpoint('src-address','src-port');dst,dp=endpoint('dst-address','dst-port')
    return str(src),sp,str(dst),dp,'tcp' if r['protocol'] in ('tcp','6') else 'udp'

def conn_digest(r):
    return hashlib.sha256(json.dumps(conn_tuple(r),separators=(',',':')).encode()).hexdigest()

def fasttracked(r):
    return flag(r.get('fasttrack')) or flag(r.get('hw-offload'))

def selection(p):
    # Compile only the exact journaled, enabled selectors once per scan.
    # The live ID/tuple is still re-read before each removal.
    t=p['tag'];lists={}
    for a in p['items']:
        f=a['fields']
        if a['kind']=='LIST' and a.get('id') and not flag(f.get('disabled')):
            lists.setdefault(f['list'],[]).append(ipaddress.IPv4Network(f['address']))
    scopes=tuple(lists.get(t+'-src',[]));rules=[]
    for a in p['items']:
        f=a['fields']
        if a['kind']!='FILTER' or '-guard-' not in f.get('comment','') or not a.get('id') or flag(f.get('disabled')):continue
        rules.append((f['protocol'],tuple(lists.get(f['dst-address-list'],[])),
                      port_set(f['dst-port']) if 'dst-port' in f else None,
                      ipaddress.IPv4Network(f['src-address']) if 'src-address' in f else None))
    def match(r):
        src,sp,dst,dp,proto=conn_tuple(r);src=ipaddress.IPv4Address(src);dst=ipaddress.IPv4Address(dst)
        for protocol,nets,ports,source in rules:
            if protocol!=proto or (ports is not None and dp not in ports) or not any(dst in n for n in nets):continue
            if source is not None:
                if src not in source:continue
            elif not any(src in n for n in scopes):
                need(not fasttracked(r),'FAILOVER_FT_SOURCE_UNPROVEN');continue
            return True
        return False
    return match

def selected(p,r):return selection(p)(r)

def key(k,f):
    if k=='SCHED':return 'name:'+f['name']
    if k=='FILTER' and f.get('chain','').endswith('-state'):return 'chain:'+f['chain']
    return 'comment:'+f['comment']

def comparable(k,a,b):
    if k in ('disabled','passthrough'):return flag(a)==flag(b)
    if k in ('address','src-address','dst-address'):
        try:return ipaddress.IPv4Network(a)==ipaddress.IPv4Network(b)
        except (ValueError,TypeError):return False
    if k=='protocol':return a==b or a=={'tcp':'6','udp':'17','icmp':'1'}.get(b)
    if k=='icmp-options':return a==b or (b=='8:0' and a=='8:0-0')
    if k=='interval':return a in ('3s','00:00:03','00:00:03.000') and b=='3s'
    if k=='policy':return {x for x in (a or '').split(',') if x and not x.startswith('!')}==set(b.split(','))
    if k=='start-time':return a in ('00:00:00','00:00:00.000') and b=='00:00:00'
    if k=='on-event':
        def tokens(s):return re.findall(r'"(?:\\.|[^"\\])*"|[^\s"{};():=+<>!]+|[^\s]',s or '')
        return tokens(a)==tokens(b)
    return equal(k,a,b)

def state(j):
    p=j.get('failover81')
    if p is not None:
        need(p.get('schema')==1 and re.fullmatch(r'g81fg[0-9a-f]{12}',p.get('tag',''))
          and p.get('phase') in ('PREPARE','ACTIVE','WITHDRAW')
          and isinstance(p.get('items'),list),'FAILOVER_JOURNAL')
    return p

def read_words(k,t=None):
    w=[PATHS[k]+'print','=.proplist='+FIELDS[k]]
    if k=='LIST':need(t and re.fullmatch('g81fg[0-9a-f]{12}-(src|prefix|port|down)',t),'FAILOVER_LIST');w+=['?list='+t]
    if k=='SCHED':need(t and re.fullmatch('g81fg[0-9a-f]{12}',t),'FAILOVER_SCHED');w+=['?name='+t]
    return w

def is_read(j,w):
    if not j or not isinstance(w,list):return False
    p=state(j)
    # Read-only preflight queries can run before creation of the journal.
    if w in [[a,b] for a,b in EXTRA.items()]:return True
    if w in [read_words('FILTER'),read_words('MANGLE')]:return True
    if not p:return False
    t=p['tag']
    if w==sched_script_words(t):return True
    if p.get('version')==6 and w==[PATHS['FILTER']+'print'] and any(a['kind']=='FILTER' and a['fields'].get('comment')==t+'-rx' for a in p['items']):return True
    if p.get('version')==7 and (w in [conn_words('tcp'),conn_words('udp')] or (p.get('flush_pending') and w==conn_words(oid=p['flush_pending']['id']))):return True
    if w==read_words('SCHED',t) or w in [read_words('LIST',t+'-'+k) for k in ('src','prefix','port','down')]:return True
    # Exact item lookup uses only an already journaled object key.
    return any(w==item_words(a) for a in p['items'])

def item_words(a):
    k,f=a['kind'],a['fields'];fld,val=key(k,f).split(':',1)
    return [PATHS[k]+'print','=.proplist='+FIELDS[k],'?'+fld+'='+val]

class QueryTrap(ValueError):
    def __init__(self,command,kind):
        super().__init__('FAILOVER_QUERY_REJECTED')
        self.command=command;self.kind=kind

def trap_kind(parts):
    msg=next((x[9:].lower() for x in parts if x.startswith('=message=')),'')
    for pattern,kind in ((r'no such item|invalid internal item|item not found|no such connection','ITEM_ABSENT'),
        (r'not enough permissions|permission denied|not permitted|not allowed','PERMISSION'),
        (r'unknown parameter|invalid argument|invalid value|input does not match|unknown property','ARGUMENT'),
        (r'busy|timeout|timed out|interrupted','BUSY')):
        if re.search(pattern,msg):return kind
    return 'OTHER'

def wide_exchange(s,w,deadline,api):
    for attempt in range(2):
        try:return wide_exchange_once(s,w,deadline,api)
        except QueryTrap as exc:
            if attempt or not w[0].endswith('/print') or exc.kind in ('PERMISSION','ARGUMENT') or time.monotonic()+.2>=deadline:raise
            time.sleep(.15)

def wide_exchange_once(s,w,deadline,api):
    # Long exact scheduler and connection-table responses require the
    # actual transaction deadline, not a 2s idle-read timeout.
    def readn(n):
        out=bytearray()
        while len(out)<n:
            left=deadline-time.monotonic()
            if left<=0:raise TimeoutError('FAILOVER_API_TIMEOUT')
            s.settimeout(left);x=s.recv(n-len(out))
            if not x:raise ConnectionError('FAILOVER_API_CLOSED')
            out.extend(x)
        return bytes(out)
    s.sendall(b''.join(api.encode_len(len(x.encode()))+x.encode() for x in w)+b'\0')
    out=[];size=0;trap=None
    conn=w[0]==CONN+'print';limit=32768 if conn else 4096
    cap=16*1024*1024 if conn else 4*1024*1024
    for _ in range(limit+3):
        parts=[]
        for __ in range(65):
            b=readn(1)[0]
            n=b if b<128 else ((b&63)<<8)|readn(1)[0] if b<192 else -1
            need(0<=n<16384,'FAILOVER_API_LENGTH')
            if not n:break
            x=readn(n).decode('utf-8')
            size+=n;need(size<=cap,'FAILOVER_READ_LIMIT');parts.append(x)
        else:raise ValueError('FAILOVER_SENTENCE_LIMIT')
        need(parts,'FAILOVER_EMPTY_REPLY')
        if parts[0]=='!trap':trap=trap_kind(parts);continue
        if parts[0]=='!fatal':raise ConnectionError('FAILOVER_API_FATAL')
        if parts[0]=='!done':
            if trap:raise QueryTrap(w[0],trap)
            return out
        if parts[0]=='!empty':continue
        need(parts[0]=='!re' and len(out)<limit and not trap,'FAILOVER_QUERY_REJECTED')
        row={}
        for x in parts[1:]:
            need(x.startswith('=') and '=' in x[1:],'FAILOVER_API_FIELD')
            k,v=x[1:].split('=',1);need(k not in row,'FAILOVER_API_FIELD');row[k]=v
        out.append(row)
    raise ValueError('FAILOVER_ROW_LIMIT')

def words(k,op,f):
    # Store.save serializes with sort_keys=True. Validate the same command
    # regardless of the in-memory ordering of its field dictionary.
    # Keep the optional place-before anchor last for the exact permit check.
    keys=sorted(a for a in f if a!='place-before')
    if 'place-before' in f:keys.append('place-before')
    return [PATHS[k]+op]+['='+a+'='+('yes' if f[a]=='true' else 'no' if f[a]=='false' else f[a]) for a in keys]

def permit(j,w):
    p=state(j)
    c=(p or {}).get('flush_pending')
    if c and p.get('version')==7 and p.get('phase') in ('PREPARE','ACTIVE'):
        if (isinstance(c.get('id'),str) and OID.fullmatch(c['id']) and re.fullmatch('[0-9a-f]{64}',c.get('digest','')) and w==[CONN+'remove','=.id='+c['id']]):return True
    if not p or not p.get('pending') or p['pending'].get('words')!=w:return False
    q=p['pending'];items=[a for a in p['items'] if a['kind']==q['kind'] and key(a['kind'],a['fields'])==q['key']]
    if len(items)!=1:return False
    a=items[0];k=a['kind'];op=q['op']
    if op=='add':
        base=words(k,op,a['fields'])
        return w==base or (k in ('MANGLE','FILTER') and w[:-1]==base and w[-1].startswith('=place-before=') and bool(OID.fullmatch(w[-1].split('=',2)[2])))
    if not a.get('id') or not OID.fullmatch(a['id']):return False
    if op=='set':return w in [words(k,'set',{'.id':a['id'],'disabled':x}) for x in ('true','false')]
    if op=='remove':return w==words(k,'remove',{'.id':a['id']})
    return False

def shape(a,r,mutable=False,cleanup=False):
    k,f=a['kind'],a['fields']
    need(r and OID.fullmatch(r.get('.id','')) and not flag(r.get('dynamic')),'FAILOVER_ROW_ID')
    if a.get('id'):need(r['.id']==a['id'],'FAILOVER_ID_DRIFT')
    state_row=k=='FILTER' and f.get('chain','').endswith('-state')
    for fld,val in f.items():
        if state_row and fld in ('comment','disabled'):
            need(re.fullmatch(r'[0-9]+:[0-3]:[UDX]:[0-9]+',r.get('comment','')),'FAILOVER_STATE_SHAPE');continue
        if mutable and fld=='disabled':continue
        if k=='SCHED' and fld=='comment' and r.get(fld) in (None,''):continue
        need(comparable(fld,r.get(fld),val),'FAILOVER_SHAPE_'+fld.upper().replace('-','_'))
    if not cleanup and not flag(r.get('disabled')):need(not flag(r.get('invalid')),'FAILOVER_INVALID_RULE')
    if a.get('observed'):
        need(stable(a,r)==a['observed'],'FAILOVER_FULL_PROJECTION_DRIFT')
    return r

def stable(a,r):
    omit={'packets','disabled','invalid','timeout'}
    if a['kind']=='FILTER' and a['fields'].get('chain','').endswith('-state'):omit.add('comment')
    return {k:v for k,v in r.items() if k not in omit}

class Runtime:
    def __init__(self,j,save,call,guard):
        self.j,self.save,self.guard=j,save,guard
        def traced(words):
            try:return call(words)
            except QueryTrap as exc:
                if self.p:
                    self.p['last_api_trap']={'command':exc.command,'kind':exc.kind,'updated':int(time.time())}
                    self.save()
                raise
        self.call=traced
        self.verified={}
    @property
    def p(self):return state(self.j)
    def complete_v6_receiver(self,rows):
        # RouterOS v6 can omit matcher fields from a reduced .proplist.
        # Full-row readback was used in the successful live V6 lease pilot.
        # Recover only the exact owned receiver, never relax its matcher.
        if not self.p or self.p.get('version')!=6:return rows
        tag=self.p['tag']+'-rx'
        a=next((a for a in self.p['items'] if a['kind']=='FILTER' and a['fields'].get('comment')==tag),None)
        if not a:return rows
        hits=[r for r in rows if r.get('comment')==tag]
        need(len(hits)<=1,'FAILOVER_RECEIVER_DUPLICATE')
        if not hits or all(comparable(k,hits[0].get(k),v) for k,v in a['fields'].items() if k!='disabled'):return rows
        r=hits[0]
        full=[x for x in self.call([PATHS['FILTER']+'print']) if x.get('comment')==tag]
        need(len(full)==1 and full[0].get('.id')==r.get('.id') and OID.fullmatch(r.get('.id','')),'FAILOVER_ICMP_IDENTITY')
        f=full[0]
        need(all(comparable(k,f.get(k),v) for k,v in a['fields'].items() if k not in ('icmp-options','disabled')),'FAILOVER_ICMP_FULL_SHAPE')
        need(flag(f.get('disabled'))==flag(r.get('disabled')) and not flag(f.get('dynamic')),'FAILOVER_ICMP_FULL_STATE')
        need(comparable('icmp-options',f.get('icmp-options'),a['fields']['icmp-options']),'FAILOVER_ICMP_FULL_OPTIONS')
        # A reduced row is not authoritative for omitted matcher fields.
        # Every intended matcher must be present and exact in the complete
        # readback; reject any contradictory reduced value, never invent one.
        recovered={}
        for k,v in a['fields'].items():
            if k=='disabled':continue
            if k in r and r[k] is not None:
                need(comparable(k,r[k],v),'FAILOVER_RECEIVER_REDUCED_DRIFT')
            else:
                need(k in f and comparable(k,f[k],v),'FAILOVER_RECEIVER_FULL_FIELD')
                recovered[k]=f[k]
        return [dict(x,**recovered) if x.get('.id')==r['.id'] else x for x in rows]
    def read(self,k,t=None):
        rs=self.call(read_words(k,t))
        if k=='FILTER':return self.complete_v6_receiver(rs)
        if k!='SCHED':return rs
        rs=[r for r in rs if r.get('name')==t]
        if not rs:return rs
        need(len(rs)==1,'FAILOVER_SCHED_DUPLICATE')
        sr=[r for r in self.call(sched_script_words(t)) if r.get('name')==t]
        need(len(sr)==1 and sr[0].get('.id')==rs[0].get('.id') and sr[0].get('on-event'),'FAILOVER_SCHED_SCRIPT')
        return [dict(rs[0],**{'on-event':sr[0]['on-event']})]
    def snapshot(self):
        t=self.p['tag']
        return {'FILTER':self.read('FILTER'),'MANGLE':self.read('MANGLE'),
          'SCHED':self.read('SCHED',t),
          'LIST':[r for k in ('src','prefix','port') for r in self.read('LIST',t+'-'+k)]}
    def find(self,a,ss):
        k=a['kind'];fld,val=key(k,a['fields']).split(':',1)
        rows=[r for r in ss[k] if r.get(fld)==val]
        need(len(rows)<=1,'FAILOVER_DUPLICATE');return rows[0] if rows else None
    def lookup(self,a):
        k=a['kind'];rs=self.read(k,a['fields']['name']) if k=='SCHED' else self.call(item_words(a))
        if k=='FILTER':rs=self.complete_v6_receiver(rs)
        return self.find(a,{k:rs})
    def checked(self,a,r=None,mutable=False,cleanup=False):
        # RouterOS may report newly enabled filter/mangle rows as invalid
        # briefly while the rule compilation completes. Never declare an
        # active rule valid until actual readback changes.
        if r is None:r=self.lookup(a)
        for delay in (0,.2,.6,1.2,2.4,4):
            if delay:time.sleep(delay);r=self.lookup(a)
            try:return shape(a,r,mutable=mutable,cleanup=cleanup)
            except ValueError as e:
                if str(e)!='FAILOVER_INVALID_RULE' or delay==4:raise
        raise ValueError('FAILOVER_INVALID_RULE')
    def resolve_flush(self,allow_remove=True):
        p=self.p;c=p.get('flush_pending')
        if not c:return
        rows=[r for r in self.call(conn_words(oid=c['id'])) if r.get('.id')==c['id']]
        need(len(rows)<=1,'FT_CONN_DUPLICATE')
        if rows:
            r=rows[0]
            if conn_digest(r)==c['digest'] and fasttracked(r) and selected(p,r) and allow_remove:
                self.guard()
                try:self.call([CONN+'remove','=.id='+c['id']])
                except QueryTrap as exc:
                    # A connection may expire before the remove arrives.
                    # Only a fully drained API trap can be followed by a
                    # readback; transport failure remains pending.
                    if str(exc)!='FAILOVER_QUERY_REJECTED':raise
                for delay in (0,.15,.35,.7,1.4):
                    if delay:time.sleep(delay)
                    left=[z for z in self.call(conn_words(oid=c['id'])) if z.get('.id')==c['id']]
                    need(len(left)<=1,'FT_CONN_DUPLICATE')
                    if not left or conn_digest(left[0])!=c['digest']:break
                    need('fasttrack' in left[0],'FT_FLAG_UNAVAILABLE')
                    # The same tuple/ID can be recreated on the slow path.
                    # That is safe, and must not be disconnected again.
                    if not fasttracked(left[0]):break
                else:raise ValueError('FT_CONN_REMOVE_READBACK')
        p['flush_pending']=None;self.save()
    def drain_fasttrack(self):
        if self.p.get('version')!=7:return 0
        self.resolve_flush();total=0
        match=selection(self.p)
        for attempt in range(3):
            todo=[]
            for proto in ('tcp','udp'):
                rs=self.call(conn_words(proto))
                need(not rs or all('fasttrack' in r for r in rs),'FT_FLAG_UNAVAILABLE')
                for r in rs:
                    need(r.get('protocol') in (proto,{'tcp':'6','udp':'17'}[proto]),'FT_CONN_QUERY_DRIFT')
                    if not fasttracked(r):continue
                    need(OID.fullmatch(r.get('.id','')),'FT_CONN_ID')
                    if match(r):todo.append(r)
            if not todo:return total
            need(len(todo)<=2048,'FT_SELECTED_DRAIN_LIMIT')
            for r in todo:
                self.guard()
                self.p['flush_pending']={'id':r['.id'],'digest':conn_digest(r)};self.save()
                self.resolve_flush();total+=1
        raise ValueError('FAILOVER_FT_SELECTED_REMAINS')
    def mutate(self,k,op,args,a):
        self.guard();p=self.p;need(not p.get('pending'),'FAILOVER_PENDING')
        p['pending']={'kind':k,'op':op,'key':key(k,a['fields']),'words':words(k,op,args)}
        self.save();self.call(p['pending']['words'])
    def done(self):self.p['pending']=None;self.save()
    def resolve(self,ss=None,cleanup=False):
        if not self.p:return
        p=self.p;q=p.get('pending')
        if not q:return
        rows=[a for a in p['items'] if a['kind']==q['kind'] and key(a['kind'],a['fields'])==q['key']]
        need(len(rows)==1,'FAILOVER_PENDING_BINDING');a=rows[0]
        # Re-read exact ownership; unknown partial writes remain in journal.
        r=self.find(a,ss or self.snapshot())
        if q['op']=='add':
            if r:r=self.checked(a,r,cleanup=cleanup);a['id']=r['.id'];a['observed']=stable(a,r)
        elif q['op']=='set':
            need(r and r['.id']==a.get('id'),'FAILOVER_PENDING_ID')
            r=self.checked(a,r,mutable=True,cleanup=cleanup)
            want=dict(z[1:].split('=',1) for z in q['words'][1:])
            need(set(want)=={'.id','disabled'},'FAILOVER_PENDING_SET')
            a['fields']['disabled']='true' if flag(r.get('disabled')) else 'false'
        elif q['op']=='remove':
            if r:self.checked(a,r,cleanup=cleanup)
            else:a['id']=None;a.pop('observed',None)
        else:raise ValueError('FAILOVER_PENDING_OP')
        self.done()
    def verify(self,ss=None,cleanup=False,strict=False):
        self.verified={}
        if not self.p:return {}
        # Before base projection, PREPARE rows may be invalid. Their exact
        # ownership is still checked, but they are NOT accepted as strict.
        projected=cleanup or (not strict and self.p['phase'] in ('PREPARE','WITHDRAW'))
        self.resolve(ss,cleanup=projected);ss=self.snapshot() if ss is None else ss
        t=self.p['tag']
        for a in self.p['items']:
            r=self.find(a,ss)
            if a.get('id'):
                r=self.checked(a,r,cleanup=projected);self.verified[(a['kind'],r['.id'])]=copy.deepcopy(r)
            else:need(not r,'FAILOVER_UNTRACKED_ROW')
        for k,rows in ss.items():
            for r in rows:
                owned=t in r.get('comment','') or r.get('chain')==t+'-state' or r.get('name')==t or r.get('list','').startswith(t+'-')
                if owned:need((k,r['.id']) in self.verified,'FAILOVER_FOREIGN_TAG')
        return ss
    def project(self,k,rows):
        if k not in ('FILTER','MANGLE') or not self.p:return rows
        out=[]
        for r in rows:
            q=self.verified.get((k,r.get('.id')))
            if q is None:out.append(r);continue
            # Reduced legacy print need not include every field, but no
            # contradictory field may be silently hidden from its controller.
            need(all(q.get(a)==b for a,b in r.items() if a in q and a not in ('packets','invalid')
                 and not (q.get('chain','').endswith('-state') and a in ('comment','disabled'))),'FAILOVER_PROJECTION_DRIFT')
        return out
    def add(self,a,ss,anchor=None):
        k=a['kind'];need(not self.find(a,ss),'FAILOVER_ADD_COLLISION')
        f=dict(a['fields'])
        if anchor:f['place-before']=anchor
        self.mutate(k,'add',f,a)
        r=self.checked(a);a['id']=r['.id'];a['observed']=stable(a,r);self.done()
    def set_enabled(self,a,enabled):
        k=a['kind'];r=self.checked(a,cleanup=True)
        want='false' if enabled else 'true'
        if flag(r.get('disabled'))==flag(want):
            self.checked(a,r);return
        self.mutate(k,'set',{'.id':a['id'],'disabled':want},a)
        r=self.checked(a,mutable=True)
        need(flag(r.get('disabled'))==flag(want),'FAILOVER_ENABLE_READBACK')
        a['fields']['disabled']=want;self.done()
    def remove(self,a):
        if not a.get('id'):return
        k=a['kind'];r=self.checked(a,cleanup=self.p['phase']=='WITHDRAW')
        self.mutate(k,'remove',{'.id':a['id']},a)
        need(self.lookup(a) is None,'FAILOVER_REMOVE_READBACK')
        a['id']=None;a.pop('observed',None);self.done()
    def safe_receivers(self,version):
        rows=self.read('FILTER')
        ft=[r for r in rows if r.get('action')=='fasttrack-connection' and not flag(r.get('disabled')) and not flag(r.get('dynamic'))]
        need(not ft or (version==7 and len(ft)==1 and ft[0].get('connection-mark')=='no-mark' and not flag(ft[0].get('invalid')) and (self.j.get('fasttrack') or {}).get('.id')==ft[0].get('.id')),'FAILOVER_FASTTRACK_REVIEW')
        self.fasttrack=bool(ft)
        if version==7:
            platform=self.call(['/system/resource/print',EXTRA['/system/resource/print']])
            need(len(platform)==1,'FAILOVER_PLATFORM')
            model=platform[0].get('board-name')
            switches=self.call(['/interface/ethernet/switch/print',EXTRA['/interface/ethernet/switch/print']])
            ports=self.call(['/interface/ethernet/switch/port/print',EXTRA['/interface/ethernet/switch/port/print']])
            routes=self.call(['/ip/route/print',EXTRA['/ip/route/print']])
            need(not any(flag(r.get('l3-hw-offloading')) for r in switches+ports) and not any(flag(r.get('hw-offloaded')) for r in routes),'FAILOVER_HARDWARE_REVIEW')
            # These exact hardware models/chips are not in the official
            # RouterOS L3HW device support table. Do not infer unknown
            # switch capabilities from an absent property alone.
            known=model in NO_L3HW and switches and all(r.get('type') in NO_L3HW[model] for r in switches)
            need(not switches or known or all(r.get('l3-hw-offloading') in ('false','no') for r in switches),'FAILOVER_HARDWARE_UNKNOWN')
            r=[x for x in self.call(['/interface/wireguard/peers/print',EXTRA['/interface/wireguard/peers/print']]) if x.get('interface')=='genius-auto-vpn-r16']
            need(len(r)==1 and not flag(r[0].get('disabled')) and r[0].get('persistent-keepalive') in ('25','25s','00:00:25') and bool(r[0].get('last-handshake')),'FAILOVER_WG_WITNESS')
        else:
            r=[x for x in self.call(['/interface/l2tp-client/print',EXTRA['/interface/l2tp-client/print']]) if x.get('name')=='genius-l2tp-r70']
            need(len(r)==1 and flag(r[0].get('running')),'FAILOVER_L2TP_WITNESS')
    def observe(self):
        a=next(a for a in self.p['items'] if a['kind']=='FILTER' and a['fields'].get('chain')==self.p['tag']+'-state')
        r=self.lookup(a);shape(a,r)
        n,m,loc,tick=r['comment'].split(':');leases=self.read('LIST',self.p['tag']+'-down')
        return {'local':loc,'missed':int(m),'counter':int(n),'tick':int(tick),'wan_leases':len(leases),'healthy':not flag(r.get('disabled'))}
    def qualify(self,rx):
        # Inert policy only: temporarily stop this newly-owned receiver from
        # counting markers. The actual VPN remains connected. Do not stop the
        # common heartbeat service or touch any existing customer rule.
        self.set_enabled(rx,False)
        try:
            end=time.monotonic()+45;good=0;started=time.monotonic();last=None;ticks=set()
            while time.monotonic()<end:
                self.guard();o=self.observe()
                if o['local']=='U' and o['healthy'] and not o['wan_leases'] and not o['missed'] and (last is None or o['counter']==last):good+=1
                else:good=0;ticks.clear()
                if good:ticks.add(o['tick'])
                last=o['counter']
                if good>=4 and len(ticks)>=4 and time.monotonic()-started>=12:return
                time.sleep(2)
            raise ValueError('FAILOVER_LOCAL_WITNESS_NOT_PROVEN')
        finally:self.set_enabled(rx,True)
    def compile(self,v,identity,peer,targets,ports):
        p=owned_journal(self.j,v,identity,peer,targets,ports)
        base=[self.j['port81']['tag']]
        if v==7:base.insert(0,self.j['tag'])
        return strengthen(p,base)
    def merge(self,specs):
        # Keep old active selectors until every new object is verified,
        # then remove obsolete exact objects. Same-key shape changes are
        # rejected rather than silently mutating an existing object.
        p=self.p;prior={(a['kind'],key(a['kind'],a['fields'])):a for a in p['items']}
        desired=[]
        for k,f in specs:
            idx=(k,key(k,f));a=prior.get(idx)
            if a:
                need({x:y for x,y in a['fields'].items() if x!='disabled'}=={x:y for x,y in f.items() if x!='disabled'},'FAILOVER_SAME_KEY_DRIFT')
            else:
                a={'kind':k,'fields':dict(f),'id':None};p['items'].append(a);prior[idx]=a
            desired.append(a)
        self.save()
        return desired
    def prepare_guards(self,specs):
        # Called before new base admissions. No fallback changes are needed
        # during a healthy policy update; add list rows and forward fences.
        if not self.p or self.p.get('local_heartbeat_absence')!='PASS':return
        existing={(a['kind'],key(a['kind'],a['fields'])) for a in self.p['items'] if a.get('id') and not flag(a['fields'].get('disabled'))}
        if all((k,key(k,f)) in existing for k,f in specs):return
        self.verify();o=self.observe()
        need(o['local']=='U' and o['healthy'] and not o['wan_leases'],'FAILOVER_UPDATE_TUNNEL_NOT_PROVEN')
        items=self.merge(specs);ss=self.snapshot();t=self.p['tag']
        for a in items:
            k,f=a['kind'],a['fields']
            if k!='LIST' and not (k=='FILTER' and '-guard-' in f.get('comment','')) and not (k=='MANGLE' and '-shield-' in f.get('comment','')):continue
            if not a.get('id'):
                anchor=next((r['.id'] for r in ss.get(k,[]) if k in ('FILTER','MANGLE') and r.get('chain')==f.get('chain') and not flag(r.get('dynamic')) and not r.get('comment','').startswith(t)),None)
                self.add(a,ss,anchor)
            if k in ('FILTER','MANGLE'):self.set_enabled(a,True)
        self.verify();self.order(self.snapshot())
        if self.p.get('version')==7:
            self.safe_receivers(7)
            if self.fasttrack:self.drain_fasttrack()
    def before_prefix(self,targets):
        if not self.p or not targets:return
        self.prepare_guards([('LIST',static_entry(self.p['tag'],'prefix',p)) for p in canonical(targets)])
    def before_ports(self,v,identity,peer,targets,draft):
        if not self.p:return
        base=self.j['objects']
        if v==7:
            prefix=[{k:a['fields'][k] for k in MATCH if k in a['fields']} for a in base if a['kind']=='MANGLE' and a['fields'].get('action')=='mark-connection']
        else:
            prefix=[{k:a['row'][k] for k in MATCH if k in a['row']} for a in base.values() if a['path']==PATHS['MANGLE'] and a['row'].get('action')=='mark-routing']
        sels=[{k:f[k] for k in MATCH if k in f} for k,f in draft['resources'] if k=='MANGLE' and f.get('action')=='mark-connection']
        scopes=canonical(s['src-address'] for s in sels)
        marks=[draft['separate_mark']]
        if v==7:marks.insert(0,self.j['tag'])
        proposal=rule_plan(v,identity,peer,canonical(targets),canonical(draft['timed_static_admission_prefixes']),prefix,sels,scopes,marks)
        proposal=strengthen(proposal,marks)
        self.prepare_guards([(k,f) for k,f in proposal['resources'] if k=='LIST' or (k=='FILTER' and '-guard-' in f.get('comment','')) or (k=='MANGLE' and '-shield-' in f.get('comment',''))])
    def sync(self,v,identity,peer,targets,ports):
        need(canary_allows(peer),'FAILOVER_CANARY_WAITING')
        need(not self.p or self.p['phase']!='WITHDRAW','FAILOVER_WITHDRAW_PENDING')
        plan=self.compile(v,identity,peer,targets,ports)
        t=plan['tag'];specs=plan['resources']
        sig=hashlib.sha256(json.dumps(specs,sort_keys=True).encode()).hexdigest()
        if self.p:
            need(self.p['tag']==t,'FAILOVER_BINDING')
            ss=self.verify()
            if self.p['phase']=='ACTIVE' and self.p['revision']==sig and len(self.p['items'])==len(specs):
                self.safe_receivers(v);self.order(ss)
                o=self.observe()
                need(o['local']=='U' and o['healthy'] and not o['wan_leases'],'FAILOVER_LOCAL_WITNESS_REVIEW')
                previous=(self.j.get('failover81_report') or {}).get('tick')
                need(previous is None or previous!=o['tick'],'FAILOVER_SCHEDULER_STALE')
                return True
            self.safe_receivers(v)
            # Existing guards stay active throughout the union update.
            self.p['phase']='PREPARE';self.save()
        else:
            self.safe_receivers(v)
            self.j['failover81']={'schema':1,'tag':t,'version':v,'phase':'PREPARE','revision':sig,
             'pending':None,'items':[]}
            self.save()
        items=self.merge(specs)
        ss=self.verify()
        for a in items:
            if a.get('id'):continue
            k=a['kind'];f=a['fields'];anchor=None
            if k in ('FILTER','MANGLE') and not f.get('chain','').endswith('-state'):
                rs=ss[k]
                anchor=next((r['.id'] for r in rs if not flag(r.get('dynamic')) and r.get('chain')==f['chain'] and not r.get('comment','').startswith(t)),None)
            self.add(a,ss,anchor)
        s=next(a for a in items if a['kind']=='SCHED')
        rx=next(a for a in items if a['kind']=='FILTER' and a['fields'].get('comment')==t+'-rx')
        self.set_enabled(s,True)
        self.set_enabled(rx,True)
        self.qualify(rx)
        self.order(self.snapshot(),include_disabled=True)
        # Fence before permitting fallback. The verified independent local
        # witness must have remained UP with no WAN lease during qualification.
        for k in ('FILTER','MANGLE'):
            for a in items:
                if a['kind']==k and ('-guard-' in a['fields'].get('comment','') or '-old-wan-fence' in a['fields'].get('comment','') or '-track-' in a['fields'].get('comment','') or '-wan-' in a['fields'].get('comment','') or '-shield-' in a['fields'].get('comment','')):
                    self.set_enabled(a,True)
        ss=self.verify(strict=True);self.order(ss)
        if v==7 and getattr(self,'fasttrack',False):self.drain_fasttrack()
        desired={(a['kind'],key(a['kind'],a['fields'])) for a in items}
        obsolete=[a for a in self.p['items'] if (a['kind'],key(a['kind'],a['fields'])) not in desired]
        for k in ('MANGLE','FILTER','LIST'):
            for a in obsolete:
                if a['kind']==k:self.remove(a)
        need(not any(a.get('id') for a in obsolete),'FAILOVER_OBSOLETE_REMAINS')
        self.p['items']=items;self.p['revision']=sig
        self.p['phase']='ACTIVE';self.p['local_heartbeat_absence']='PASS';self.p['fasttrack_exclusion']='PASS';self.save()
        self.verify();return True
    def order(self,ss,include_disabled=False):
        t=self.p['tag']
        for k,chain in [('FILTER','forward'),('MANGLE','prerouting')]:
            rows=[r for r in ss[k] if r.get('chain')==chain and not flag(r.get('dynamic')) and (include_disabled or not flag(r.get('disabled')))]
            ours=[i for i,r in enumerate(rows) if r.get('comment','').startswith(t+'-')]
            others=[i for i,r in enumerate(rows) if not r.get('comment','').startswith(t+'-')]
            need(ours and (not others or max(ours)<min(others)),'FAILOVER_RULE_ORDER')
    def report(self,result,reason=''):
        self.j['failover81_report']={'status':result,'reason':reason,'updated':int(time.time())}
        if result=='ACTIVE' and self.p:
            o=self.observe()
            self.j['failover81_report']['tick']=o['tick']
        self.save()
    def withdraw(self):
        if not self.p:return
        self.verify(cleanup=True);self.p['phase']='WITHDRAW';self.resolve_flush(allow_remove=False);self.save()
        for k in ('SCHED','MANGLE','FILTER','LIST'):
            for a in self.p['items']:
                if a['kind']==k:self.remove(a)
        # Scheduler-owned leases are short-lived and cannot persist after
        # disabling/removing the scheduler. No other lists are touched.
        need(not self.read('LIST',self.p['tag']+'-down'),'FAILOVER_LEASE_EXPIRY_PENDING')
        self.j.pop('failover81');self.save();self.verified={}
