#!/usr/bin/env python3
"""Direct IPv4 WARP proof: OPSS baseline or explicit OASIS firmware comparison.

Reuse the single owner-approved test profile. Never edit existing resources,
firewall, LAN policy or global routing tables. Journal every add before issuing
it and withdraw exact owned objects, including after a lost API response.
"""
import base64, configparser, contextlib, fcntl, ipaddress, json, os, re, secrets, shutil, stat, subprocess, sys, tempfile, time
from pathlib import Path
import source_failover_cleanup_exact81 as exact
from source_manual_audit81 import code
from r8125_disabled_stage import Journal, OID
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE=Path(__file__).resolve().parent
NAME='OPSS'
PEER='10.253.246.8'
COMPARE=False
POLICY_PREFLIGHT=False
NONVRF_PILOT=False
DEST='1.1.1.1'
WG='/interface/wireguard/'
PEERS=WG+'peers/'
VRF='/ip/vrf/'
ADDR='/ip/address/'
ROUTE='/ip/route/'
PATHS=(WG,VRF,PEERS,ADDR,ROUTE)
FIELDS={
 WG:'name,comment,public-key,listen-port,mtu,vrf,disabled',
 VRF:'name,interfaces,disabled',
 PEERS:'comment,interface,public-key,allowed-address,endpoint-address,endpoint-port,persistent-keepalive,disabled,rx,tx,last-handshake,current-endpoint-address,current-endpoint-port',
 ADDR:'comment,address,network,interface,actual-interface,vrf,disabled,dynamic,invalid',
 ROUTE:'comment,dst-address,gateway,routing-table,pref-src,disabled,dynamic,active,immediate-gw'
}
def need(v,why):
    if not v:raise ValueError(why)
def emit(k,d):
    print('R81_WARP_ROUTER_'+k+'='+json.dumps(d,sort_keys=True),flush=True)
def on(v):return v in ('true','yes')
def off(v):return v in ('false','no')
# The normal routing controller owns the same monitor/per-peer locks.
# Some normal fleet cycles permit a single peer up to 450 seconds.
# Never bypass/kill a lock holder or unlink an existing lock file.
WORKER_STARTED=time.monotonic()
@contextlib.contextmanager
def pilot_lock(factory,seconds=60):
    per_router=getattr(factory,'__self__',None) is not None
    label=NAME+'_ROUTER' if per_router else 'MONITOR'
    now=time.monotonic();began=now
    end=min(now+(600 if per_router else 150),WORKER_STARTED+720)
    next_report=now
    while True:
        lock=factory()
        try:lock.__enter__();break
        except BlockingIOError:
            now=time.monotonic()
            if now>=end:
                emit('LOCK_TIMEOUT',{'lock':label,'waited_seconds':round(now-began,1),'writes_without_lock':0})
                raise ValueError('CONTROLLER_BUSY') from None
            if now>=next_report:
                emit('LOCK_WAIT',{'lock':label,'remaining_seconds':max(0,int(end-now))})
                next_report=now+15
            time.sleep(min(.5,max(0,end-now)))
    emit('LOCK_ACQUIRED',{'lock':label})
    try:yield
    finally:lock.__exit__(None,None,None)
def cmd(path,op,fields):
    return [path+op,*['='+k+'='+v for k,v in fields.items()]]
class FetchRejected(ValueError):
    """Classified router reply; never carries raw router text or credentials."""
    def __init__(self,reason,category=None,detail=None):
        self.reason=reason;self.category=category;self.detail=detail
        super().__init__(reason)
def classify_fetch_trap(sentence):
    data={}
    for word in sentence[1:]:
        if word.startswith('=') and '=' in word[1:]:
            k,v=word[1:].split('=',1)
            if k in ('message','category'):data[k]=v
    msg=data.get('message','').lower()
    category=data.get('category')
    if category not in tuple(str(i) for i in range(10)):category=None
    # Only report fixed reason codes. Never print the raw message, response
    # body, router IP, certificate details, source address, or other data.
    if 'device-mode' in msg or 'device mode' in msg:reason='FETCH_DEVICE_MODE'
    elif any(x in msg for x in ('not enough permission','permission denied','not permitted','access denied','not allowed','authorization failed')):reason='FETCH_PERMISSION'
    elif any(x in msg for x in ('ssl','certificate','tls','trusted ca')):reason='FETCH_TLS_VALIDATION'
    elif any(x in msg for x in ('unknown parameter','unknown argument','no such argument','invalid value','invalid argument','expected end of command','input does not match','bad command name','invalid parameter','unknown command','expected value','invalid value for')):
        if 'address' in msg and 'src-address' not in msg:reason='FETCH_ADDRESS_ARGUMENT'
        elif 'as-value' in msg:reason='FETCH_AS_VALUE_ARGUMENT'
        else:reason='FETCH_ARGUMENT'
    elif any(x in msg for x in ('connection refused','connection reset','connect failed','could not connect','connection timeout','timed out','timeout','no route','network unreachable','host unreachable','could not resolve','not resolved','failure: resolving','cannot assign requested address','could not bind','bind failed','connection closed')):reason='FETCH_NETWORK'
    elif re.search(r'\b(?:status|http error|http code)\s*[:=]?\s*[1-5][0-9]{2}\b',msg):reason='FETCH_HTTP_STATUS'
    elif 'redirect' in msg:reason='FETCH_REDIRECT'
    elif 'cannot open' in msg or 'file' in msg:reason='FETCH_OUTPUT_REJECTED'
    elif 'failure' in msg:reason='FETCH_OPERATION_FAILED'
    else:reason='FETCH_API_REJECTED'
    detail=None
    if reason=='FETCH_NETWORK':
        for label,phrases in (
            ('NO_ROUTE',('no route','network unreachable','host unreachable')),
            ('SOURCE_BIND',('cannot assign requested address','could not bind','bind failed')),
            ('NAME_RESOLUTION',('could not resolve','not resolved','failure: resolving')),
            ('REFUSED',('connection refused',)),('RESET',('connection reset',)),
            ('TIMEOUT',('timeout','timed out')),('CLOSED',('connection closed',)),
            ('CONNECT_FAILED',('connect failed','could not connect'))):
            if any(x in msg for x in phrases):detail=label;break
    return FetchRejected(reason,category,detail)
def exchange(s,words):
    # Responses to /tool/fetch may carry output in !done rather than !re.
    # No arbitrary remote text or credentials are included in diagnostics.
    end=time.monotonic()+(35 if words[0]=='/tool/fetch' else 12)
    s.settimeout(12);s.sendall(b''.join(exact.encode(len(w.encode()))+w.encode() for w in words)+b'\0')
    rows=[];total=0;trap=False;fetch_trap=None
    for _ in range(8194):
        sentence=[]
        for _ in range(128):
            a=exact.readn(s,1,end)[0]
            n=a if a<128 else ((a&63)<<8)|exact.readn(s,1,end)[0] if a<192 else -1
            need(0<=n<16384,'API_LENGTH')
            if not n:break
            total+=n;need(total<=8*1024*1024,'API_RESPONSE_LIMIT')
            sentence.append(exact.readn(s,n,end).decode())
        else:raise ValueError('API_SENTENCE_LIMIT')
        need(sentence,'API_EMPTY')
        kind=sentence[0]
        if kind=='!trap':
            trap=True
            if words[0]=='/tool/fetch':fetch_trap=classify_fetch_trap(sentence)
            continue
        if kind=='!empty':continue
        need(kind in ('!re','!done'),'API_RESPONSE')
        if kind=='!done':
            if fetch_trap is not None:
                emit('FETCH_TRAP',dict(reason=fetch_trap.reason,category=fetch_trap.category,**({'network_detail':fetch_trap.detail} if fetch_trap.detail else {})))
                raise fetch_trap
            need(not trap,'API_REJECTED')
        row={}
        for w in sentence[1:]:
            need(w.startswith('=') and '=' in w[1:],'API_FIELD')
            k,v=w[1:].split('=',1);need(k not in row,'API_FIELD')
            row[k]=v
        if kind=='!done':
            need(not (words[0]=='/login' and 'ret' in row),'API_LEGACY_LOGIN')
            if (words[0] in ('/tool/fetch','/ping') or words[0].endswith('/add')) and row:rows.append(row)
            return rows
        need(not trap and len(rows)<8192,'API_RESPONSE')
        rows.append(row)
    raise ValueError('API_ROWS')
def pub(private):
    return base64.b64encode(X25519PrivateKey.from_private_bytes(base64.b64decode(private,validate=True)).public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()
def rows(reader,path,fields,q=()):
    return reader(path,'.id,'+fields,list(q))
def query_object(reader,a):
    path=a['path'];f=a['match'];key='name' if path in (WG,VRF) else 'comment'
    r=exact.one(rows(reader,path,FIELDS[path],['?'+key+'='+f[key]]),key,f[key])
    if r is None:return None
    if path==WG:
        # RouterOS versions/specific menus can omit common interface fields.
        # Confirm the same interface ID in the generic menu; do not infer a
        # missing public key, name, or unverified non-default VRF.
        generic=exact.one(rows(reader,'/interface/','name,comment,type,disabled',['?name='+f['name']]),'name',f['name'])
        need(generic is not None and generic['.id']==r['.id'] and generic.get('type')=='wg','WG_INTERFACE_IDENTITY')
        r=dict(r)
        for k in ('comment','disabled'):
            if k not in r or r[k]=='':
                if k in generic:r[k]=generic[k]
            elif k in generic:
                if k=='disabled':need(on(r[k])==on(generic[k]) and off(r[k])==off(generic[k]),'WG_INTERFACE_FIELD_DRIFT')
                else:need(r[k]==generic[k],'WG_INTERFACE_FIELD_DRIFT')
        # Explicit main was accepted by the add. RouterOS documents main
        # as the socket VRF default; a blank/unprinted value represents it.
        # An explicitly different VRF is never normalized.
        if r.get('vrf') in (None,''):
            r['_socket_vrf_defaulted']=True;r['vrf']='main'
        elif OID.fullmatch(r['vrf']):
            vrf=rows(reader,VRF,'name',['?.id='+r['vrf']])
            if len(vrf)==1 and vrf[0].get('.id')==r['vrf']:r['vrf']=vrf[0].get('name')
        # Some RouterOS versions omit a read-only field on print projection.
        if 'public-key' not in r:
            extra=exact.one(rows(reader,WG,'name,public-key',['?name='+f['name']]),'name',f['name'])
            if extra and extra['.id']==r['.id'] and 'public-key' in extra:r['public-key']=extra['public-key']
        if not r.get('public-key'):
            # Only the random, newly journaled interface and same ID.
            # Derive its public key without ever logging a private key.
            keyrow=exact.one(rows(reader,WG,'name,private-key',['?name='+f['name']]),'name',f['name'])
            if keyrow and keyrow['.id']==r['.id'] and keyrow.get('private-key'):
                try:r['public-key']=pub(keyrow['private-key'])
                except (ValueError,TypeError):pass
    return r
def field_matches(k,w,v,a):
    if k=='allowed-address':
        try:return {str(ipaddress.ip_network(x.strip())) for x in w.split(',')}=={v}
        except (ValueError,AttributeError):return False
    if k=='gateway':return w in (v,v+'@'+a['match']['routing-table'])
    if k=='network' and a.get('network_pending') is True:
        return w in (None,'',v,str(ipaddress.IPv4Interface(a['match']['address']).ip))
    if k=='pref-src' and a.get('preferred_source_pending') is True:
        # Both the pre-set (unset) and intended exact value are journaled
        # before an uncertain set. Never accept another preferred source.
        return w in (None,'','0.0.0.0',v)
    if k=='persistent-keepalive':return w in ('25s','00:00:25','25')
    return w==v
def mismatches(a,r):
    if r is None:return ['absent']
    bad=[k for k,v in a['match'].items() if not field_matches(k,r.get(k),v,a)]
    if not OID.fullmatch(r.get('.id','')) or a.get('id') and r['.id']!=a['id']:bad.append('id')
    if on(r.get('dynamic')):bad.append('dynamic')
    return bad
def match(a,r):return not mismatches(a,r)
def report_match(a,r):
    emit('OBJECT_FIELDS',{'kind':a['path'],'present':r is not None,
          'matched':[] if r is None else [k for k in a['match'] if field_matches(k,r.get(k),a['match'][k],a)],
          'mismatches':mismatches(a,r),'missing':[] if r is None else [k for k in a['match'] if k not in r],
          'disabled':on(r.get('disabled')) if r and 'disabled' in r else None,
          'socket_vrf_defaulted':bool(r and r.get('_socket_vrf_defaulted'))})
def orphan_wg_proven(j,a,r,reader):
    """Only the exact disabled first-add object. Ignore proven automatically
    generated link-local state and built-in dynamic list membership, never a
    manually configured or unknown dependency. Emit every blocker category.
    """
    def blocked(reason):
        emit('DEPENDENCY_REVIEW',{'reason':reason});return False
    if [b['attempted'] for b in j['items']] != [True,False,False,False,False]:return blocked('JOURNAL_STAGE')
    if a['path']!=WG or not r or not OID.fullmatch(r.get('.id','')) or not on(r.get('disabled')):return blocked('WG_DISABLED_ID')
    f=a['match'];name=f['name'];oid=r['.id']
    if a.get('id') and oid!=a['id']:return blocked('WG_ID')
    if any(r.get(k)!=f[k] for k in ('name','comment')):return blocked('WG_NAME_COMMENT')
    if r.get('vrf')!='main' or on(r.get('dynamic')):return blocked('WG_VRF_OR_DYNAMIC')
    key_ok=r.get('public-key')==f['public-key']
    port_mtu_ok=all(r.get(k)==f[k] for k in ('listen-port','mtu'))
    if not (key_ok or port_mtu_ok):return blocked('WG_OWNERSHIP')
    vrfs=rows(reader,VRF,FIELDS[VRF])
    if len(vrfs)!=1 or vrfs[0].get('name')!='main' or vrfs[0].get('interfaces')!='all':return blocked('VRF_TOPOLOGY')
    def refers(value):return any(x.strip().lstrip('!') in (name,oid) for x in value.split(','))
    blockers=[];automatic=[]
    def add(kind,detail,allowed=False):
        (automatic if allowed else blockers).append(dict(kind=kind,**detail))
    # RouterOS automatically owns per-interface link-local IPv6 addresses.
    # Require both dynamic and IPv6 link-local /64 before allowing removal
    # of the interface to retire this kernel-generated address.
    for path,field in ((PEERS,'interface'),(ADDR,'interface'),('/interface/bridge/port/','interface'),('/routing/rule/','interface')):
        for row in rows(reader,path,field):
            if refers(row.get(field,'')):add(path,{'reference':True})
    for row in rows(reader,'/ipv6/address/','interface,address,dynamic,link-local,disabled,invalid'):
        if not refers(row.get('interface','')):continue
        try:
            address=ipaddress.IPv6Interface(row.get('address',''))
            local=address.ip.is_link_local and address.network.prefixlen==64 and address.network==ipaddress.IPv6Network('fe80::/64')
        except ValueError:local=False
        generated=on(row.get('dynamic')) and local and row.get('link-local') not in ('false','no')
        add('IPv6-address',{'dynamic':on(row.get('dynamic')),'link_local_64':local,'disabled':on(row.get('disabled'))},generated)
    for row in rows(reader,'/interface/list/member/','interface,list,dynamic,disabled'):
        if not refers(row.get('interface','')):continue
        builtin=row.get('list') in ('all','static','dynamic')
        generated=on(row.get('dynamic')) and builtin
        add('interface-list',{'builtin':builtin,'dynamic':on(row.get('dynamic')),'disabled':on(row.get('disabled'))},generated)
    for row in rows(reader,ROUTE,'gateway,immediate-gw,dynamic,dst-address'):
        if any(name in row.get(k,'') or oid==row.get(k) for k in ('gateway','immediate-gw')):
            add('IPv4-route',{'dynamic':on(row.get('dynamic'))})
    for menu in ('filter','mangle','nat','raw'):
        for rule in rows(reader,'/ip/firewall/'+menu+'/','in-interface,out-interface'):
            if any(refers(rule.get(field,'')) for field in ('in-interface','out-interface')):
                add('IPv4-firewall-'+menu,{'reference':True})
    for row in rows(reader,'/ipv6/route/','gateway,immediate-gw,dynamic,connect,dst-address'):
        if not any(name in row.get(k,'') or oid==row.get(k) for k in ('gateway','immediate-gw')):continue
        try:local=ipaddress.IPv6Network(row.get('dst-address',''),strict=False)==ipaddress.IPv6Network('fe80::/64')
        except ValueError:local=False
        generated=on(row.get('dynamic')) and local and on(row.get('connect'))
        add('IPv6-route',{'dynamic':on(row.get('dynamic')),'link_local_64':local,'connected':on(row.get('connect'))},generated)
    # Verify no explicitly configured IPv6 firewall dependencies either.
    for menu in ('filter','mangle','nat','raw'):
        for rule in rows(reader,'/ipv6/firewall/'+menu+'/','in-interface,out-interface'):
            if any(refers(rule.get(field,'')) for field in ('in-interface','out-interface')):
                add('IPv6-firewall-'+menu,{'reference':True})
    emit('DEPENDENCIES',{'blocked':blockers,'automatic':automatic})
    return not blockers
def best_route(routes,ip):
    addr=ipaddress.IPv4Address(ip);hits=[]
    for r in routes:
        if r.get('routing-table')!='main' or not on(r.get('active')) or on(r.get('disabled')):continue
        try:n=ipaddress.IPv4Network(r['dst-address'])
        except (KeyError,ValueError):continue
        if addr in n:hits.append((n.prefixlen,r))
    need(bool(hits),'MAIN_OUTER_ROUTE')
    n=max(x[0] for x in hits)
    return [r for l,r in hits if l==n]
def topology(reader,endpoint):
    vrfs=rows(reader,VRF,FIELDS[VRF])
    need(len(vrfs)==1 and vrfs[0].get('name')=='main' and vrfs[0].get('interfaces')=='all' and OID.fullmatch(vrfs[0].get('.id','')),'VRF_TOPOLOGY_REVIEW')
    routes=rows(reader,ROUTE,'dst-address,routing-table,active,disabled,immediate-gw,gateway')
    outer=best_route(routes,endpoint)
    need(len(outer)==1,'OUTER_ECMP_REVIEW')
    gateway=outer[0].get('immediate-gw','')
    dev=gateway.rsplit('%',1)[-1]
    interfaces=rows(reader,'/interface/','name,type,disabled,running')
    iface=[r for r in interfaces if r.get('name')==dev]
    need(len(iface)==1 and off(iface[0].get('disabled')) and on(iface[0].get('running')),'OUTER_INTERFACE_REVIEW')
    members=rows(reader,'/interface/list/member/','list,interface,disabled')
    wan={r.get('interface') for r in members if r.get('list')=='WAN' and not on(r.get('disabled'))}
    need(dev in wan and iface[0].get('type') in ('ether','vlan','bridge','pppoe-out','bonding','lte'),'OUTER_WAN_NOT_PROVEN')
    # Conservative: no output policy that might divert the WARP UDP socket.
    mangle=rows(reader,'/ip/firewall/mangle/','chain,action,disabled')
    need(not any(not on(r.get('disabled')) and r.get('chain')=='output' and r.get('action') in ('jump','mark-routing','route') for r in mangle),'OUTPUT_POLICY_REVIEW')
    rules=rows(reader,'/routing/rule/','disabled,dynamic')
    need(not any(not on(r.get('disabled')) and not on(r.get('dynamic')) for r in rules),'ROUTING_RULE_REVIEW')
    return vrfs[0]['.id'],dev
def plan(tag,private,server,address,endpoint,port,listen,connected=False):
    wire=tag+'w';table=tag+'v';test=DEST+'/32'
    items=[
      (WG,dict(name=wire,comment=tag+'-wg',mtu='1280',vrf='main',**{'listen-port':str(listen),'public-key':pub(private)})),
      (VRF,dict(name=table,interfaces=wire)),
      (PEERS,dict(comment=tag+'-peer',interface=wire,**{'public-key':server,'allowed-address':test,'endpoint-address':endpoint,'endpoint-port':str(port),'persistent-keepalive':'25s'})),
      (ADDR,dict(comment=tag+'-address',address=address,interface=wire)),
      (ROUTE,dict(comment=tag+'-route',**{'dst-address':test,'gateway':wire,'routing-table':table}))]
    result=[dict(path=p,match=f,id=None,attempted=False) for p,f in items]
    if connected:
        result[3]['match']['network']=DEST
        result[3]['network_pending']=True
    return result
def validate(j,binding):
    need(j.get('schema')==1 and j.get('binding')==binding and j.get('peer')==PEER,'PILOT_BINDING')
    tag=j.get('tag','');need(re.fullmatch('g81wp[0-9a-f]{8}',tag),'PILOT_TAG')
    items=j.get('items',[]);need([a.get('path') for a in items]==list(PATHS),'JOURNAL_SHAPE')
    names=[a['match'].get('name') for a in items[:2]]
    need(names==[tag+'w',tag+'v'],'JOURNAL_NAMES')
    for a,suffix in zip(items,('-wg',None,'-peer','-address','-route')):
        if suffix:need(a['match'].get('comment')==tag+suffix,'JOURNAL_COMMENT')
        need(type(a.get('attempted')) is bool and (a.get('id') is None or bool(OID.fullmatch(a['id']))),'JOURNAL_ID')
    # Validate shape and exact narrow scope even when recovering after timeout.
    need(items[1]['match']=={'name':tag+'v','interfaces':tag+'w'},'JOURNAL_VRF')
    route={'comment':tag+'-route','dst-address':DEST+'/32','gateway':tag+'w','routing-table':tag+'v'}
    # Read older interrupted journals too; a preferred source, when present,
    # must be the address of the exact owned WG /32, not user traffic.
    if 'pref-src' in items[4]['match']:
        route['pref-src']=str(ipaddress.IPv4Interface(items[3]['match']['address']).ip)
        need(type(items[4].get('preferred_source_pending',False)) is bool,'JOURNAL_SOURCE_PENDING')
    else:need(not items[4].get('preferred_source_pending'),'JOURNAL_SOURCE_PENDING')
    need(items[4]['match']==route,'JOURNAL_ROUTE')
    mode=j.get('route_mode','STATIC')
    need(mode in ('STATIC','CONNECTED_P2P'),'JOURNAL_ROUTE_MODE')
    if mode=='CONNECTED_P2P':
        address=items[3]['match']['address']
        need(ipaddress.IPv4Interface(address).network.prefixlen==32 and str(ipaddress.IPv4Interface(address).ip)!=DEST,'JOURNAL_CONNECTED_ADDRESS')
        need(items[3]['match']=={'comment':tag+'-address','address':address,'interface':tag+'w','network':DEST},'JOURNAL_CONNECTED_SCOPE')
        need(type(items[3].get('network_pending')) is bool,'JOURNAL_NETWORK_PENDING')
        need(not items[4]['attempted'] and items[4]['id'] is None and 'pref-src' not in route and not j.get('route_retry') and not j.get('route_gateway_request'),'JOURNAL_CONNECTED_STATIC_CONFLICT')
    else:
        need('network' not in items[3]['match'] and not items[3].get('network_pending'),'JOURNAL_STATIC_NETWORK')
    requested=j.get('route_gateway_request')
    if requested is not None:need(requested==tag+'w@'+tag+'v','JOURNAL_ROUTE_REQUEST')
    retry=j.get('route_retry')
    if retry is not None:
        need(retry=={'id':items[4]['id'],'from':tag+'w','to':tag+'w@'+tag+'v'} and items[4]['id'] is not None,'JOURNAL_ROUTE_RETRY')
    need(items[2]['match'].get('allowed-address')==DEST+'/32' and items[2]['match'].get('interface')==tag+'w' and items[3]['match'].get('interface')==tag+'w','JOURNAL_SCOPE')
    return items
def cleanup(j,journal,binding,reader,call):
    items=validate(j,binding)
    removed=0
    for a in reversed(items):
        if not a['attempted']:continue
        got=query_object(reader,a)
        if got:
            if not match(a,got):
                report_match(a,got)
                need(orphan_wg_proven(j,a,got,reader),'CLEANUP_IDENTITY_REVIEW')
                emit('ORPHAN_DISABLED_OWNERSHIP',True)
            elif a['path']==WG and [b['attempted'] for b in items]==[True,False,False,False,False] and j.get('recovery_first_add'):
                need(orphan_wg_proven(j,a,got,reader),'OLD_ORPHAN_DEPENDENCY_REVIEW')
            # VRF must not acquire unrelated members during the short test.
            call(cmd(a['path'],'remove',{'.id':got['.id']}))
            need(query_object(reader,a) is None,'CLEANUP_READBACK')
            removed+=1
        a['attempted']=False;journal.save(j)
    for a in items:need(query_object(reader,a) is None,'CLEANUP_REMAINING')
    report={'removed':removed,'remaining':0,'router':NAME}
    if j.get('route_mode')=='CONNECTED_P2P':
        table=items[1]['match']['name'];target=DEST+'/32'
        for path in (ROUTE,'/routing/route/'):
            need(not any(r.get('routing-table')==table and r.get('dst-address')==target
                         for r in rows(reader,path,'dst-address,routing-table',['?routing-table='+table])),
                 'CLEANUP_CONNECTED_ROUTE_REMAINING')
        report['connected_routes_remaining']=0
    journal.path.unlink()
    emit('CLEANUP',report)
def fetch(call,table,source,measure=None,auto_guard=None):
    need(re.fullmatch('g81wp[0-9a-f]{8}v',table) and str(ipaddress.IPv4Address(source))==source,'FETCH_SCOPE')
    # RouterOS documents output=user together with as-value. Use bounded
    # idle-timeout instead of duration (a read-only field on newer builds).
    # If the binary API rejects a CLI flag, retry only a known safe syntax.
    # All variants retain the same VRF, exact destination, source binding,
    # HTTPS verification, no redirects and no on-router output files.
    variants=[('VRF_AS_VALUE','@'+table,True),
              ('VRF_API_VALUES','@'+table,False),
              ('EXPLICIT_VRF_ADDRESS',DEST+'@'+table,False)]
    # Start with the newly proven preferred-source route and automatic
    # source selection when guarded. This is not a main-table fallback.
    if auto_guard is not None:
        variants=[('AUTO_EXPLICIT_VRF_ADDRESS',DEST+'@'+table,True),
                  ('AUTO_VRF_AS_VALUE','@'+table,True),
                  ('AUTO_VRF_API_VALUES',DEST+'@'+table,False)]
    i=0;seen=set()
    while True:
        need(i not in seen,'FETCH_RETRY_LOOP');seen.add(i)
        label,addr,as_value=variants[i]
        args=['/tool/fetch','=url=https://'+DEST+'/cdn-cgi/trace','=address='+addr,
              '=check-certificate=yes-without-crl','=output=user',
              '=http-max-redirect-count=0','=idle-timeout=10s']
        if auto_guard is not None:auto_guard()
        else:args.append('=src-address='+source)
        if as_value:args.append('=as-value=')
        emit('FETCH_ATTEMPT',{'syntax':label,'tls_check':True,'vrf_bound':True,'redirects':0,'source_selection':'VERIFIED_ISOLATED_SOURCE' if auto_guard is not None else 'EXPLICIT'})
        before=measure() if measure else None
        try:
            result=call(args)
        except FetchRejected as e:
            if measure:packet_delta('FETCH_PACKET_DELTA',label,before,measure(),e.reason)
            # A network trap can be caused by the @VRF + URL path. Try
            # exactly one fully specified destination@VRF, with identical
            # source/TLS/redirect limits, never an unbound main-table fetch.
            if auto_guard is not None:
                if e.reason in ('FETCH_AS_VALUE_ARGUMENT','FETCH_ARGUMENT') and 2 not in seen:i=2
                elif e.reason in ('FETCH_ADDRESS_ARGUMENT','FETCH_NETWORK') and 1 not in seen:i=1
                else:raise
            elif e.reason=='FETCH_ADDRESS_ARGUMENT' and 2 not in seen:i=2
            elif e.reason in ('FETCH_AS_VALUE_ARGUMENT','FETCH_ARGUMENT') and i==0:i=1
            elif e.reason=='FETCH_NETWORK' and measure and 2 not in seen:i=2
            else:raise
        else:
            if measure:packet_delta('FETCH_PACKET_DELTA',label,before,measure(),'RESPONSE')
            break
    emit('FETCH_RESPONSE',{'rows':len(result),'finished':any(r.get('status')=='finished' for r in result),
          'data_lengths':[len(r['data']) for r in result if 'data' in r],
          'http_codes':[r['code'] for r in result if re.fullmatch('[1-5][0-9]{2}',r.get('code',''))]})
    need(any(r.get('status')=='finished' for r in result),'FETCH_NOT_FINISHED')
    data=[r['data'] for r in result if 'data' in r]
    need(len(data)==1 and len(data[0])<=4096,'FETCH_RESPONSE_REVIEW')
    trace=dict(l.split('=',1) for l in data[0].splitlines() if '=' in l)
    need(trace.get('warp') in ('on','plus') and ipaddress.IPv4Address(trace.get('ip','')).is_global,'CLOUDFLARE_TRACE_NOT_WARP')
    return True
def packet_delta(label,probe,before,after,result):
    rx,tx=after[0]-before[0],after[1]-before[1]
    need(rx>=0 and tx>=0,'PEER_COUNTER_RESET')
    details={'probe':probe,'rx_bytes':rx,'tx_bytes':tx,'result':result,
             'handshake_or_keepalive_may_contribute':True}
    if len(before)==len(after)==4 and all(isinstance(x,int) for x in before[2:]+after[2:]):
        irx,itx=after[2]-before[2],after[3]-before[3]
        need(irx>=0 and itx>=0,'PILOT_INTERFACE_COUNTER_RESET')
        details.update(interface_rx_bytes=irx,interface_tx_bytes=itx)
    else:details['interface_counters_available']=False
    emit(label,details)
    return rx,tx
def ping_probe(call,table,source,measure,auto_guard=None,wire=None,label='ICMP_VRF'):
    need(re.fullmatch('g81wp[0-9a-f]{8}v',table) and str(ipaddress.IPv4Address(source))==source,'PING_SCOPE')
    # The ping is explicitly VRF-bound, just like the TLS request.
    # A RouterOS permission rejection is not a packet loss observation.
    args=['/ping','=address='+DEST,'=vrf='+table,'=count=2','=interval=1s']
    if auto_guard is not None:auto_guard()
    else:args.append('=src-address='+source)
    if wire is not None:
        need(wire==table[:-1]+'w' and auto_guard is not None,'PING_INTERFACE_SCOPE')
        args.append('=interface='+wire)
    before=measure()
    try:
        result=call(args)
    except ValueError as e:
        if str(e)!='API_REJECTED':raise
        packet_delta('PING_PACKET_DELTA',label,before,measure(),'API_REJECTED')
        emit('PING_RESULT',{'probe':label,'status':'API_REJECTED','replies':None})
        return None
    statuses={}
    other_words={}
    replies=set()
    for r in result:
        status=r.get('status','').strip().lower()
        if r.get('host')==DEST and not status and r.get('time') and r.get('seq') in ('0','1'):
            replies.add(r["seq"])
        if status:
            reason=('PACKET_REJECTED' if status=='packet rejected' else
                   'PACKET_DROPPED' if status=='packet dropped' else
                   'PACKET_DISCARDED' if status=='packet discarded' else
                   'SOCKET_CREATE_FAILED' if 'could not make socket' in status or 'socket' in status else
                   'SOURCE_BIND_FAILED' if 'bind' in status or 'source address' in status or 'cannot assign' in status else
                   'TIMEOUT' if 'timeout' in status else
                   'UNREACHABLE' if 'unreachable' in status or 'no route' in status else
                   'FILTERED' if 'filtered' in status or 'prohibited' in status else
                   'INVALID_ARGUMENT' if 'invalid argument' in status else
                   'NO_BUFFER' if 'buffer' in status else
                   'SEND_FAILED' if 'send' in status else 'OTHER')
            statuses[reason]=statuses.get(reason,0)+1
            if reason=='OTHER':
                # Print only allowlisted diagnostic vocabulary, never addresses,
                # arbitrary response values, identifiers or credentials.
                safe={'error','failure','failed','general','no','such','device','address','available','bad','invalid','value','operation','not','permitted','supported','could','open','unknown','network','host','route','interface','routing','table','vrf','local','remote','resource','busy','access','denied','packet','too','large','fragmentation','needed','required','unavailable','connection','refused','reset','terminated','system','internal','unrecognized','request','timed','out','icmp','reply','received','destination','administratively','prohibited','socket','source','protocol','argument','parameter','parameters','check','name','resolve','resolved','unrecognized','limited','permission','problem','wrong','interface','specified','found'}
                words=re.findall(r'[a-z]+',status)
                diagnostic=' '.join(w if w in safe else '[redacted]' for w in words[:12])
                if diagnostic:other_words[diagnostic]=other_words.get(diagnostic,0)+1
    # RouterOS API provides cumulative counts on probe rows; require
    # actual matching echo rows, not merely a count or a tunnel handshake.
    sent=[int(r['sent']) for r in result if r.get('sent') in ('0','1','2')]
    reported=[int(r['received']) for r in result if r.get('received') in ('0','1','2')]
    packet_delta('PING_PACKET_DELTA',label,before,measure(),'RESPONSE')
    confirmed=len(replies)
    emit('PING_RESULT',{'probe':label,'status':'ECHO_REPLY' if confirmed else 'NO_ECHO_PROVEN',
          'replies':confirmed,'sent_reported':max(sent,default=None),
          'received_reported':max(reported,default=None),'statuses':statuses,'other_status_words':other_words})
    return confirmed
def counter(r,k):
    try:return int(r.get(k,'0'))
    except ValueError:raise ValueError('PEER_COUNTER_FORMAT')
# Only the pilot-owned route/table are read and potentially corrected.
# RouterOS defaults an unqualified gateway lookup to main. Never route
# through main to force this test: only the same WG interface in its VRF.
ROUTE_DIAG='comment,dst-address,gateway,routing-table,pref-src,local-address,disabled,dynamic,active,inactive,invalid,immediate-gw,scope,target-scope,distance,static,unreachable,filtered,contribution,afi,blackhole,ecmp,connect'
def age_seconds(value):
    if not isinstance(value,str) or not value:return None
    m=re.fullmatch(r'(?:(\d+)d)?(\d+):(\d{2}):(\d{2})(?:\.\d+)?',value)
    if m:
        d,h,mi,se=(int(x or 0) for x in m.groups())
        return d*86400+h*3600+mi*60+se if mi<60 and se<60 else None
    m=re.fullmatch(r'(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?(?:(\d+)ms)?',value)
    if m and any(x is not None for x in m.groups()):
        return sum(int(x or 0)*unit for x,unit in zip(m.groups(),(604800,86400,3600,60,1,0.001)))
    return None
def fresh_peer(r,endpoint,port):
    age=age_seconds(r.get('last-handshake')) if r else None
    return bool(r and age is not None and age<=90 and r.get('current-endpoint-address')==endpoint and r.get('current-endpoint-port')==str(port) and not on(r.get('disabled')))
def exact_projection(reader,path,fields,key,value):
    return exact.one(rows(reader,path,fields,['?'+key+'='+value]),key,value)
def switch_set(row,key):
    # ROS 7.24.5 represents the FIB switch as a present empty property.
    # Missing and explicit false/no are not evidence of an enabled flag.
    return bool(row is not None and key in row and row[key] in ('','true','yes'))
def route_state(reader,items,anchor,peer):
    '''Read the same owned static path in config, RIB and FIB mapping.'''
    a=items[4];wire=items[0]['match']['name'];table=items[1]['match']['name'];target=a['match']['dst-address']
    ip=exact_projection(reader,ROUTE,ROUTE_DIAG,'comment',a['match']['comment'])
    need(match(a,ip),'PILOT_ROUTE_IDENTITY')
    # RIB IDs are distinct from /ip/route IDs. Correlate by dedicated table,
    # destination, configured gateway, and comment when that field is printed.
    candidates=[r for r in rows(reader,'/routing/route/',ROUTE_DIAG,['?routing-table='+table,'?dst-address='+target,'?#&'])
                if r.get('routing-table')==table and r.get('dst-address')==target]
    rib=candidates[0] if len(candidates)==1 and candidates[0].get('gateway') in (wire,wire+'@'+table) and candidates[0].get('comment') in (None,'',a['match']['comment']) else None
    tab=exact_projection(reader,'/routing/table/','name,fib,dynamic,disabled,invalid,used','name',table)
    vrfs=rows(reader,VRF,FIELDS[VRF]);v=next((r for r in vrfs if r.get('name')==table),None)
    vrf_ok=(len(vrfs)==2 and match(items[1],v) and vrfs[0]==v and not on(v.get('disabled')) and vrfs[1].get('.id')==anchor and vrfs[1].get('name')=='main' and vrfs[1].get('interfaces')=='all')
    iface=exact_projection(reader,'/interface/','name,type,disabled,running','name',wire)
    addr=query_object(reader,items[3])
    iface_ok=bool(iface and iface.get('.id')==items[0]['id'] and iface.get('type')=='wg' and off(iface.get('disabled')) and on(iface.get('running')))
    addr_ok=bool(match(items[3],addr) and addr.get('vrf')==table and addr.get('actual-interface')==wire and not on(addr.get('invalid')) and not on(addr.get('disabled')))
    fib_ok=bool(tab and switch_set(tab,'fib') and not switch_set(tab,'disabled') and not switch_set(tab,'invalid'))
    def negative(row):
        return any(switch_set(row,k) for k in ('disabled','inactive','invalid','unreachable','filtered','blackhole','ecmp')) or off(row.get('active'))
    def immediate(row):
        g=row.get('immediate-gw','')
        return g in (wire,wire+'@'+table) or g==DEST+'%'+wire
    support=bool(vrf_ok and iface_ok and addr_ok and fib_ok and rib and not off(rib.get('static')))
    # Explicit RIB active + WG next-hop are positive evidence. Missing active
    # on the reduced IP menu is not alone a negative; an explicit false is.
    rib_active=bool(rib and (on(rib.get('active')) or (not off(rib.get('active')) and rib.get('contribution')=='active')))
    active=bool(support and rib_active and rib.get('contribution') in (None,'','active') and immediate(rib) and not negative(rib) and not negative(ip)
                and (not ip.get('immediate-gw') or immediate(ip)))
    # Only retry when the same route exists, explicitly inactive/unreachable,
    # unresolved, all other topology checks pass, and the gateway is bare.
    # No guessed alternate routes if the RIB is absent or ambiguous.
    inactive=bool(rib and (off(rib.get('active')) or switch_set(rib,'unreachable') or switch_set(rib,'inactive') or rib.get('contribution')=='unreachable'))
    retry=bool(support and inactive and not rib_active and not switch_set(ip,'active') and ip.get('gateway')==wire and rib.get('gateway')==wire
               and ip.get('immediate-gw','') in ('','unreachable','unknown') and rib.get('immediate-gw','') in ('','unreachable','unknown')
               and not any(switch_set(r,k) for r in (ip,rib) for k in ('disabled','filtered','blackhole','ecmp')))
    def show(row,fields):
        return {k:row[k] for k in fields.split(',') if row and k in row and k not in ('pref-src','local-address')}
    report={'ip_route':show(ip,ROUTE_DIAG),'rib_route':show(rib,ROUTE_DIAG),'rib_candidates':len(candidates),'rib_candidate_readback':[show(r,ROUTE_DIAG) for r in candidates[:4]],
            'table':show(tab,'name,fib,dynamic,disabled,invalid,used'),'vrf_order_and_membership':bool(vrf_ok),
            'interface':show(iface,'name,type,running,disabled'),
            'address':show(addr,'interface,actual-interface,vrf,disabled,invalid,dynamic'),
            'fresh_handshake_age_seconds':age_seconds(peer.get('last-handshake')) if peer else None,
            'rx':counter(peer,'rx') if peer else 0,'tx':counter(peer,'tx') if peer else 0,
            'pref_src_configured':bool(ip and ip.get('pref-src')==a['match'].get('pref-src') and a['match'].get('pref-src')),'pref_src_rib_proven':bool(rib and rib.get('pref-src')==a['match'].get('pref-src') and a['match'].get('pref-src')),'pref_src_expected_or_unset':bool(ip and rib and all(r.get('pref-src') in (None,'','0.0.0.0',a['match'].get('pref-src')) for r in (ip,rib))),'fib_flag_proven':fib_ok,'rib_active_proven':rib_active,'active_proven':active,'qualified_gateway_retry_allowed':retry}
    return active,retry,report
def connected_route_state(reader,items,anchor,peer):
    """Native connected /32 to the test destination, not a static route.
    The only address is the profile /32 and its network is the remote host.
    No dynamic route may be edited or removed directly.
    """
    a=items[3];wire=items[0]['match']['name'];table=items[1]['match']['name']
    source=str(ipaddress.IPv4Interface(a['match']['address']).ip);target=DEST+'/32'
    need(a['match'].get('network')==DEST and not a.get('network_pending'),'CONNECTED_NETWORK_UNPROVEN')
    addr=query_object(reader,a)
    addr_ok=bool(match(a,addr) and addr.get('network')==DEST and addr.get('vrf')==table and addr.get('actual-interface')==wire and not on(addr.get('invalid')) and not on(addr.get('disabled')))
    tab=exact_projection(reader,'/routing/table/','name,fib,dynamic,disabled,invalid,used','name',table)
    fib_ok=bool(tab and switch_set(tab,'fib') and not switch_set(tab,'invalid') and not switch_set(tab,'disabled'))
    vrfs=rows(reader,VRF,FIELDS[VRF]);v=next((r for r in vrfs if r.get('name')==table),None)
    vrf_ok=bool(len(vrfs)==2 and match(items[1],v) and vrfs[0]==v and not on(v.get('disabled')) and vrfs[1].get('.id')==anchor and vrfs[1].get('name')=='main' and vrfs[1].get('interfaces')=='all')
    iface=exact_projection(reader,'/interface/','name,type,disabled,running','name',wire)
    iface_ok=bool(iface and iface.get('.id')==items[0]['id'] and iface.get('type')=='wg' and off(iface.get('disabled')) and on(iface.get('running')))
    candidates=[]
    for path in (ROUTE,'/routing/route/'):
        candidates.append([r for r in rows(reader,path,ROUTE_DIAG,['?routing-table='+table,'?dst-address='+target,'?#&']) if r.get('routing-table')==table and r.get('dst-address')==target])
    ip,rib=(rs[0] if len(rs)==1 else None for rs in candidates)
    def path_ok(r):
        return bool(r and r.get('gateway') in (wire,wire+'@'+table) and r.get('immediate-gw','') in ('',wire,wire+'@'+table,DEST+'%'+wire,DEST+'%'+wire+'@'+table) and not any(switch_set(r,k) for k in ('static','disabled','inactive','invalid','unreachable','filtered','blackhole','ecmp')) and not off(r.get('active')) and r.get('contribution') in (None,'','active') and r.get('distance')=='0' and r.get('scope') in (None,'','10') and (switch_set(r,'connect') or (on(r.get('dynamic')) and r.get('scope')=='10')))
    local_forms=(source,source+'/32',source+'%'+wire,source+'%'+wire+'@'+table,source+'@'+table)
    source_ok=bool(ip and rib and all(r.get('local-address') in (None,'',*local_forms) and r.get('pref-src') in (None,'','0.0.0.0',source) for r in (ip,rib)))
    rib_active=bool(rib and (switch_set(rib,'active') or rib.get('contribution')=='active') and rib.get('immediate-gw') in (wire,wire+'@'+table,DEST+'%'+wire,DEST+'%'+wire+'@'+table))
    active=bool(addr_ok and fib_ok and vrf_ok and iface_ok and path_ok(ip) and path_ok(rib) and rib_active and source_ok)
    def show(r):
        return {k:r[k] for k in ROUTE_DIAG.split(',') if r and k in r and k not in ('local-address','pref-src')}
    report={'route_mode':'CONNECTED_P2P','ip_route':show(ip),'rib_route':show(rib),'ip_candidates':len(candidates[0]),'rib_candidates':len(candidates[1]),'address_network_exact':addr_ok,'fib_flag_proven':fib_ok,'vrf_order_and_membership':vrf_ok,'interface_running':iface_ok,'rib_active_proven':rib_active,'connected_source_proven':bool(active and source_ok),'local_address_readback':bool(ip and rib and any(r.get('local-address') in local_forms for r in (ip,rib))),'active_proven':active,'fresh_handshake_age_seconds':age_seconds(peer.get('last-handshake')) if peer else None}
    return active,False,report

def prove_connected_route(reader,items,anchor,peer):
    for i in range(4):
        active,_,report=connected_route_state(reader,items,anchor,peer)
        emit('CONNECTED_ROUTE_DIAGNOSTIC',dict(report,attempt=i+1))
        if active:return
        if i<3:time.sleep(2)
    raise ValueError('CONNECTED_ROUTE_INACTIVE_OR_UNPROVEN')

def wait_route(reader,items,anchor,peer,phase,attempts=5):
    for i in range(attempts):
        active,retry,report=route_state(reader,items,anchor,peer)
        emit('ROUTE_DIAGNOSTIC',dict(report,phase=phase,attempt=i+1))
        if active:return True,False
        if i+1<attempts:time.sleep(2)
    return False,retry
def prove_route(reader,call,items,anchor,peer,j,journal):
    active,retry=wait_route(reader,items,anchor,peer,'INITIAL_QUALIFIED_GATEWAY',attempts=3)
    if active:return
    if not retry:raise ValueError('VRF_ROUTE_INACTIVE_OR_UNPROVEN')
    a=items[4];wire=items[0]['match']['name'];table=items[1]['match']['name']
    # Refresh immediately before mutation; same owned ID and same VRF.
    active,retry,report=route_state(reader,items,anchor,peer)
    emit('ROUTE_DIAGNOSTIC',dict(report,phase='RECHECK_BEFORE_QUALIFICATION'))
    if active:return
    need(retry,'ROUTE_RETRY_CONDITIONS_CHANGED')
    # Journal before exact owned set; both representations are already
    # accepted by field_matches for cleanup after an uncertain API response.
    j['route_retry']={'id':a['id'],'from':wire,'to':wire+'@'+table}
    journal.save(j)
    emit('ROUTE_QUALIFICATION',{'temporary_owned_route_only':True,'gateway':wire+'@'+table,'table':table})
    call(cmd(ROUTE,'set',{'.id':a['id'],'gateway':wire+'@'+table}))
    got=query_object(reader,a)
    need(match(a,got),'QUALIFIED_ROUTE_IDENTITY')
    active,_=wait_route(reader,items,anchor,peer,'EXPLICIT_SAME_VRF')
    need(active,'VRF_ROUTE_QUALIFIED_NOT_PROVEN')

def set_preferred_source(reader,call,items,anchor,peer,j,journal,source):
    active,_,_=route_state(reader,items,anchor,peer)
    need(active,'PREF_SRC_ROUTE_UNPROVEN')
    a=items[4];r=query_object(reader,a)
    need(match(a,r) and r.get('pref-src') in (None,'','0.0.0.0'),'PREF_SRC_PREEXISTING')
    need(str(ipaddress.IPv4Interface(items[3]['match']['address']).ip)==source,'PREF_SRC_ADDRESS')
    a['match']['pref-src']=source;a['preferred_source_pending']=True
    journal.save(j)
    try:call(cmd(ROUTE,'set',{'.id':a['id'],'pref-src':source}))
    except ValueError as e:
        if str(e)!='API_REJECTED':raise
        emit('PREF_SRC_SET',{'accepted':False,'temporary_owned_route_only':True})
    r=query_object(reader,a)
    need(match(a,r),'PREF_SRC_OWNERSHIP')
    verified=r.get('pref-src')==source
    if verified:a['preferred_source_pending']=False;journal.save(j)
    active,_,d=route_state(reader,items,anchor,peer)
    emit('PREF_SRC_SET',{'configured':verified,'rib_proven':d['pref_src_rib_proven'],'active':active,'temporary_owned_route_only':True})
    need(active,'PREF_SRC_ROUTE_INACTIVE')
    return verified and d['pref_src_rib_proven']

def inspect_source_routes(lookup,table,wire,source,report=False,ipv4_only=False):
    # /routing/route includes link and VPN route families, not just IP.
    # A link-family interface-name destination is not an IPv4 prefix.
    # First classify AFI; only reject a real competing data path, or an
    # ambiguous/unrecognized route. Retain fail-closed behavior for /0.
    local=[];dest=[];blocked=[];counts={}
    target=ipaddress.IPv4Address(DEST)
    own=ipaddress.IPv4Address(source)
    v4_families={'ip','ip4','ipv4'}
    non_v4_families={'ipv6','ip6','link','l2vpn','vpnv4','vpnv6','l2vpn-cisco','mip4','mip6','l2vpn-link','evpn'}
    def count(k):counts[k]=counts.get(k,0)+1
    def state(r):
        return {'active':on(r.get('active')) or r.get('contribution')=='active',
                'gateway_present':bool(r.get('gateway')),
                'immediate_gateway_present':bool(r.get('immediate-gw')),
                'nonforwarding':any(switch_set(r,k) for k in ('unreachable','blackhole','filtered','disabled','invalid')) or r.get('contribution') in ('unreachable','filtered')}
    for r in lookup:
        if r.get('routing-table')!=table:continue
        dn=r.get('dst-address','');afi=r.get('afi','').lower()
        try:n=ipaddress.ip_network(dn,strict=True)
        except ValueError:n=None
        if not ipv4_only and afi in non_v4_families:
            # Native IPv4 and IPv6 prefix parsing is used only for
            # consistency checks on ordinary IP-family rows.
            if afi in ('ipv6','ip6','link') and n is not None and n.version==4:
                blocked.append(dict(reason='AFI_CONTRADICTION',**state(r)));count('ambiguous');continue
            count('non_ipv4_'+afi);continue
        if not ipv4_only and afi not in v4_families and afi!='':
            blocked.append(dict(reason='UNKNOWN_AFI',**state(r)));count('ambiguous');continue
        if n is None:
            # Older reduced projections may omit afi for the VRF/WG's
            # directly named link entries; prove exact owned name only.
            if not ipv4_only and afi=='' and dn in (wire,table):
                count('owned_link_without_afi');continue
            blocked.append(dict(reason='UNKNOWN_DESTINATION',**state(r)));count('ambiguous');continue
        if n.version==6:
            if ipv4_only or afi in v4_families:
                blocked.append(dict(reason='AFI_CONTRADICTION',**state(r)));count('ambiguous')
            else:count('non_ipv4_ip6')
            continue
        if n.prefixlen==32 and n.network_address==target:
            dest.append(r);count('test_destination');continue
        if n.prefixlen==32 and n.network_address==own:
            local.append(r);count('profile_local');continue
        if target not in n:
            # A different prefix cannot carry the fixed numeric probe.
            count('nonmatching_ipv4');continue
        # A covering route could win if the temporary /32 disappeared.
        # Only allow an explicitly nonforwarding route with no next hop,
        # or a route whose configured AND immediate path is the owned WG.
        # Never treat a foreign default/covering route as safe by distance.
        st=state(r);gw=r.get('gateway','');ig=r.get('immediate-gw','')
        if st['nonforwarding'] and gw in ('','blackhole','unreachable','prohibit') and ig in ('','unreachable','unknown'):
            count('nonforwarding_cover');continue
        if gw in (wire,wire+'@'+table) and ig in (wire,wire+'@'+table):
            count('owned_cover');continue
        blocked.append(dict(reason='UNSAFE_COVERING_IPV4',prefixlen=n.prefixlen,**st));count('unsafe_cover')
    # Log bounded structural evidence, never customer destinations,
    # addresses, route comments, peer keys or other gateway identities.
    if report or blocked:
        emit('SOURCE_TABLE_READBACK',{'view':'IPV4_CONFIG' if ipv4_only else 'RIB_ALL_FAMILIES','counts':counts,
              'blocked':blocked[:8],'blocked_count':len(blocked)})
    need(not blocked,'AUTO_SOURCE_TABLE_ROUTE_REVIEW')
    need(len(dest)==1 and dest[0].get('gateway') in (wire,wire+'@'+table),'AUTO_SOURCE_DEST_SCOPE')
    return local,dest

def auto_source_scope(reader,items,anchor,peer,source,report=False):
    # No source argument is safe only inside this exact one-WG VRF,
    # with the expected preferred source (or default interface source),
    # and no main fallback.
    wire=items[0]['match']['name'];table=items[1]['match']['name']
    connected=items[3]['match'].get('network')==DEST
    active,_,d=(connected_route_state if connected else route_state)(reader,items,anchor,peer)
    need(active and (d['connected_source_proven'] if connected else d['pref_src_expected_or_unset'] and items[4]['match'].get('pref-src')==source),'AUTO_SOURCE_ROUTE_UNPROVEN')
    addrs=[r for r in rows(reader,ADDR,'address,interface,actual-interface,vrf,disabled,invalid')
           if r.get('vrf')==table or r.get('interface')==wire or r.get('actual-interface')==wire]
    need(len(addrs)==1 and addrs[0].get('address')==source+'/32' and addrs[0].get('interface')==wire and addrs[0].get('actual-interface')==wire and addrs[0].get('vrf')==table and not on(addrs[0].get('disabled')) and not on(addrs[0].get('invalid')),'AUTO_SOURCE_ADDRESS_SCOPE')
    lookup=rows(reader,'/routing/route/','afi,dst-address,routing-table,gateway,immediate-gw,active,local-address,connect,static,disabled,invalid,unreachable,blackhole,filtered,contribution',['?routing-table='+table])
    local,dest=inspect_source_routes(lookup,table,wire,source,report=report)
    # The IPv4-specific configuration menu is a second, independent view.
    # Mixed-family RIB rows (including link routes) cannot hide a competing
    # IPv4 route through a different gateway.
    ip_lookup=rows(reader,ROUTE,'dst-address,routing-table,gateway,immediate-gw,active,local-address,connect,static,disabled,invalid,unreachable,blackhole,filtered,contribution',['?routing-table='+table])
    inspect_source_routes(ip_lookup,table,wire,source,report=report,ipv4_only=True)
    settings=reader('/routing/settings/','policy-rules',[])
    policy=re.split(r'[,\s]+',settings[0].get('policy-rules','').strip()) if len(settings)==1 else []
    if report:emit('VRF_POLICY_READBACK',{'available':bool(policy and policy!=['']),'recognized':[x for x in policy if x in ('mangle','vrf-lookup','vrf-unreach','local','user','main')],'unrecognized_count':sum(x not in ('mangle','vrf-lookup','vrf-unreach','local','user','main') for x in policy)})
    need(policy in (['mangle','vrf-lookup','vrf-unreach','local','user','main'],['vrf-lookup','vrf-unreach','local','user','mangle','main']),'AUTO_SOURCE_VRF_FENCE_UNPROVEN')
    # Recheck the same local output-policy gate as topology(); this never
    # changes or bypasses customer mangle or routing rules.
    mangle=rows(reader,'/ip/firewall/mangle/','chain,action,disabled')
    need(not any(not on(r.get('disabled')) and r.get('chain')=='output' and r.get('action') in ('jump','mark-routing','route') for r in mangle),'OUTPUT_POLICY_REVIEW')
    rules=rows(reader,'/routing/rule/','disabled,dynamic')
    need(not any(not on(r.get('disabled')) and not on(r.get('dynamic')) for r in rules),'ROUTING_RULE_REVIEW')
    if report:
        emit('SOURCE_PATH',{'route_mode':'CONNECTED_P2P' if connected else 'STATIC','connected_source_proven':d.get('connected_source_proven',False),'preferred_source_proven':d.get('pref_src_configured',False) and d.get('pref_src_rib_proven',False),'only_owned_ipv4_source':True,'vrf_no_main_fallback':True,'owned_destination_routes':len(dest),'source_local_routes':len(local),'source_local_route_active':any(on(r.get('active')) for r in local),'source_local_address_present':any(bool(r.get('local-address')) for r in local)})
def local_path_snapshot(reader):
    # Read-only counters. Global firewall counters include unrelated traffic;
    # they are a clue, never proof that a particular pilot packet was dropped.
    result={}
    for menu,chains in (('filter',('input','output')),('raw',('prerouting','output')),('nat',('output','srcnat','dstnat')),('mangle',('output','postrouting'))):
        try:rs=rows(reader,'/ip/firewall/'+menu+'/','chain,action,disabled,packets')
        except ValueError as e:
            if str(e)!='API_REJECTED':raise
            result[menu]={'readback':'UNAVAILABLE'}
            continue
        for chain in chains:
            selected=[r for r in rs if r.get('chain')==chain and not on(r.get('disabled'))]
            result[menu+':'+chain]={'active_rules':len(selected),'drop_reject':sum(r.get('action') in ('drop','reject') for r in selected),'nat_rules':sum(r.get('action') in ('src-nat','masquerade','dst-nat','redirect','netmap') for r in selected),'drop_reject_packets':sum(int(r['packets']) for r in selected if r.get('action') in ('drop','reject') and r.get('packets','').isdigit()),'drop_counter_rows':sum(r.get('action') in ('drop','reject') and r.get('packets','').isdigit() for r in selected)}
    try:ips=reader('/ip/settings/','rp-filter',[])
    except ValueError as e:
        if str(e)!='API_REJECTED':raise
        ips=[]
    rp=ips[0].get('rp-filter') if len(ips)==1 else None
    emit('LOCAL_PATH_READONLY',{'rp_filter':rp if rp in ('no','loose','strict') else 'UNAVAILABLE','chains':result,'global_counters_not_packet_attribution':True})

def select_target(args):
    global NAME,PEER,COMPARE,POLICY_PREFLIGHT,NONVRF_PILOT
    need(args in ([],['--compare-oasis'],['--worker'],['--worker','--compare-oasis'],['--opss-policy-preflight'],['--worker','--opss-policy-preflight'],['--opss-nonvrf-pilot'],['--worker','--opss-nonvrf-pilot']),'INVALID_ARGUMENTS')
    NONVRF_PILOT='--opss-nonvrf-pilot' in args
    POLICY_PREFLIGHT='--opss-policy-preflight' in args
    COMPARE='--compare-oasis' in args
    NAME,PEER=('OASIS','10.253.246.4') if COMPARE else ('OPSS','10.253.246.8')
    return '--worker' in args

def pilot_platform(reader):
    r=rows(reader,'/system/resource/','version,board-name')
    need(len(r)==1 and r[0].get('version') and r[0].get('board-name'),'PLATFORM_READBACK')
    if COMPARE:
        need(re.fullmatch(r'7\.24\.7(?: \((?:long-term|stable)\))?',r[0]['version']),'COMPARISON_FIRMWARE_NOT_7_24_7')
        emit('COMPARISON_FIRMWARE',{'router':NAME,'version':r[0]['version'],'board':r[0]['board-name'],'opss_baseline':'7.24.5','firmware_upgrade':False})
    return r[0]

def check_profile_journals(root=Path('/var/lib/genius-auto-vpn-r18/r55-fleet')):
    # Any unwithdrawn pilot on another router blocks sharing the test identity.
    need(root.is_dir() and not root.is_symlink(),'PILOT_JOURNAL_ROOT')
    paths=list(root.glob('*/r81-warp-router-pilot.json'))
    need(len(paths)<=1,'MULTIPLE_PILOT_JOURNALS')
    for p in paths:
        need(not p.parent.is_symlink() and not p.is_symlink() and p.is_file() and p.stat().st_size<=1048576,'PILOT_JOURNAL_PATH')
        j=json.loads(p.read_text())
        need(isinstance(j,dict) and j.get('peer')==PEER,'PROFILE_PILOT_ON_OTHER_ROUTER')
    emit('PROFILE_JOURNAL_SCOPE',{'existing_selected_router_journal':len(paths),'other_router_journals':0})

@contextlib.contextmanager
def profile_lock():
    fd=os.open('/run/lock/genius-r81-warp-router-pilot.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,'PROFILE_LOCK_IDENTITY')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('PROFILE_PILOT_BUSY') from None
        yield
    finally:os.close(fd)

def nondefault_covering(rows_,source,field):
    """Count any non-default IPv4 network covering the private test source.
    Never log customer networks. An unknown address format blocks the plan."""
    covered=unknown=0
    for r in rows_:
        v=r.get(field,'')
        try:
            n=ipaddress.IPv4Network(v,strict=False)
        except (ValueError,TypeError):
            unknown+=1;continue
        if n.prefixlen and source in n:covered+=1
    return covered,unknown

def policy_preflight_job(version,peer,binding,base_journal,reader,call):
    # read-only: use the same authenticated and identity-bound session/lock;
    # no call(), no journal save/unlink, no test objects, no upgrade or reboot.
    need(version==7 and NAME=='OPSS' and peer==PEER,'PEER_SCOPE')
    journal=Journal(base_journal.path.with_name('r81-warp-router-pilot.json'))
    need(journal.load() is None,'PREVIOUS_PILOT_REVIEW')
    platform=pilot_platform(reader)
    emit('POLICY_PREFLIGHT_PLATFORM',{'router':NAME,'version':platform['version'],'board':platform['board-name'],'upgrade_or_reboot':False})
    cfg=configparser.ConfigParser(interpolation=None,strict=True)
    cfg.read(Path(os.environ['CREDENTIALS_DIRECTORY'])/'warp-profile')
    a=ipaddress.IPv4Interface(cfg['Interface']['Address'].split(',')[0].strip())
    need(a.network.prefixlen==32 and not a.ip.is_global and str(a.ip)!=DEST,'PROFILE_SCOPE')
    source=a.ip
    endpoint=(HERE/'warp-endpoint').read_text().strip()
    _,wan=topology(reader,endpoint)
    addrs=rows(reader,ADDR,'address,interface,disabled,invalid')
    addr_hit,addr_unknown=nondefault_covering(addrs,source,'address')
    routes=rows(reader,ROUTE,'dst-address,routing-table,active,disabled,dynamic')
    route_hit,route_unknown=nondefault_covering(routes,source,'dst-address')
    tables=rows(reader,'/routing/table/','name,fib,dynamic,disabled')
    need(len([t for t in tables if t.get('name')=='main'])==1,'MAIN_TABLE_REVIEW')
    rules=rows(reader,'/routing/rule/','disabled,dynamic,action,table')
    foreign_rules=sum(not on(r.get('disabled')) and not on(r.get('dynamic')) for r in rules)
    settings=reader('/routing/settings/','policy-rules',[])
    policy=re.split(r'[,\s]+',settings[0].get('policy-rules','').strip()) if len(settings)==1 else []
    order_ok=policy in (['mangle','vrf-lookup','vrf-unreach','local','user','main'],['vrf-lookup','vrf-unreach','local','user','mangle','main'])
    wg=rows(reader,WG,'name,public-key')
    profile_key_collisions=sum(r.get('public-key')==pub(cfg['Interface']['PrivateKey']) for r in wg)
    unknown_wg_keys=sum(not r.get('public-key') for r in wg)
    # Inventory relevant output chains without reading comments, addresses or
    # rule contents into the terminal. Existing mangle/NAT must stay intact.
    chains={}
    for menu,chain in (('filter','output'),('mangle','output'),('raw','output'),('nat','output')):
        rs=rows(reader,'/ip/firewall/'+menu+'/','chain,action,disabled')
        active=[r for r in rs if r.get('chain')==chain and not on(r.get('disabled'))]
        chains[menu]=len(active)
    # Existing srcnat/postrouting rules can affect a future test; report
    # their counts, not their fields, and inspect exact scope before staging.
    post={}
    for menu,chain in (('mangle','postrouting'),('nat','srcnat'),('filter','input')):
        rs=rows(reader,'/ip/firewall/'+menu+'/','chain,action,disabled')
        post[menu]=sum(r.get('chain')==chain and not on(r.get('disabled')) for r in rs)
    blockers={}
    for k,v in (('source_address_collision',addr_hit),('address_unclassified',addr_unknown),('source_route_collision',route_hit),('route_unclassified',route_unknown),('existing_profile_key',profile_key_collisions),('unknown_wireguard_key',unknown_wg_keys),('foreign_routing_rules',foreign_rules),('policy_order_unproven',not order_ok),('active_output_rules',sum(chains.values())),('table_limit',len(tables)>=4095)):
        if v:blockers[k]=int(v)
    emit('POLICY_PREFLIGHT',{'router':NAME,'wan_interface':wan,'nondefault_source_route_matches':route_hit,'source_address_network_matches':addr_hit,'routing_tables':len(tables),'user_lookup_before_main':order_ok,'active_output_rules_by_menu':chains,'other_chain_counts':post,'blockers':blockers,'customer_policy_edits':0,'router_configuration_writes':0,'profile_reused':True,'non_vrf_trial':'PENDING_DESIGN_AND_LIVE_PROBE','firmware_upgrade':False,'router_reboot':False})
    return not blockers

# Non-VRF pilot: an independently journaled, router-local IPv4 proof.
# The source-specific rule performs the INITIAL lookup, not a late output
# mangle reroute. Filter output sees that first lookup's actual interface.
TABLE='/routing/table/'
RULE='/routing/rule/'
FILTER='/ip/firewall/filter/'
NAT='/ip/firewall/nat/'
NV_PATHS=(WG,TABLE,PEERS,FILTER,FILTER,FILTER,NAT,ADDR,ROUTE,RULE)
NV_FIELDS={
 TABLE:'name,fib,dynamic,invalid,disabled',
 RULE:'comment,src-address,dst-address,action,table,interface,routing-mark,disabled,dynamic,inactive,invalid',
 FILTER:'comment,chain,action,jump-target,src-address,dst-address,in-interface,out-interface,disabled,dynamic,invalid,packets',
 NAT:'comment,chain,action,src-address,dst-address,out-interface,to-addresses,to-ports,disabled,dynamic,invalid,packets',
}
def nv_plan(tag,public,server,address,endpoint,port,listen):
    wire=tag+'w';table=tag+'t';src=str(ipaddress.IPv4Interface(address).ip);target=DEST+'/32'
    specs=[
      (WG,dict(name=wire,comment=tag+'-wg',mtu='1280',vrf='main',**{'listen-port':str(listen),'public-key':public})),
      (TABLE,dict(name=table,fib='yes')),
      (PEERS,dict(comment=tag+'-peer',interface=wire,**{'public-key':server,'allowed-address':target,'endpoint-address':endpoint,'endpoint-port':str(port),'persistent-keepalive':'25s'})),
      (FILTER,{'comment':tag+'-output-fence','chain':'output','action':'drop','src-address':address,'dst-address':target,'out-interface':'!'+wire}),
      (FILTER,{'comment':tag+'-forward-out','chain':'forward','action':'drop','out-interface':wire}),
      (FILTER,{'comment':tag+'-forward-in','chain':'forward','action':'drop','in-interface':wire}),
      (NAT,{'comment':tag+'-source-accept','chain':'srcnat','action':'accept','src-address':address,'dst-address':target,'out-interface':wire}),
      (ADDR,{'comment':tag+'-address','address':address,'network':src,'interface':wire}),
      (ROUTE,{'comment':tag+'-route','dst-address':target,'gateway':wire+'@main','routing-table':table}),
      (RULE,{'comment':tag+'-lookup','src-address':address,'dst-address':target,'action':'lookup-only-in-table','table':table})]
    return [dict(path=p,match=f,id=None,attempted=False) for p,f in specs]

def nv_validate(j,binding):
    need(j.get('schema')==2 and j.get('route_mode')=='NONVRF_POLICY' and j.get('peer')==PEER and j.get('binding')==binding,'NV_JOURNAL_BINDING')
    tag=j.get('tag','');need(re.fullmatch('g81np[0-9a-f]{8}',tag),'NV_JOURNAL_TAG')
    items=j.get('items',[]);need([a.get('path') for a in items]==list(NV_PATHS),'NV_JOURNAL_SHAPE')
    w,p,a=items[0]['match'],items[2]['match'],items[7]['match']['address']
    ip=ipaddress.IPv4Interface(a)
    need(ip.network.prefixlen==32 and not ip.ip.is_global and str(ip.ip)!=DEST,'NV_JOURNAL_SOURCE')
    for k in (w['public-key'],p['public-key']):
        need(len(base64.b64decode(k,validate=True))==32,'NV_JOURNAL_KEY')
    need(ipaddress.IPv4Address(p['endpoint-address']).is_global and 0<int(p['endpoint-port'])<65536 and 49152<=int(w['listen-port'])<65536,'NV_JOURNAL_ENDPOINT')
    expect=nv_plan(tag,w['public-key'],p['public-key'],a,p['endpoint-address'],int(p['endpoint-port']),int(w['listen-port']))
    for item,e in zip(items,expect):
        need(item.get('match')==e['match'] and type(item.get('attempted')) is bool and (item.get('id') is None or OID.fullmatch(item['id'])),'NV_JOURNAL_OBJECT')
    baseline=j.get('foreign_order')
    if baseline is not None:
        need(type(baseline) is dict and set(baseline)=={FILTER,NAT},'NV_JOURNAL_ORDER')
        for seq in baseline.values():
            need(type(seq) is list and len(seq)<=8192 and all(isinstance(i,str) and OID.fullmatch(i) for i in seq) and len(seq)==len(set(seq)),'NV_JOURNAL_ORDER')
    return items

def nv_object(reader,a):
    p=a['path'];f=a['match']
    if p not in NV_FIELDS:return query_object(reader,a)
    k='name' if p==TABLE else 'comment'
    return exact.one(rows(reader,p,NV_FIELDS[p],['?'+k+'='+f[k]]),k,f[k])

def nv_match(a,r):
    if not r or not OID.fullmatch(r.get('.id','')) or (a.get('id') and a['id']!=r['.id']) or switch_set(r,'dynamic'):return False
    for k,v in a['match'].items():
        w=r.get(k)
        if k=='fib':ok=switch_set(r,'fib')
        elif k=='gateway' and a['path']==ROUTE:ok=w in (v,v.removesuffix('@main'))
        elif k in ('src-address','dst-address'):
            try:ok=ipaddress.IPv4Network(w,strict=False)==ipaddress.IPv4Network(v,strict=False)
            except (ValueError,TypeError):ok=False
        else:ok=field_matches(k,w,v,a)
        if not ok:return False
    # Scope readback must not have a hidden additional selector.
    if a['path']==RULE and any(r.get(k) not in (None,'','0','none') for k in ('interface','routing-mark')):return False
    if a['path']==FILTER and any(r.get(k) not in ((None,'','0','none','0.0.0.0/0') if k in ('src-address','dst-address') else (None,'','0','none')) for k in ('src-address','dst-address','in-interface','out-interface') if k not in a['match']):return False
    return True

def nv_check(reader,a,active=True):
    r=nv_object(reader,a)
    if not nv_match(a,r):
        emit('NONVRF_OBJECT_REVIEW',{'kind':a['path'],'present':r is not None,'fields_expected':list(a['match']), 'fields_missing':[k for k in a['match'] if not r or k not in r]})
        raise ValueError('NV_OBJECT_IDENTITY')
    if active:
        need(not any(switch_set(r,k) for k in ('invalid','inactive','disabled')),'NV_OBJECT_INACTIVE')
    return r

def nv_firewall_rows(reader,path):
    need(path in (FILTER,NAT),'NV_FIREWALL_PATH')
    # Include automatic rows explicitly; never rely on a static-only view
    # when proving that a guard precedes every effective chain rule.
    rs=rows(reader,path,NV_FIELDS[path],['=all='])
    ids=[r.get('.id') for r in rs if not switch_set(r,'dynamic')]
    need(all(OID.fullmatch(i or '') for i in ids) and len(set(ids))==len(ids),'NV_FIREWALL_IDS')
    return rs

NV_TERMINAL_BLOCK={'drop','reject'}
NV_CHILD_ACTIONS=NV_TERMINAL_BLOCK|{'return','passthrough'}
NV_BUILTIN_FILTER_CHAINS={'input','output','forward'}

def nv_nonaccepting_jump(rs,target):
    # Explore every enabled action in the actually reachable custom chain,
    # independent of its match criteria. Unknown matches are NOT assumed
    # false. Drop/reject terminates with a block; return/end of a custom
    # chain hands control back to the caller. No branch may accept, fasttrack,
    # jump to a built-in chain or otherwise bypass the subsequent fence.
    # Reject unknown or missing targets, cycles, invalid jumps and oversized
    # graphs. Never infer safety from a chain's hotspot-like name.
    graph={};visiting=set()
    def visit(name,depth):
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',name) or name in NV_BUILTIN_FILTER_CHAINS:return 'JUMP_TARGET_UNKNOWN_OR_BUILTIN'
        if name in visiting:return 'JUMP_CYCLE'
        if name in graph:return None
        if depth>8 or len(graph)+len(visiting)>=64:return 'JUMP_GRAPH_LIMIT'
        enabled=[r for r in rs if r.get('chain')==name and not switch_set(r,'disabled')]
        if not enabled:return 'JUMP_TARGET_MISSING'
        if len(enabled)>2048:return 'JUMP_CHAIN_LIMIT'
        visiting.add(name);actions={}
        for row in enabled:
            action=row.get('action')
            if action=='jump':
                if switch_set(row,'invalid'):return 'JUMP_INVALID'
                reason=visit(row.get('jump-target'),depth+1)
                if reason:return reason
            elif action not in NV_CHILD_ACTIONS:return 'JUMP_ACCEPT_FASTTRACK_OR_UNKNOWN'
            actions[action]=actions.get(action,0)+1
        visiting.remove(name);graph[name]=actions
        return None
    reason=visit(target,0)
    # Sanitized summaries never disclose user-defined chain names or rule
    # addresses, comments, identities or selectors.
    counts={}
    for actions in graph.values():
        for action,n in actions.items():counts[action]=counts.get(action,0)+n
    return reason is None,reason,{'custom_chains_proven':len(graph),'reachable_action_counts':counts}

def nv_dynamic_forward_proof(rs,row):
    if row.get('chain')!='forward' or not switch_set(row,'dynamic'):return False,'NOT_DYNAMIC_FORWARD',{}
    action=row.get('action')
    if action in NV_TERMINAL_BLOCK:return True,None,{'terminal_block':True}
    if action=='passthrough':return True,None,{'nonterminating':True}
    if action!='jump' or switch_set(row,'invalid'):return False,'DYNAMIC_ACTION_UNPROVEN',{}
    target=row.get('jump-target')
    safe,reason,details=nv_nonaccepting_jump(rs,target)
    details['target_class']=target if target in ('hs-unauth','hs-unauth-to') else 'custom'
    return safe,reason,details

def nv_ipv4_selector_excludes(value,ip):
    # Only positive proof of disjointness can justify ignoring a rule.
    # Unknown syntax, missing/default selector and malformed values cannot.
    if not isinstance(value,str) or not value:return False
    negate=value.startswith('!');v=value[1:] if negate else value
    try:
        if '-' in v:
            lo,hi=map(ipaddress.IPv4Address,v.split('-'))
            if lo>hi:return False
            match=lo<=ip<=hi
        else:match=ip in ipaddress.IPv4Network(v,strict=False)
    except (ValueError,TypeError):return False
    return match if negate else not match

def nv_dynamic_nat_proof(row,scope,masquerade_mode=None):
    # An earlier dynamic NAT rule is not moved or changed. A disjoint
    # source/destination selector is sufficient regardless of other matchers.
    # For a possibly matching masquerade, RouterOS selects the address of
    # the outgoing interface. Permit only an exact source-bound test on an
    # owned WG with a single IPv4 address equal to the test source, with no
    # explicit address or port translation. PLAN_ONLY is only for disabled
    # staging; SOLE_SOURCE requires freshly proven sole address before probes.
    if not scope or row.get('chain')!='srcnat' or not switch_set(row,'dynamic') or switch_set(row,'invalid'):
        return False,'NAT_DYNAMIC_SCOPE_UNKNOWN',{}
    if row.get('action')!='masquerade':
        return False,'NAT_DYNAMIC_ACTION_UNPROVEN',{}
    src=ipaddress.IPv4Interface(scope['src-address']).ip
    dst=ipaddress.IPv4Interface(scope['dst-address']).ip
    wire=scope['out-interface']
    for k,ip in (('src-address',src),('dst-address',dst)):
        if nv_ipv4_selector_excludes(row.get(k),ip):
            return True,None,{'proof':'DISJOINT_IPV4_SELECTOR','selector':k}
    # Check an EXACT interface selector, not a list / unresolved numeric ID.
    v=row.get('out-interface','')
    # A fresh random name is reserved by the owned plan; exact differing
    # names and an exact negation of the owned interface are disjoint.
    if v=='!'+wire:
        return True,None,{'proof':'DISJOINT_OUTPUT_INTERFACE'}
    if isinstance(v,str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',v) and v not in (wire,'all','none'):
        return True,None,{'proof':'DISJOINT_OUTPUT_INTERFACE'}
    if any(row.get(k) not in (None,'') for k in ('to-addresses','to-ports')):
        return False,'NAT_EXPLICIT_TRANSLATION_REVIEW',{}
    if masquerade_mode in ('PLAN_ONLY','SOLE_SOURCE'):
        return True,None,{'proof':'MASQUERADE_OWNED_SINGLE_SOURCE','identity_proven':masquerade_mode=='SOLE_SOURCE','staging_only':masquerade_mode=='PLAN_ONLY'}
    return False,'NAT_MASQUERADE_IDENTITY_UNPROVEN',{}

def nv_effective(rs,chain,report=False,nat_scope=None,masquerade_mode=None):
    # Keep every potentially bypassing rule. Ignore only proven dynamic
    # forward nonaccepting actions or a narrowly proven srcnat masquerade.
    # Do not weaken output/static precedence.
    result=[]
    for row in rs:
        if row.get('chain')!=chain or switch_set(row,'disabled'):continue
        if switch_set(row,'dynamic') and row.get('action')=='passthrough':continue
        if chain=='forward' and switch_set(row,'dynamic'):
            safe,reason,details=nv_dynamic_forward_proof(rs,row)
            if report:
                action=row.get('action')
                emit('NONVRF_DYNAMIC_FORWARD_PROOF',dict(action=action if action in ('drop','reject','jump','accept','return','fasttrack-connection') else 'other',safe=safe,reason=reason,**details))
            if safe:continue
        if chain=='srcnat' and switch_set(row,'dynamic') and nat_scope is not None:
            safe,reason,details=nv_dynamic_nat_proof(row,nat_scope,masquerade_mode)
            if report:
                emit('NONVRF_DYNAMIC_SRCNAT_PROOF',dict(action='masquerade' if row.get('action')=='masquerade' else 'other',safe=safe,reason=reason,**details))
            if safe:continue
        result.append(row)
    return result

def nv_fence_effective(reader,path,chain,items,report=False,masquerade_mode=None):
    return nv_effective(nv_firewall_rows(reader,path),chain,report=report,
        nat_scope=items[6]['match'] if path==NAT else None,masquerade_mode=masquerade_mode)

def nv_single_wg_source(reader,items):
    # Verify actual complete address readback, not just the journaled row.
    # Use both configured/actual interface, including disabled/dynamic
    # addresses conservatively: any extra address blocks identity proof.
    wire=items[0]['match']['name'];source=items[7]['match']['address']
    rs=rows(reader,ADDR,'address,interface,actual-interface,disabled,invalid,dynamic,vrf')
    relevant=[r for r in rs if r.get('interface')==wire or r.get('actual-interface')==wire]
    need(len(relevant)==1,'NV_MASQUERADE_SINGLE_IPV4_SOURCE')
    r=relevant[0]
    need(r.get('.id')==items[7]['id'] and r.get('address')==source and r.get('interface')==wire and r.get('actual-interface')==wire and r.get('vrf')=='main' and not any(switch_set(r,k) for k in ('disabled','invalid','dynamic')),'NV_MASQUERADE_SOURCE_IDENTITY')
    return 'SOLE_SOURCE'

def nv_chain_first(reader,a):
    chain=a['match']['chain']
    first=next((r for r in nv_firewall_rows(reader,a['path']) if r.get('chain')==chain and not switch_set(r,'dynamic')),None)
    return first['.id'] if first else None

def nv_foreign_order(reader,items):
    return {p:[r['.id'] for r in nv_firewall_rows(reader,p)
               if not switch_set(r,'dynamic') and r['.id'] not in {a['id'] for a in items if a['path']==p and a.get('id')}]
            for p in (FILTER,NAT)}

def nv_fence_groups(items):
    return ((FILTER,'output',[items[3]]),(FILTER,'forward',items[4:6]),(NAT,'srcnat',[items[6]]))

def nv_order_diag(path,chain,real,owned,phase):
    ids={a['id'] for a in owned}
    positions=[i for i,r in enumerate(real) if r.get('.id') in ids]
    before=[r for r in real[:max(positions,default=-1)+1] if r.get('.id') not in ids]
    # No customer comments, addresses, object IDs, or selectors in logs.
    actions={'accept','drop','reject','jump','return','passthrough','fasttrack-connection','masquerade','src-nat','dst-nat','netmap','redirect','log'}
    emit('NONVRF_FENCE_ORDER',{'menu':'filter' if path==FILTER else 'nat','chain':chain,'phase':phase,
         'owned_positions':positions,'expected_owned':len(owned),'effective_rules':len(real),
         'foreign_before':len(before),'dynamic_before':sum(switch_set(r,'dynamic') for r in before),
         'before_actions':[r.get('action') if r.get('action') in actions else 'other' for r in before[:12]]})

def nv_order_good(real,owned):
    ids={a['id'] for a in owned}
    return len(ids)==len(owned) and None not in ids and len(real)>=len(owned) and {r.get('.id') for r in real[:len(owned)]}==ids

def nv_guard_stage(reader,call,items,baseline):
    # May move ONLY exact newly journaled guards, before packet probing or
    # IP assignment. Never move, disable, or change a pre-existing rule.
    # Preserve order of all pre-existing static rules across both menus.
    need(nv_foreign_order(reader,items)==baseline,'NV_FOREIGN_ORDER_DRIFT')
    for path,chain,owned in nv_fence_groups(items):
        for a in owned:nv_check(reader,a)
        real=nv_fence_effective(reader,path,chain,items,report=True,masquerade_mode='PLAN_ONLY')
        nv_order_diag(path,chain,real,owned,'INITIAL')
        if nv_order_good(real,owned):continue
        ids={a['id'] for a in owned}
        need(all(sum(r.get('.id')==a['id'] for r in real)==1 for a in owned),'NV_FENCE_MISSING')
        anchor=next((r for r in real if r.get('.id') not in ids),None)
        need(anchor is not None and not switch_set(anchor,'dynamic') and OID.fullmatch(anchor.get('.id','')),'NV_FENCE_DYNAMIC_OR_UNKNOWN_ANCHOR')
        for a in owned:
            current=nv_fence_effective(reader,path,chain,items,masquerade_mode='PLAN_ONLY')
            live_anchor=next((r for r in current if r.get('.id') not in ids),None)
            need(live_anchor is not None and live_anchor.get('.id')==anchor['.id'] and not switch_set(live_anchor,'dynamic'),'NV_FENCE_ANCHOR_DRIFT')
            nv_check(reader,a)
            # Only source of move is the newly journaled exact object.
            # The destination is an existing static same-chain anchor, whose
            # own configuration and relative order are never changed.
            if next(i for i,r in enumerate(current) if r.get('.id')==a['id']) > next(i for i,r in enumerate(current) if r.get('.id')==anchor['.id']):
                call(cmd(path,'move',{'.id':a['id'],'destination':anchor['.id']}))
                nv_check(reader,a)
                need(nv_foreign_order(reader,items)==baseline,'NV_FOREIGN_ORDER_DRIFT')
                emit('NONVRF_FENCE_MOVE',{'chain':chain,'owned_only':True,'foreign_order_unchanged':True})
        real=nv_fence_effective(reader,path,chain,items,masquerade_mode='PLAN_ONLY')
        nv_order_diag(path,chain,real,owned,'AFTER_OWNED_MOVE')
        need(nv_order_good(real,owned),'NV_FENCE_ORDER')
    nv_guard_order(reader,items,masquerade_mode='PLAN_ONLY')
    need(nv_foreign_order(reader,items)==baseline,'NV_FOREIGN_ORDER_DRIFT')

def nv_guard_order(reader,items,masquerade_mode=None):
    for path,chain,owned in nv_fence_groups(items):
        real=nv_fence_effective(reader,path,chain,items,report=path==NAT and masquerade_mode=='SOLE_SOURCE',masquerade_mode=masquerade_mode)
        if not nv_order_good(real,owned):
            if chain in ('forward','srcnat'):nv_fence_effective(reader,path,chain,items,report=True,masquerade_mode=masquerade_mode)
            nv_order_diag(path,chain,real,owned,'GUARD_REVIEW')
            raise ValueError('NV_FENCE_ORDER')
        for a in owned:nv_check(reader,a)
    for menu in ('mangle','raw','nat'):
        rs=rows(reader,'/ip/firewall/'+menu+'/','chain,action,disabled',['=all='])
        need(not any(r.get('chain')=='output' and not switch_set(r,'disabled') for r in rs),'NV_OUTPUT_POLICY_DRIFT')

def nv_main_paths(reader,endpoint):
    routes=rows(reader,ROUTE,'dst-address,routing-table,active,disabled,immediate-gw,gateway')
    return [best_route(routes,ip) for ip in (DEST,endpoint)]

def nv_route_guard(reader,items,anchor,endpoint,port,main_paths):
    for a in items:nv_check(reader,a)
    wire=items[0]['match']['name'];table=items[1]['match']['name'];source=items[7]['match']['address'];target=DEST+'/32'
    vrfs=rows(reader,VRF,FIELDS[VRF])
    need(len(vrfs)==1 and vrfs[0].get('.id')==anchor and vrfs[0].get('name')=='main' and vrfs[0].get('interfaces')=='all','NV_VRF_DRIFT')
    iface=exact_projection(reader,'/interface/','name,type,disabled,running','name',wire)
    need(iface and iface['.id']==items[0]['id'] and iface.get('type')=='wg' and off(iface.get('disabled')) and on(iface.get('running')),'NV_INTERFACE')
    addr=nv_check(reader,items[7])
    need(addr.get('vrf')=='main' and addr.get('actual-interface')==wire,'NV_ADDRESS_MAIN')
    addrs=rows(reader,ADDR,'address,network,interface,actual-interface,disabled')
    others=[r for r in addrs if r.get('.id')!=items[7]['id']]
    need(nondefault_covering(others,ipaddress.IPv4Interface(source).ip,'address')==(0,0),'NV_ADDRESS_DRIFT')
    rules=rows(reader,RULE,NV_FIELDS[RULE])
    active=[r for r in rules if not on(r.get('disabled')) and not on(r.get('dynamic'))]
    need(len(active)==1 and active[0].get('.id')==items[9]['id'] and nv_match(items[9],active[0]),'NV_RULE_DRIFT')
    settings=reader('/routing/settings/','policy-rules',[])
    policy=re.split(r'[,\s]+',settings[0].get('policy-rules','').strip()) if len(settings)==1 else []
    need(policy in (['mangle','vrf-lookup','vrf-unreach','local','user','main'],['vrf-lookup','vrf-unreach','local','user','mangle','main']),'NV_RULE_ORDER')
    for path in (ROUTE,'/routing/route/'):
        rs=[r for r in rows(reader,path,ROUTE_DIAG,['?routing-table='+table]) if r.get('routing-table')==table]
        need(len(rs)==1,'NV_TABLE_NOT_EXCLUSIVE')
        r=rs[0];need(r.get('dst-address')==target and r.get('gateway') in (wire,wire+'@main') and r.get('immediate-gw') in (wire,wire+'@main',DEST+'%'+wire) and (switch_set(r,'active') or r.get('contribution')=='active') and not any(switch_set(r,k) for k in ('disabled','inactive','invalid','unreachable','blackhole','filtered','ecmp')),'NV_ROUTE_NOT_ACTIVE')
    # Revalidate the masquerade's source identity on every guarded probe.
    nv_guard_order(reader,items,masquerade_mode=nv_single_wg_source(reader,items))
    p=nv_check(reader,items[2])
    need(fresh_peer(p,endpoint,port),'NV_HANDSHAKE')
    # Only the private /32 connected route may appear in main; the test
    # destination must not gain a route through the test WG in main.
    main=rows(reader,ROUTE,'dst-address,routing-table,active,disabled,immediate-gw,gateway')
    need(not any(r.get('routing-table')=='main' and r.get('dst-address')!=source and any(wire in r.get(k,'') for k in ('gateway','immediate-gw')) for r in main),'NV_MAIN_ROUTE_DRIFT')
    need(nv_main_paths(reader,endpoint)==main_paths,'NV_MAIN_PATH_CHANGED')
    need(nondefault_covering([r for r in main if not (r.get('routing-table')=='main' and r.get('dst-address')==source and (r.get('gateway') in (wire,wire+'@main') or r.get('immediate-gw')==wire)) and r.get('routing-table')=='main'],ipaddress.IPv4Interface(source).ip,'dst-address')==(0,0),'NV_SOURCE_ROUTE_DRIFT')
    return p

def nv_cleanup(j,journal,binding,reader,call):
    items=nv_validate(j,binding);removed=0
    # Keep the output and forward fences until the rule, route and source
    # address are gone. Never touch global routing settings or foreign rows.
    if j.get('probe_inflight'):
        # A disconnected API call may still be executing. Keep the guards
        # in place while the bounded probe winds down before withdrawal.
        time.sleep(40)
        j['probe_inflight']=False;journal.save(j)
    for i in (9,8,7,6,5,4,3,2,1,0):
        a=items[i]
        if not a['attempted']:continue
        r=nv_object(reader,a)
        if r is not None:
            need(nv_match(a,r),'NV_CLEANUP_OWNERSHIP')
            if a['path']==WG:
                wire=a['match']['name']
                # Refuse deleting interface on unfamiliar foreign dependency.
                need(not any(x.get('interface')==wire for x in rows(reader,PEERS,'interface')),'NV_CLEANUP_PEER_REFERENCE')
                need(not any(x.get('interface')==wire or x.get('actual-interface')==wire for x in rows(reader,ADDR,'interface,actual-interface')),'NV_CLEANUP_ADDRESS_REFERENCE')
                need(not any(x.get('interface')==wire for x in rows(reader,'/interface/bridge/port/','interface')),'NV_CLEANUP_BRIDGE_REFERENCE')
                # Reuse the existing dependency checker on a synthetic
                # first-add journal view after all other owned rows are gone.
                # Identity has already been verified. The helper's disabled
                # prerequisite is for first-add recovery only; here check
                # the dependency inventory without changing WG state.
                pseudo={'items':[{'attempted':True}]+[{'attempted':False}]*4}
                need(orphan_wg_proven(pseudo,a,dict(r,disabled='true'),reader),'NV_CLEANUP_DEPENDENCIES')
                for menu in ('filter','mangle','nat','raw'):
                    need(not any(x.get('in-interface','').lstrip('!')==wire or x.get('out-interface','').lstrip('!')==wire for x in rows(reader,'/ip/firewall/'+menu+'/','in-interface,out-interface')),'NV_CLEANUP_FOREIGN_RULE')
            if a['path']==TABLE:
                name=a['match']['name']
                need(not any(x.get('routing-table')==name for x in rows(reader,ROUTE,'routing-table',['?routing-table='+name])),'NV_CLEANUP_TABLE_REFERENCE')
                need(not any(x.get('table')==name or x.get('routing-mark')==name for x in rows(reader,RULE,'table,routing-mark')),'NV_CLEANUP_RULE_REFERENCE')
                for menu in ('/ip/firewall/mangle/','/ipv6/firewall/mangle/'):
                    need(not any(x.get('new-routing-mark')==name or x.get('routing-mark')==name for x in rows(reader,menu,'new-routing-mark,routing-mark')),'NV_CLEANUP_MANGLE_REFERENCE')
                need(not any(x.get('routing-table')==name for x in rows(reader,'/ipv6/route/','routing-table')),'NV_CLEANUP_IPV6_TABLE_REFERENCE')
            call(cmd(a['path'],'remove',{'.id':r['.id']}))
            need(nv_object(reader,a) is None,'NV_CLEANUP_READBACK')
            removed+=1
        a['attempted']=False;journal.save(j)
    need(not any(nv_object(reader,a) for a in items),'NV_CLEANUP_REMAINING')
    wire=items[0]['match']['name'];table=items[1]['match']['name']
    for path in (ROUTE,'/routing/route/'):
        need(not any(r.get('routing-table')==table or any(wire in r.get(k,'') for k in ('gateway','immediate-gw')) for r in rows(reader,path,'routing-table,gateway,immediate-gw')),'NV_CLEANUP_ROUTE_REMAINING')
    baseline=j.get('foreign_order')
    same=None if baseline is None else nv_foreign_order(reader,items)==baseline
    journal.path.unlink()
    emit('NONVRF_CLEANUP',{'router':NAME,'removed':removed,'remaining':0,'customer_rule_edits':0,'foreign_static_order_unchanged':same})
    need(same is not False,'NV_FOREIGN_ORDER_CHANGED_DURING_TRIAL')

def nv_fetch(call,source,guard,measure):
    guard()
    args=['/tool/fetch','=url=https://'+DEST+'/cdn-cgi/trace','=src-address='+source,'=check-certificate=yes-without-crl','=output=user','=http-max-redirect-count=0','=idle-timeout=10s','=as-value=']
    emit('NONVRF_FETCH_ATTEMPT',{'explicit_source':True,'tls_check':True,'redirects':0,'vrf_bound':False,'source_lookup_only':True})
    before=measure()
    result=call(args)
    packet_delta('FETCH_PACKET_DELTA','NONVRF_EXPLICIT_SOURCE',before,measure(),'RESPONSE')
    need(any(r.get('status')=='finished' for r in result),'FETCH_NOT_FINISHED')
    need(all(r.get('code') in (None,'','200') for r in result),'NV_HTTP_STATUS')
    data=[r['data'] for r in result if 'data' in r]
    need(len(data)==1 and len(data[0])<=4096,'FETCH_RESPONSE_REVIEW')
    trace=dict(l.split('=',1) for l in data[0].splitlines() if '=' in l)
    need(trace.get('warp') in ('on','plus') and ipaddress.IPv4Address(trace.get('ip','')).is_global,'CLOUDFLARE_TRACE_NOT_WARP')
    emit('NONVRF_FETCH_RESPONSE',{'finished':True,'warp':True,'tls_validated':True,'http_codes':[r['code'] for r in result if re.fullmatch('[1-5][0-9]{2}',r.get('code',''))]})

def nonvrf_job(version,peer,binding,base_journal,reader,call):
    need(version==7 and NAME=='OPSS' and peer==PEER,'PEER_SCOPE')
    journal=Journal(base_journal.path.with_name('r81-warp-router-pilot.json'))
    previous=journal.load()
    if previous:
        need(previous.get('schema')==2,'PREVIOUS_VRF_JOURNAL_REVIEW')
        nv_cleanup(previous,journal,binding,reader,call)
        emit('NONVRF_RECOVERY_ONLY',True);return False
    need(policy_preflight_job(version,peer,binding,base_journal,reader,call),'NV_PREFLIGHT_REVIEW')
    cfg=configparser.ConfigParser(interpolation=None,strict=True)
    cfg.read(Path(os.environ['CREDENTIALS_DIRECTORY'])/'warp-profile')
    i,p=cfg['Interface'],cfg['Peer']
    private=i['PrivateKey'];address=str(ipaddress.IPv4Interface(i['Address'].split(',')[0].strip()))
    endpoint=(HERE/'warp-endpoint').read_text().strip();port=int(p['Endpoint'].rsplit(':',1)[1])
    anchor,wan=topology(reader,endpoint)
    main_paths=nv_main_paths(reader,endpoint)
    used={r.get('listen-port') for r in rows(reader,WG,'listen-port')}
    listen=next(n for n in range(49152+secrets.randbelow(12000),65536) if str(n) not in used)
    tag='g81np'+secrets.token_hex(4);items=nv_plan(tag,pub(private),p['PublicKey'],address,endpoint,port,listen)
    need(not any(nv_object(reader,a) for a in items),'NV_COLLISION')
    baseline=nv_foreign_order(reader,items)
    frows=nv_firewall_rows(reader,FILTER)
    forward=[r for r in frows if r.get('chain')=='forward' and not switch_set(r,'disabled')]
    for row in forward:
        if not switch_set(row,'dynamic'):break
        safe,reason,_=nv_dynamic_forward_proof(frows,row)
        if not safe:
            nv_effective(frows,'forward',report=True)
            raise ValueError(reason or 'NV_DYNAMIC_FORWARD_PREFLIGHT')
    nrows=nv_firewall_rows(reader,NAT)
    for row in nrows:
        if row.get('chain')!='srcnat' or switch_set(row,'disabled'):continue
        if not switch_set(row,'dynamic'):break
        if row.get('action')=='passthrough':continue
        safe,reason,details=nv_dynamic_nat_proof(row,items[6]['match'],'PLAN_ONLY')
        emit('NONVRF_DYNAMIC_SRCNAT_PREFLIGHT',dict(safe=safe,reason=reason,action='masquerade' if row.get('action')=='masquerade' else 'other',**details))
        need(safe,reason or 'NV_DYNAMIC_SRCNAT_PREFLIGHT')
    j={'schema':2,'route_mode':'NONVRF_POLICY','binding':binding,'peer':peer,'tag':tag,'items':items,'foreign_order':baseline}
    nv_validate(j,binding);journal.save(j)
    emit('NONVRF_STAGE',{'router':NAME,'wan_interface':wan,'source_bound':True,'customer_forwarding':False,'upgrade_or_reboot':False,'planned_objects':len(items)})
    interrupted=False;stage='ADD';result=False
    try:
        for k,a in enumerate(items):
            stage='ADD_'+str(k)+'_'+a['path'].strip('/').replace('/','_').upper()
            f=dict(a['match'])
            if a['path']==WG:
                del f['public-key'];f.update({'private-key':private,'disabled':'yes'})
            if a['path'] in (FILTER,NAT):
                before=nv_chain_first(reader,a)
                if before:f['place-before']=before
            a['attempted']=True;journal.save(j)
            reply=call(cmd(a['path'],'add',f))
            ret=[r.get('ret') for r in reply if OID.fullmatch(r.get('ret',''))]
            if len(ret)==1:a['id']=ret[0];journal.save(j)
            r=nv_check(reader,a,active=False);a['id']=r['.id'];journal.save(j)
            if a['path']==WG:need(on(r.get('disabled')),'NV_WG_DISABLED')
            # The three filter rules and source NAT accept are installed before address addition.
            if k==6:
                stage='GUARD_ORDER_BEFORE_ADDRESS'
                nv_guard_stage(reader,call,items,baseline)
            if k==8:
                # Enable the WG only after the fences, narrow addr and route
                # exist; the routing rule is not installed until next step.
                call(cmd(WG,'set',{'.id':items[0]['id'],'disabled':'no'}))
                need(off(nv_check(reader,items[0]).get('disabled')),'NV_WG_ENABLE')
        stage='HANDSHAKE'
        for _ in range(16):
            q=nv_check(reader,items[2],active=False)
            if fresh_peer(q,endpoint,port):break
            time.sleep(2)
        else:raise ValueError('NV_HANDSHAKE_TIMEOUT')
        stage='GUARD'
        def guard():
            need(nv_foreign_order(reader,items)==baseline,'NV_FOREIGN_ORDER_DRIFT')
            return nv_route_guard(reader,items,anchor,endpoint,port,main_paths)
        q=guard()
        emit('NONVRF_ROUTE_PROOF',{'router':NAME,'fib_active':True,'lookup_only':True,'output_fence':True,'forward_fences':True,'main_destination_unchanged':True,'handshake':True,'sole_owned_wg_ipv4_source':True})
        def measure():
            q=nv_check(reader,items[2]);need(fresh_peer(q,endpoint,port),'NV_MEASURE_HANDSHAKE')
            return (counter(q,'rx'),counter(q,'tx'))
        stage='ICMP';source=str(ipaddress.IPv4Interface(address).ip)
        guard();before=measure()
        j['probe_inflight']=True;journal.save(j)
        ping=call(['/ping','=address='+DEST,'=src-address='+source,'=count=2','=interval=1s'])
        j['probe_inflight']=False;journal.save(j)
        after=measure();packet_delta('PING_PACKET_DELTA','NONVRF_EXPLICIT_SOURCE',before,after,'RESPONSE')
        replies={r.get('seq') for r in ping if r.get('host')==DEST and not r.get('status') and r.get('time') and r.get('seq') in ('0','1')}
        emit('NONVRF_PING_RESULT',{'sent':2,'replies':len(replies),'rx_delta':after[0]-before[0],'tx_delta':after[1]-before[1]})
        need(len(replies)==2 and after[0]>before[0] and after[1]>before[1],'NV_ICMP_UNPROVEN')
        stage='TLS';before=measure()
        j['probe_inflight']=True;journal.save(j)
        nv_fetch(call,source,guard,measure)
        j['probe_inflight']=False;journal.save(j)
        after=measure();guard()
        need(after[0]>before[0] and after[1]>before[1],'NV_TLS_DATA_DELTA')
        emit('NONVRF_PROOF',{'router':NAME,'cloudflare_warp_trace':True,'tls_validated':True,'icmp_replies':2,'wireguard_data_delta':True,'customer_forwarding':False,'ipv6_router_client':'NOT_TESTED','udp_stun_router_client':'NOT_TESTED','upgrade_or_reboot':False})
        result=True
    except (TimeoutError,ConnectionError,OSError):
        interrupted=True;emit('NONVRF_STAGE_REVIEW',{'stage':stage,'reason':'API_CONNECTION_INTERRUPTED'});raise
    except Exception as e:
        emit('NONVRF_STAGE_REVIEW',{'stage':stage,'reason':code(e)})
    finally:
        if not interrupted:nv_cleanup(j,journal,binding,reader,call)
    return result

def job(version,peer,binding,base_journal,reader,call):
    need(version==7 and peer==PEER,'PEER_SCOPE')
    journal=Journal(base_journal.path.with_name('r81-warp-router-pilot.json'))
    previous=journal.load()
    if previous:
        first_only=[a.get('attempted') for a in previous.get('items',[])]==[True,False,False,False,False]
        if first_only:
            a=validate(previous,binding)[0]
            got=query_object(reader,a)
            report_match(a,got)
            # Retrying is permitted only when every installed value is
            # correct after normalization, or the exact orphan is already gone.
            can_retry=got is None or match(a,got)
            previous['recovery_first_add']=True;journal.save(previous)
            cleanup(previous,journal,binding,reader,call)
            emit('PREVIOUS_DISABLED_PILOT_CLEANUP',{'safe_retry':can_retry})
            if not can_retry:return False
        else:
            cleanup(previous,journal,binding,reader,call)
            emit('RECOVERY_ONLY',True);return False
    # Confirm firmware before adding any new object; recovering an older
    # exact journal is allowed above regardless of firmware version.
    platform=pilot_platform(reader)
    cfg=configparser.ConfigParser(interpolation=None,strict=True)
    cfg.read(Path(os.environ['CREDENTIALS_DIRECTORY'])/'warp-profile')
    i,p=cfg['Interface'],cfg['Peer']
    private=i['PrivateKey'];address=str(ipaddress.IPv4Interface(i['Address'].split(',')[0].strip()))
    need(ipaddress.IPv4Interface(address).network.prefixlen==32,'PROFILE_SCOPE')
    server=p['PublicKey'];endpoint=(HERE/'warp-endpoint').read_text().strip()
    port=int(p['Endpoint'].rsplit(':',1)[1])
    anchor,wan=topology(reader,endpoint)
    existing=rows(reader,WG,'name,public-key,listen-port')
    need(not any(r.get('public-key')==pub(private) for r in existing),'PROFILE_ALREADY_ON_ROUTER')
    need(not any(ipaddress.IPv4Interface(r['address']).ip==ipaddress.IPv4Interface(address).ip for r in rows(reader,ADDR,'address') if r.get('address')),'PROFILE_ADDRESS_COLLISION')
    used={r.get('listen-port') for r in existing}
    listen=next(n for n in range(49152+secrets.randbelow(12000),65536) if str(n) not in used)
    tag='g81wp'+secrets.token_hex(4)
    items=plan(tag,private,server,address,endpoint,port,listen,connected=True)
    need(not any(query_object(reader,a) for a in items),'PILOT_COLLISION')
    j={'schema':1,'binding':binding,'peer':peer,'tag':tag,'items':items,'route_mode':'CONNECTED_P2P'}
    journal.save(j)
    emit('PREFLIGHT',{'router':NAME,'wan_interface':wan,'isolated_vrf':True,'profile_reused':True,'customer_policy_edits':0,'route_mode':'CONNECTED_P2P'})
    result=False;stage='ADD';connection_interrupted=False
    try:
        for a in items[:4]:
            stage='ADD_'+('WG' if a['path']==WG else 'VRF' if a['path']==VRF else 'PEER' if a['path']==PEERS else 'ADDRESS' if a['path']==ADDR else 'ROUTE')
            f=dict(a['match'])
            if a['path']==WG:
                del f['public-key'];f.update({'private-key':private,'disabled':'yes'})
            elif a['path']==VRF:f['place-before']=anchor
            a['attempted']=True;journal.save(j)
            reply=call(cmd(a['path'],'add',f))
            ret=[r.get('ret') for r in reply if OID.fullmatch(r.get('ret',''))]
            if len(ret)==1:a['id']=ret[0];journal.save(j)
            got=query_object(reader,a)
            if not match(a,got):report_match(a,got)
            need(match(a,got),'OBJECT_READBACK')
            if a['path']==WG:need(on(got.get('disabled')),'WG_INITIAL_DISABLED_NOT_PROVEN')
            a['id']=got['.id'];journal.save(j)
            if a['path']==ADDR:
                need(got.get('network')==DEST,'CONNECTED_NETWORK_READBACK')
                a['network_pending']=False;journal.save(j)
            if a['path']==WG:
                j['recovery_first_add']=True;journal.save(j)
                need(orphan_wg_proven(j,a,got,reader),'NEW_WG_DEPENDENCY_REVIEW')
                j.pop('recovery_first_add',None);journal.save(j)
        # VRF membership must be first, main retains its original all rule.
        v=rows(reader,VRF,FIELDS[VRF])
        need(len(v)==2 and v[0].get('name')==tag+'v' and v[1].get('.id')==anchor and v[1].get('interfaces')=='all','VRF_ORDER')
        stage='ENABLE_WG'
        call(cmd(WG,'set',{'.id':items[0]['id'],'disabled':'no'}))
        need(off(query_object(reader,items[0]).get('disabled')),'WG_ENABLE_READBACK')
        a=query_object(reader,items[3])
        need(a.get('vrf')==tag+'v' and a.get('actual-interface')==tag+'w' and not on(a.get('invalid')),'ADDRESS_VRF_READBACK')
        stage='HANDSHAKE'
        for _ in range(16):
            q=query_object(reader,items[2])
            if match(items[2],q) and fresh_peer(q,endpoint,port):break
            time.sleep(2)
        else:raise ValueError('WARP_HANDSHAKE_TIMEOUT')
        stage='VRF_ROUTE_PROOF'
        need(pilot_platform(reader)==platform,'PLATFORM_CHANGED')
        emit('PLATFORM',{'version':platform.get('version'),'board':platform.get('board-name')})
        prove_connected_route(reader,items,anchor,q)
        q=query_object(reader,items[2])
        need(match(items[2],q) and fresh_peer(q,endpoint,port),'WARP_HANDSHAKE_NOT_FRESH')
        emit('HANDSHAKE',{'router':NAME,'wireguard':True,'outer_socket_vrf':'main','isolated_ipv4_route':True})
        source=str(ipaddress.IPv4Interface(address).ip)
        def measure():
            r=query_object(reader,items[2])
            need(match(items[2],r) and fresh_peer(r,endpoint,port),'PILOT_PEER_READBACK')
            need(all(re.fullmatch(r'[0-9]+',r.get(k,'')) for k in ('rx','tx')),'PEER_COUNTER_FORMAT')
            stats=exact_projection(reader,'/interface/','name,rx-byte,tx-byte','name',tag+'w')
            need(stats is not None and stats.get('.id')==items[0]['id'],'PILOT_INTERFACE_COUNTER_ID')
            counts=tuple(int(stats[k]) if re.fullmatch(r'[0-9]+',stats.get(k,'')) else None for k in ('rx-byte','tx-byte'))
            return (counter(r,'rx'),counter(r,'tx'))+counts
        stage='SOURCE_PATH_PROOF'
        local_path_snapshot(reader)
        def guard():
            auto_source_scope(reader,items,anchor,query_object(reader,items[2]),source)
        auto_source_scope(reader,items,anchor,query_object(reader,items[2]),source,report=True)
        stage='ICMP_VRF_SOURCE_SELECTION'
        replies=ping_probe(call,tag+'v',source,measure,auto_guard=guard,label='ICMP_AUTO_SOURCE')
        if not replies:
            stage='ICMP_VRF_INTERFACE'
            ping_probe(call,tag+'v',source,measure,auto_guard=guard,wire=tag+'w',label='ICMP_AUTO_SOURCE_WG_INTERFACE')
        stage='TLS_TRACE_SOURCE_SELECTION'
        rx,tx=measure()[:2]
        try:
            fetch(call,tag+'v',source,measure=measure,auto_guard=guard)
        except FetchRejected:
            local_path_snapshot(reader)
            raise
        active,_,post=connected_route_state(reader,items,anchor,q)
        emit('ROUTE_DIAGNOSTIC',dict(post,phase='POST_TRACE'))
        need(active,'POST_TRACE_ROUTE_NOT_PROVEN')
        q=query_object(reader,items[2])
        need(match(items[2],q) and fresh_peer(q,endpoint,port),'POST_TRACE_HANDSHAKE_NOT_FRESH')
        need(counter(q,'rx')>rx and counter(q,'tx')>tx,'WARP_PACKET_DELTA')
        emit('PROOF',{'router':NAME,'cloudflare_warp_trace':True,'tls_validated':True,'wireguard_packet_delta':True,'route_mode':'CONNECTED_P2P','customer_forwarding':False,'udp_stun_router_client':'NOT_TESTED','ipv6_router_client':'NOT_TESTED'})
        result=True
    except (TimeoutError,ConnectionError,OSError):
        # A timed-out API sentence may still arrive afterwards. Never send
        # cleanup commands on that ambiguous stream. run_v7 reconnects
        # and resumes exact journal cleanup before any new probe.
        connection_interrupted=True
        emit('STAGE_REVIEW',{'stage':stage,'reason':'API_CONNECTION_INTERRUPTED'})
        raise
    except Exception as e:
        emit('STAGE_REVIEW',{'stage':stage,'reason':code(e)})
    finally:
        if not connection_interrupted:cleanup(j,journal,binding,reader,call)
    return result
def result_marker():
    if NONVRF_PILOT:return 'RESULT=R81_OPSS_NONVRF_IPV4_TLS_PILOT_PASS'
    if POLICY_PREFLIGHT:return 'RESULT=R81_OPSS_NONVRF_READONLY_PREFLIGHT_PASS'
    return 'RESULT=R81_WGCF_DIRECT_ROUTER_IPV4_TLS_PILOT_PASS'

def main():
    if select_target(sys.argv[1:]):
        exact.TARGETS[7]=(NAME,PEER,'unused')
        exact.exchange=exchange
        exact.retry_lock=pilot_lock
        result=exact.run_v7(nonvrf_job if NONVRF_PILOT else policy_preflight_job if POLICY_PREFLIGHT else job)
        need(result,'POLICY_PREFLIGHT_REVIEW' if POLICY_PREFLIGHT else 'PILOT_REVIEW')
        print(result_marker(),flush=True);return
    need(os.geteuid()==0,'ROOT_REQUIRED')
    with profile_lock():
        check_profile_journals()
        launch()

def launch():
    from source_wgcf_packet_lab81 import safe_profile,resolve4,PROFILE
    from source_failover_probe81 import v7,route_ok
    cfg=safe_profile();endpoint=resolve4(cfg['Peer']['Endpoint'].rsplit(':',1)[0].strip('[]'))
    target=[r for r in v7() if r[1:4]==(NAME,PEER,'g-auto-v7') and r[4] is not None and r[4]<180]
    need(len(target)==1 and route_ok(7,PEER,'g-auto-v7'),'TARGET_NOT_READY')
    profile_pub=pub(cfg['Interface']['PrivateKey'])
    active=subprocess.check_output(['wg','show','all','public-key'],text=True,timeout=5)
    need(profile_pub not in active.split(),'PROFILE_ALREADY_ACTIVE_ON_VPS')
    with tempfile.TemporaryDirectory(prefix='genius-warp-router-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for f in HERE.glob('*.py'):
            shutil.copyfile(f,stage/f.name);(stage/f.name).chmod(0o644)
        (stage/'warp-endpoint').write_text(endpoint+'\n');(stage/'warp-endpoint').chmod(0o644)
        args=['systemd-run','--quiet','--wait','--pipe','--collect',
          '--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes',
          '--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes',
          '--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18',
          '--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key',
          '--property=LoadCredential=warp-profile:'+str(PROFILE),
          '--property=RuntimeMaxSec=1200s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--worker']
        if COMPARE:args.append('--compare-oasis')
        if POLICY_PREFLIGHT:args.append('--opss-policy-preflight')
        if NONVRF_PILOT:args.append('--opss-nonvrf-pilot')
        # Stream sanitized status as the lock wait proceeds instead of
        # hiding progress for several minutes. Systemd enforces runtime.
        passed=False
        expected=result_marker()
        with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1) as p:
            for l in p.stdout:
                l=l.rstrip('\r\n')
                if l.startswith(('R81_WARP_ROUTER_','R81_EXACT_CLEANUP_API_CONNECTED=','RESULT=')):
                    print(l,flush=True)
                if l==expected:passed=True
            need(p.wait(timeout=15)==0 and passed,'DIRECT_PILOT_REVIEW')

if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except Exception as e:
        emit('REVIEW',code(e));sys.exit(1)
    finally:
        if '--worker' not in sys.argv:print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; VPN_SERVICE_RESTARTS=0; NEW_WARP_REGISTRATIONS=0; PRIVATE_KEYS_PRINTED=NO',flush=True)
