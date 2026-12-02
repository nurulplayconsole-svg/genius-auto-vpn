"""OPSS exact /32 TCP443 renewable overlay, using existing registered identity.
No new static router objects; only exact sealed mark/guard toggles and an
expiring list entry. While enabled, the exact selected TCP443 path may be
blocked if WARP is unavailable. All other policies and peers stay unchanged.
No assertion of customer TLS egress or general DDoS protection.
"""
import copy,ipaddress as ip,json,os,re,stat,time
from pathlib import Path
import ddos_controller_overlay81 as inert
import source_ddos_lan_pilot81 as l
from source_ddos_lan_pilot81 import c,p,s,pre,policy,stage,Journal,need,code,OID
import failover_runtime81 as fo
import port_config81

PEER=inert.PEER
REQUEST=Path(__file__).resolve().with_name('activation-request.json')
TTL=900
RENEW_BELOW=650
MARK='PEER_SYNC_PASS R81_DDOS_ACTIVE'
STATES={'NEW','ARMING','ACTIVE','HOLD','PAUSED','REVIEW'}

def emit(k,v):
    print('PEER_SYNC_PASS R81_DDOS_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def review(reason):
    print('PEER_SYNC_REVIEW=R81_DDOS_'+reason,flush=True)


PILOT_TARGET='104.26.12.205'
CONTINUOUS_REQUEST=REQUEST.with_name('continuous-activation.json')
def activation(req):
    if req.get('enabled') is not False:return None
    try:
        with os.fdopen(os.open(CONTINUOUS_REQUEST,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            st=os.fstat(f.fileno())
            if not (stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=4096):return None
            raw=f.read(4097)
        if len(raw)>4096:return None
        d=json.loads(raw)
        if not isinstance(d,dict) or set(d)!={'schema','peer','target','digest','nonce','created'}:return None
        if d['schema']!=1 or d['peer']!=PEER or d['target']!=PILOT_TARGET or d['digest']!=req['digest']:return None
        if not re.fullmatch('[0-9a-f]{32}',d['nonce']) or type(d['created']) is not int or not 0<d['created']<=time.time()+2:return None
        return d
    except (OSError,ValueError,KeyError,TypeError,AttributeError):return None

def request():
    try:fd=os.open(REQUEST,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:return None
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=4096,'REQUEST_FILE')
        d=json.load(f)
    need(set(d)=={'schema','peer','digest','enabled'} and d['schema']==1 and d['peer']==PEER and type(d['enabled']) is bool,'REQUEST_SHAPE')
    a=activation(d)
    return dict(d,enabled=a is not None,continuous=a)

ISP_FAILOVER_AUTH=REQUEST.with_name('opss-isp-failover-v1.json')

def isp_failover(req=None):
    """Only the sealed OPSS profile, after explicit owner acceptance."""
    try:
        with os.fdopen(os.open(ISP_FAILOVER_AUTH,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            st=os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=4096,'ISP_FAILOVER_AUTH_FILE')
            raw=f.read(4097)
        need(len(raw)<=4096,'ISP_FAILOVER_AUTH_SIZE')
        q=json.loads(raw)
        req=request() if req is None else req
        a=(req or {}).get('continuous') or {}
        return bool(req and req.get('enabled') is True and req.get('peer')==PEER and
            set(q)=={'schema','peer','digest','legacy_nonce','created','mode'} and
            q['schema']==1 and q['peer']==PEER and q['digest']==req['digest'] and
            q['legacy_nonce']==a['nonce'] and q['mode']=='ISP_FALLBACK' and
            type(q['created']) is int and 0<q['created']<=time.time()+2)
    except (OSError,ValueError,KeyError,TypeError,AttributeError):return False

def guard_spec(j):
    # Separate object, not an edit of the previous 16. Independent of the
    # expiring list, so neither controller death nor WAN fallback can leak
    # the fixed IPv4/TCP443 selector while this guard is enabled.
    a=next(a for a in j['items'] if a['label']=='guard')
    f=dict(a['match']);f.pop('dst-address-list')
    f['comment']=j['tag']+'-failclosed'
    return {'label':'failclosed','path':c.FILTER,'match':f,'id':None,'attempted':False}

def load(store,base):
    if not base or base.get('ip')!=PEER:return None,None,None
    req=request()
    if req is None:return None,None,None
    seal=inert.sealed_read()
    journal=Journal(store.d/'r81-warp-router-pilot.json')
    j=journal.load()
    need(j and j.get('production_prepared') is True and j.get('route_mode')==l.MODE,'ACTIVATION_JOURNAL')
    binding=base['binding']+':'+base['generation']
    l.validate(j,binding)
    need(j['args'][-1]==PILOT_TARGET,'TARGET_DRIFT')
    need(seal['binding']==binding and req['digest']==seal['digest']==inert.digest(j),'ACTIVATION_SEAL')
    need(len(j['items'])==16 and all(a['id'] and a['attempted'] for a in j['items']) and len({(a['path'],a['id']) for a in j['items']})==16,'ACTIVATION_IDS')
    state=j.get('production_live')
    if state is not None:
        need(isinstance(state,dict) and state.get('phase') in STATES and type(state.get('health_probe',False)) is bool,'ACTIVATION_STATE')
        a=state.get('guard')
        if a is not None:
            g=guard_spec(j)
            need(all(a.get(k)==g[k] for k in ('label','path','match')) and type(a.get('attempted')) is bool and (a.get('id') is None or OID.fullmatch(a['id'])),'ACTIVATION_GUARD')
            need(a.get('id') is None or all((x['path'],x['id'])!=(a['path'],a['id']) for x in j['items']),'GUARD_ID_COLLISION')
    return j,journal,req

def query(path,fields,q=()):return [path+'print','=.proplist='+fields,*q]
def read_key(w):
    # Property ordering may differ between in-memory and sorted durable
    # journal keys. Exact menu, property set and query terms still required.
    if len(w)<2 or not w[1].startswith('=.proplist='):return tuple(w)
    return (w[0],'=.proplist='+','.join(sorted(set(w[1][11:].split(',')))),*w[2:])


def read_commands(j,b):
    # Exact RouterOS print commands used by the existing proven helpers.
    # Explicitly no private-key, password, unrestricted print or write.
    commands=set()
    def collect(path,fields,q=()):
        commands.add(read_key(query(path,fields,q)));return []
    by={a['label']:a for a in j['items']};g=(j.get('production_live') or {}).get('guard') or guard_spec(j)
    for a in j['items']+[g]:s.row(collect,a)
    w=by['warp']['match']['name'];t=by['table']['match']['name'];target=j['args'][-1]
    for fields in ('name,comment,type,disabled','name,type,disabled,running'):
        p.rows(collect,'/interface/',fields,['?name='+w])
    p.rows(collect,c.WG,'name,public-key',['?name='+w])
    l.lease_rows(collect,j)
    for m in c.MENUS:c.rules(collect,m)
    for path,fields in (
        (p.VRF,p.FIELDS[p.VRF]),(c.ROUTE,'dst-address,routing-table,active,disabled,immediate-gw,gateway'),
        (c.ROUTE,'dst-address,routing-table,active,disabled,gateway,immediate-gw'),
        ('/interface/','name,type,disabled,running'),('/interface/list/member/','list,interface,disabled'),
        (c.MANGLE,'chain,action,disabled'),('/routing/rule/','disabled,dynamic'),
        (c.ADDR,'address,network,interface,actual-interface,disabled,invalid'),
        (c.ADDR,'address,interface,actual-interface,vrf,disabled,invalid,dynamic'),
        (c.PEERS,'interface,disabled'),(c.ADDR,'interface,disabled'),
        (c.ROUTE,'gateway,immediate-gw,routing-table,disabled,active'),
        ('/interface/bridge/port/','interface'),('/ip/hotspot/','interface'),('/routing/rule/','interface'),
        ('/interface/list/member/','interface,list,dynamic'),(l.AL,'list,address,disabled,dynamic,invalid')):
        p.rows(collect,path,fields)
    p.rows(collect,c.MANGLE,policy.RULE_FIELDS,['=all='])
    for menu in (c.ROUTE,'/routing/route/'):p.rows(collect,menu,p.ROUTE_DIAG,['?routing-table='+t])
    for v in (target,target+':443'):
        p.rows(collect,'/ip/firewall/connection/','protocol,dst-address,dst-port',['?protocol=tcp','?dst-address='+v])
    for a in (b.get('port81') or {}).get('objects',[]):
        if a.get('kind')=='MANGLE' and a.get('fields',{}).get('action')=='mark-connection':
            try:stage.anchor_read(collect,{'kind':'MANGLE','fields':a['fields'],'id':a['row']['.id']})
            except (ValueError,KeyError):pass
    for a in (by['mark'],by['guard'],by['nat'],by['return-counter']):
        p.rows(collect,a['path'],'comment,packets',['=stats=','?comment='+a['match']['comment']])
    need(not any('private-key' in str(w) or 'password' in str(w) for w in commands),'SECRET_QUERY')
    return commands

def add_guard_words(j,a):
    # The first owned forward entry of the previously proven block.
    first=next(x for x in reversed(j['items']) if x['path']==c.FILTER and x['match'].get('chain')=='forward')
    f=dict(a['match'],disabled='yes',**{'place-before':first['id']})
    return p.cmd(c.FILTER,'add',f)

def lease_add_words(j):
    need(j['args'][-1]==PILOT_TARGET,'TARGET_DRIFT')
    tag=j['tag']+'-lease'
    return p.cmd(l.AL,'add',{'list':tag,'comment':tag,'address':j['args'][-1]+'/32','timeout':str(TTL)+'s'})

def lease_permit(j,st,req,w):
    a=req.get('continuous')
    return bool(a and st.get('activation_nonce')==a['nonce'] and j['args'][-1]==PILOT_TARGET and w==lease_add_words(j))

# WireGuard rekeys around 120s; retain a 30s margin to 180s reject.
# Only the bounded OPSS overlay uses this validation window.
WARP_FRESH_SECONDS=150
def fresh_warp_peer(row,endpoint,port):
    age=p.age_seconds(row.get('last-handshake')) if row else None
    return bool(row and age is not None and 0<=age<=WARP_FRESH_SECONDS and
        row.get('current-endpoint-address')==endpoint and
        row.get('current-endpoint-port')==str(port) and
        row.get('disabled') in (None,'false','no'))

def query_review(exc):
    menu=getattr(exc,'command','')
    kind=getattr(exc,'kind','')
    if not isinstance(menu,str) or not re.fullmatch(r'/[a-z0-9/-]{1,96}',menu):
        menu='UNKNOWN'
    if kind not in ('ITEM_ABSENT','PERMISSION','ARGUMENT','BUSY','OTHER'):
        kind='UNKNOWN'
    print('PEER_SYNC_REVIEW=R81_DDOS_QUERY_TRAP '+json.dumps({'peer':PEER,'menu':menu,'kind':kind},sort_keys=True),flush=True)

def warp_route_proof(reader,j,main):
    by={a['label']:a for a in j['items']};w=by['warp']['match']['name'];t=by['table']['match']['name']
    for a in j['items']:l.checked(reader,a,None if a['path']==c.TABLE else False)
    iface=p.exact_projection(reader,'/interface/','name,type,disabled,running','name',w)
    need(iface and iface.get('.id')==by['warp']['id'] and iface.get('type')=='wg' and p.switch_set(iface,'running') and not p.switch_set(iface,'disabled'),'WARP_INTERFACE_NOT_RUNNING')
    # Both routes must exist; only the primary must be active now. The
    # enabled higher-distance blackhole is a fallback in this owned table.
    for menu in (c.ROUTE,'/routing/route/'):
        rs=p.rows(reader,menu,p.ROUTE_DIAG,['?routing-table='+t])
        need(len(rs)==2 and all(r.get('routing-table')==t and r.get('dst-address')==j['args'][-1]+'/32' for r in rs),'TABLE_ROUTE_EXCLUSIVITY')
        r=l.exact.one(rs,'comment',by['route']['match']['comment']);b=l.exact.one(rs,'comment',by['blackhole']['match']['comment'])
        need(r and b and r.get('gateway') in (w,w+'@main') and r.get('immediate-gw')==w and p.switch_set(r,'active') and not any(p.switch_set(r,k) for k in ('disabled','inactive','invalid','unreachable','ecmp')),'WARP_ROUTE_NOT_ACTIVE')
        need(p.switch_set(b,'blackhole') and b.get('distance')=='254' and not p.switch_set(b,'disabled'),'BLACKHOLE_NOT_ENABLED')
    need(l.route_paths(reader,j['args'][3],j['args'][-1])==main,'MAIN_PATH_DRIFT')
    peer=l.checked(reader,by['peer'],False)
    need(fresh_warp_peer(peer,j['args'][3],j['args'][4]),'WARP_HANDSHAKE')
    return peer

def probe_words(j):
    # Bounded router-originated packets, only through the already-proved
    # private table and exact profile source. No LAN admission is granted.
    src=ip.IPv4Interface(j['args'][2]).ip
    table=next(a['match']['name'] for a in j['items'] if a['label']=='table')
    target=ip.IPv4Address(j['args'][-1])
    need(target.is_global,'PROBE_TARGET')
    return ['/ping','=address='+str(target),'=src-address='+str(src),
            '=routing-table='+table,'=count=2','=interval=1s']

def permit(store,base,w):
    if not base or base.get('ip')!=PEER or not w:return False
    try:
        j,_,req=load(store,base)
        if j is None:return inert.is_read(store,base,w)
        if w[0].endswith('/print'):
            if read_key(w) in read_commands(j,base):return True
            # Exact VRF identity query only; never a private-key fallback.
            return len(w)==3 and w[:2]==[p.VRF+'print','=.proplist=.id,name'] and w[2].startswith('?.id=') and bool(OID.fullmatch(w[2][5:]))
        st=j.get('production_live') or {};g=st.get('guard')
        by={a['label']:a for a in j['items']}
        if g:by[g['label']]=g
        if w[0]=='/ping':return False # no active probe, passive authenticated rekey
        toggle=j.get('toggle')
        if toggle:
            a=by.get(toggle.get('label'));disabled=toggle.get('disabled')
            if a and a.get('attempted') and a.get('id') and a['path']!=c.TABLE and type(disabled) is bool:
                if (disabled or (a['label'] in ('mark','failclosed') and req['enabled'] and independent_ready(base) and st.get('phase') in ('ACTIVE','HOLD','PAUSED'))) and w==p.cmd(a['path'],'set',{'.id':a['id'],'disabled':'yes' if disabled else 'no'}):return True
        pending=st.get('pending')
        if pending=='ADD_GUARD':return False # no new permanent guards or objects
        if pending=='LEASE_ADD' and req['enabled'] and independent_ready(base) and st.get('phase') in ('ACTIVE','HOLD') and g and g.get('attempted') and g.get('id') and st.get('main') and st.get('fence_verified') is True and j['lease_attempted'] and j['lease_id'] is None:return lease_permit(j,st,req,w)
        if pending=='LEASE_REMOVE' and j['lease_attempted'] and j['lease_id']:return w==p.cmd(l.AL,'remove',{'.id':j['lease_id']})
        return False
    except (ValueError,OSError,KeyError,TypeError,StopIteration):return False

def overlaps(desired,j):
    target=ip.IPv4Address(j['args'][-1])
    return any(target in ip.IPv4Network(n) for n in desired)

def independent_ready(b):
    # No strict scheduler dependency. Refuse even a malformed/reintroduced
    # strict marker, and require the current owned, complete base journals.
    try:
        fo.MARKER.lstat()
        return False
    except FileNotFoundError:
        pass
    except OSError:
        return False
    if not isinstance(b,dict):return False
    pt=b.get('port81') or {}
    return bool(b.get('ip')==PEER and b.get('state')=='OWNED' and
                b.get('pending') is None and not b.get('failover81') and
                (b.get('quarantine') or {}).get('phase')!='ISOLATING' and
                b.get('objects') and isinstance(pt,dict) and
                pt.get('phase')=='ACTIVE' and pt.get('pending') is None and
                pt.get('expanded') is True and pt.get('objects'))

def active_order(reader,b,j,extra=None,staged=False,early_only=False):
    # No previously owned strict block is exempted from active order.
    need(independent_ready(b),'INDEPENDENT_BASE_NOT_READY')
    by={a['label']:a for a in j['items']}
    l.private_chain_proof(reader,j,False)
    source=not staged and l.sole_source(reader,by)
    # In ISP fallback mode the unleased global drop is deliberately disabled.
    if extra and isp_failover():l.checked(reader,extra,True);extra=None
    items=j['items']+([extra] if extra else [])
    for menu,chain,owned in c.fence_groups(items):
        if early_only and (menu==c.NAT or (menu==c.MANGLE and chain=='prerouting')):continue
        for a in owned:l.checked(reader,a,False)
        rs=c.rules(reader,menu);live=[]
        for r in rs:
            if r.get('chain')!=chain or p.switch_set(r,'disabled'):continue
            if l.dynamic_safe(rs,r,chain,by,source) or (staged and chain=='srcnat' and l.dynamic_safe(rs,r,chain,by,True)):continue
            live.append(r)
        need(c.order_good(live,owned),'ACTIVE_ORDER_'+chain.upper())
        need(all(l.invalid_form(r) in ('ABSENT','FALSE') and not p.switch_set(r,'dynamic') for r in live[:len(owned)]),'ACTIVE_ORDER_INVALID_'+chain.upper())

def candidate(reader,b,j,desired):
    need(independent_ready(b),'INDEPENDENT_BASE_NOT_READY')
    need(not overlaps(desired,j) and 443 not in port_config81.current_ports(),'GENIUS_POLICY_OVERLAP')
    need(l.resolve4(c.HOST)==j['args'][-1],'CANDIDATE_DNS_DRIFT')
    pi=stage.prefix_items(7,b);po=stage.port_items(b)['objects']
    target=ip.IPv4Address(j['args'][-1]);endpoint=j['args'][3];dev,src=j['args'][-3:-1]
    need(not any(target in n for n in pre.net4([a['fields']['dst-address'] for a in pi if a['kind']=='ROUTE' and a['fields']['dst-address']!='0.0.0.0/0'])),'GENIUS_POLICY_DRIFT')
    _,wan=p.topology(reader,endpoint);scopes=pre.owned_scopes(b,reader)
    need(set(scopes)=={(dev,ip.IPv4Network(src))} and not pre.live_scope_summary(scopes,reader,wan)['source_network_blockers'],'SCOPE_DRIFT')
    lists={}
    for r in p.rows(reader,l.AL,'list,address,disabled,dynamic,invalid'):
        if not p.switch_set(r,'disabled'):lists.setdefault(r.get('list'),[]).append(r)
    owned={a['id'] for a in pi if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting'}
    owned.update(a['row']['.id'] for a in po if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting')
    ours={a['id'] for a in j['items'] if a['path']==c.MANGLE}
    foreign=[r for r in p.rows(reader,c.MANGLE,policy.RULE_FIELDS,['=all=']) if r.get('.id') not in ours]
    reports=policy.analyze(foreign,owned,scopes,[(c.HOST,'tcp',443,ip.IPv4Network(str(target)+'/32'),False)],lists)
    need(reports and all(r['possible_overlap']==0 for r in reports),'FOREIGN_MANGLE_DRIFT')
    need(not any(r.get('action')=='fasttrack-connection' and not p.switch_set(r,'disabled') for r in c.rules(reader,c.FILTER)),'FASTTRACK_DRIFT')
    need(not any(not p.switch_set(r,'disabled') for r in c.rules(reader,c.RAW)),'RAW_DRIFT')

class Overlay:
    def __init__(self,store,base,call,desired,port_enabled,guard=lambda:None):
        self.store,self.base=store,base
        def guarded(w):
            guard()
            try:return call(w)
            except fo.QueryTrap as exc:
                query_review(exc)
                raise
        self.call=guarded
        self.desired,self.port_enabled=tuple(desired),port_enabled
        self.j,self.journal,self.req=load(store,base)
        self.fallback=None;self.rows={};self.suspended=False
        if self.j is None:
            self.fallback=inert.Overlay(store,base,call);return
        self.by={a['label']:a for a in self.j['items']}
        self.st=self.j.get('production_live')
        if self.st is None:
            need(not self.j['lease_attempted'] and not self.j['admitted'] and self.j['lease_id'] is None,'ACTIVATION_INITIAL_LEASE')
            self.st={'phase':'NEW','guard':None,'pending':None}
            self.j['production_live']=self.st;self.save()
        if self.st.pop('health_probe',False):self.save() # interrupted read-only probe is never replayed
        self.recover_pending()
        conflict=not self.req['enabled'] or not self.desired or not self.port_enabled or overlaps(self.desired,self.j) or 443 in port_config81.current_ports()
        if conflict:
            self.suspend();self.suspended=True
        elif not independent_ready(self.base):
            if self.st['phase'] not in ('NEW','PAUSED'):self.suspend()
            self.suspended=True
        elif self.st['phase'] in ('ARMING','REVIEW'):
            # Interrupted initial arm is not guessed or replayed. Revoke
            # exact lease, disable selection, preserve fences and journal.
            self.hold();self.suspended=True
        elif self.st['phase'] in ('ACTIVE','HOLD','PAUSED'):
            # Any active lease must have an exact active independent fence.
            rs=l.lease_rows(self.reader,self.j)
            if rs:
                need(self.j['lease_attempted'] and self.j['lease_id'] and l.lease_identity(self.j,rs[0],TTL),'ACTIVE_LEASE_UNKNOWN')
                try:
                    g=self.st.get('guard');need(g and g['id'],'ACTIVE_GUARD_MISSING')
                    if isp_failover(self.req):self.toggle(g,True)
                    l.checked(self.reader,g,isp_failover(self.req))
                except (ValueError,OSError):
                    self.hold();raise
        else:
            l.no_admission(self.reader,self.j)
        self.snapshot()

    def reader(self,path,fields,q=()):return self.call(query(path,fields,q))
    def save(self):self.journal.save(self.j)
    def snapshot(self):
        self.rows={}
        for a in self.j['items']:
            k=inert.KINDS.get(a['path'])
            if k is None:continue
            r=l.checked(self.reader,a)
            need(a['id']==r['.id'] and not p.switch_set(r,'dynamic'),'OVERLAY_ID')
            if c.disabled_flag(r)[0]:
                need(k!='ROUTE' or not p.switch_set(r,'active'),'OVERLAY_DISABLED_ROUTE_ACTIVE')
            else:
                # Only exact shape, not health, is projected; on a failure
                # the admission gate will withdraw and keep its drop fence.
                need(l.invalid_form(r) in ('ABSENT','FALSE','PRESENT_FLAG','TRUE'),'OVERLAY_UNKNOWN_STATE')
            self.rows.setdefault(k,{})[a['id']]=r

    def project(self,k,rows):
        if self.fallback:return self.fallback.project(k,rows)
        expected=self.rows.get(k,{})
        if not expected:return rows
        actual={r.get('.id'):r for r in rows if r.get('.id') in expected}
        need(set(actual)==set(expected) and sum(r.get('.id') in expected for r in rows)==len(expected),'OVERLAY_PROJECTION_MISSING')
        for i,r in actual.items():
            q=expected[i]
            need(c.disabled_flag(r)[0] is c.disabled_flag(q)[0] and not p.switch_set(r,'dynamic'),'OVERLAY_PROJECTION_STATE')
            for field,val in r.items():
                if field in ('packets','bytes','active','invalid','immediate-gw','inactive','scope','target-scope','connect'):continue
                if field in q:need(q[field]==val,'OVERLAY_PROJECTION_DRIFT')
        return [r for r in rows if r.get('.id') not in expected]

    def toggle(self,a,disabled,settle=False):
        if a['label']!='failclosed':
            l.toggle(self.j,self.journal,self.reader,self.call,a,disabled,settle=settle);return
        r=l.checked(self.reader,a);need(a['id']==r['.id'],'GUARD_ID')
        if c.disabled_flag(r)[0] is not disabled:
            self.j['toggle']={'label':'failclosed','disabled':disabled};self.save()
            self.call(p.cmd(c.FILTER,'set',{'.id':a['id'],'disabled':'yes' if disabled else 'no'}))
        l.checked(self.reader,a,disabled);self.j.pop('toggle',None);self.save()

    def recover_pending(self):
        g=self.st.get('guard');pending=self.st.get('pending')
        if pending=='ADD_GUARD':
            need(g and g['attempted'] and g['id'] is None,'PENDING_GUARD')
            r=s.row(self.reader,g)
            if r:
                need(l.identity(g,r) and c.disabled_flag(r)[0] is True,'PENDING_GUARD_DRIFT');g['id']=r['.id']
            else:g['attempted']=False
            self.st['pending']=None;self.save()
        elif pending in ('LEASE_ADD','LEASE_REMOVE'):
            rs=l.lease_rows(self.reader,self.j)
            if rs:
                need(self.j['lease_attempted'] and (l.lease_identity(self.j,rs[0],TTL) or (pending=='LEASE_REMOVE' and self.j['lease_id'] and l.lease_fields_identity(self.j,rs[0]))),'PENDING_LEASE_DRIFT')
                self.j['lease_id']=rs[0]['.id']
            else:self.j.update(lease_attempted=False,lease_id=None,admitted=False)
            self.st['pending']=None;self.save()
        else:need(pending is None,'PENDING_UNKNOWN')
        q=self.j.get('toggle')
        if q:
            a=self.by.get(q.get('label')) if q.get('label')!='failclosed' else g
            need(a and a['id'] and type(q.get('disabled')) is bool,'PENDING_TOGGLE')
            l.checked(self.reader,a);self.j.pop('toggle');self.save()

    def revoke(self):
        rs=l.lease_rows(self.reader,self.j)
        if rs:
            need(self.j['lease_attempted'] and l.lease_fields_identity(self.j,rs[0]) and (self.j['lease_id'] or l.lease_identity(self.j,rs[0],TTL)),'LEASE_IDENTITY')
            self.j['lease_id']=rs[0]['.id'];self.st['pending']='LEASE_REMOVE';self.save()
            self.call(p.cmd(l.AL,'remove',{'.id':self.j['lease_id']}))
        need(not l.lease_rows(self.reader,self.j),'LEASE_REMAINING')
        self.j.update(lease_attempted=False,lease_id=None,admitted=False)
        self.st['pending']=None;self.save()

    def grant(self):
        need(independent_ready(self.base),'INDEPENDENT_BASE_NOT_READY')
        g=self.st.get('guard')
        need(g and g.get('id') and g.get('attempted') and self.st.get('main'),'GRANT_GUARD_REQUIRED')
        current=request();a=(current or {}).get('continuous')
        need(current and current['enabled'] and a and a==self.req.get('continuous') and current['digest']==self.req['digest'] and not overlaps(self.desired,self.j),'GRANT_REQUEST_CHANGED')
        l.checked(self.reader,g,isp_failover(self.req))
        l.checked(self.reader,self.by['guard'],False)
        l.checked(self.reader,self.by['mark'],False)
        l.no_admission(self.reader,self.j)
        if not self.st.get('ever_admitted'):l.no_existing_candidate(self.reader,self.j)
        self.handshake_readback('GRANT')
        self.st.update(fence_verified=True,activation_nonce=a['nonce'])
        self.j.update(lease_attempted=True,lease_id=None,admitted=False)
        self.st['pending']='LEASE_ADD';self.save()
        self.call(lease_add_words(self.j))
        rs=l.lease_rows(self.reader,self.j)
        need(len(rs)==1 and l.lease_identity(self.j,rs[0],TTL),'LEASE_DYNAMIC_TIMEOUT_UNPROVEN')
        self.j.update(lease_id=rs[0]['.id'],admitted=True)
        self.st['pending']=None;self.st['phase']='ACTIVE';self.st['ever_admitted']=True;self.st['fence_verified']=False;self.save()

    def hold(self):
        if isp_failover(self.req) or not self.st.get('ever_admitted'):
            self.suspend();return
        # Retain only the existing exact fence after a previously proven
        # admission; no ordinary-WAN fallback for this selected tuple.
        self.st['fence_verified']=False;self.save()
        self.toggle(self.by['mark'],True)
        self.revoke()
        g=self.st.get('guard')
        if g and g.get('id') and self.st.get('main'):
            l.checked(self.reader,g,False)
            self.st['phase']='HOLD';self.save()
        else:
            self.suspend()

    def suspend(self):
        # Before changing a conflicting GENIUS policy or pausing, the
        # overlay must stop admission AND remove its target bypass block.
        self.st['fence_verified']=False;self.save()
        g=self.st.get('guard')
        if isp_failover(self.req) and g and g.get('id'):self.toggle(g,True)
        self.toggle(self.by['mark'],True)
        self.revoke()
        if g and g.get('id'):self.toggle(g,True)
        self.st['ever_admitted']=False
        self.st['phase']='PAUSED' if g and g.get('id') else ('NEW' if self.st.get('phase')=='NEW' else 'REVIEW')
        self.save()
        emit('SUSPENDED',{'peer':PEER,'admission':False,'genius_priority':True})

    def handshake_readback(self,stage):
        row=l.checked(self.reader,self.by['peer'],False)
        age=p.age_seconds(row.get('last-handshake'))
        fresh=fresh_warp_peer(row,self.j['args'][3],self.j['args'][4])
        data={'peer':PEER,'stage':stage,'age_seconds':age,'maximum_age_seconds':WARP_FRESH_SECONDS,
              'endpoint_address_matches':row.get('current-endpoint-address')==self.j['args'][3],
              'endpoint_port_matches':row.get('current-endpoint-port')==str(self.j['args'][4]),
              'customer_tls_egress_proven':False}
        if not fresh:
            print('PEER_SYNC_REVIEW=R81_DDOS_HANDSHAKE_STALE '+json.dumps(data,sort_keys=True),flush=True)
            raise ValueError('WARP_HANDSHAKE')
        emit('HANDSHAKE_VALID',data)
        return row

    def renew_route_proof(self):
        # Same complete route/identity/fence checks as prior route_proof.
        # Passive authenticated rekey: no RouterOS /ping and no new writes.
        try:
            return warp_route_proof(self.reader,self.j,self.st['main'])
        except ValueError as exc:
            if str(exc)=='WARP_HANDSHAKE':
                print('PEER_SYNC_REVIEW=R81_DDOS_HANDSHAKE_STALE_ROUTE_PROOF',flush=True)
            raise

    def renew(self):
        j=self.j;g=self.st.get('guard');a=self.req.get('continuous')
        need(g and g.get('id') and self.st.get('main') and a,'RENEW_GUARD')
        candidate(self.reader,self.base,j,self.desired)
        if self.st['phase'] in ('PAUSED','HOLD'):
            l.no_admission(self.reader,j)
            if not self.st.get('ever_admitted'):l.no_existing_candidate(self.reader,j)
            self.toggle(g,isp_failover(self.req))
            self.toggle(self.by['mark'],False,True)
            self.st['phase']='HOLD';self.save()
        if isp_failover(self.req):self.toggle(g,True)
        active_order(self.reader,self.base,j,g)
        self.renew_route_proof()
        candidate(self.reader,self.base,j,self.desired)
        rs=l.lease_rows(self.reader,j)
        if rs:
            need(self.st.get('activation_nonce')==a['nonce'] and j['lease_attempted'] and j['lease_id'] and l.lease_identity(j,rs[0],TTL),'RENEW_LEASE_IDENTITY')
            if p.age_seconds(rs[0]['timeout'])>RENEW_BELOW:
                j['admitted']=True;self.st['phase']='ACTIVE';self.save();return
        self.revoke();self.grant()

    def result(self,base=None,port_ready=False):
        if self.fallback:self.fallback.result();return
        if base is not None:self.base=base
        if self.suspended:
            if (not self.req['enabled'] and self.st['phase']=='PAUSED' and
                port_ready is True and independent_ready(self.base) and
                not self.j.get('admitted') and not self.j.get('lease_id')):
                emit('INDEPENDENT_PAUSED',{'peer':PEER,'port_ready':True,
                     'strict_dependency':False,'admission':False})
            return
        if port_ready is not True or not independent_ready(self.base):
            if self.st['phase'] in ('ACTIVE','HOLD','ARMING'):
                try:self.suspend()
                except Exception as cleanup:review('ACTIVATION_HOLD_REVIEW_'+code(cleanup))
            return
        try:
            current=request()
            need(current and current['enabled'] and current['digest']==self.req['digest'],'ACTIVATION_REVOKED')
            need(self.st['phase'] in ('ACTIVE','HOLD','PAUSED'),'PREPARED_ONLY')
            self.renew()
            self.handshake_readback('FINAL')
            checked_at=time.time()
            rs=l.lease_rows(self.reader,self.j)
            need(len(rs)==1 and self.j['lease_id'] and l.lease_identity(self.j,rs[0],TTL),'FINAL_LEASE')
            emit('ACTIVE',{'peer':PEER,'admission':True,'ttl_seconds':p.age_seconds(rs[0]['timeout']),
                'fail_closed':not isp_failover(self.req),'isp_fallback':isp_failover(self.req),'continuous_lease':True,'activation_nonce':self.req['continuous']['nonce'],'readback_epoch':checked_at,'scope':'one IPv4 /32 TCP443','routing_controller_synced':True,'customer_tls_egress_proven':False})
        except Exception as exc:
            review('ACTIVATION_REVIEW_'+code(exc))
            try:
                self.recover_pending()
                self.suspend()
            except Exception as cleanup:
                review('ACTIVATION_HOLD_REVIEW_'+code(cleanup))
