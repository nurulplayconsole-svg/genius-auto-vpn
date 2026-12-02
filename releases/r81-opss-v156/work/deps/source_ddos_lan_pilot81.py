#!/usr/bin/env python3
"""One bounded OPSS actual LAN IPv4 TCP443 WARP pilot.

No permanent enrollment. Only a fresh numeric /32 candidate, never global
port 443, no UDP/IPv6 changes. A router-local expiring destination list is
the admission switch. Keep all fences/routes until admission is withdrawn.
A journal survives transport loss; never delete foreign rules/connections.
"""
import configparser, ipaddress as ip, json, os, secrets, select, shutil, subprocess, sys, tempfile, time
from pathlib import Path
import source_ddos_production_stage81 as s
from source_ddos_production_stage81 import c, p, policy, pre, exact, need, stage, code, OID, Journal, FEED, PROFILE
from source_wgcf_packet_lab81 import safe_profile, resolve4
from source_failover_probe81 import v7, route_ok
import port_config81
HERE=Path(__file__).resolve().parent
LEGACY_MODE='BOUNDED_LAN_WARP_PILOT'
MODE='BOUNDED_LAN_WARP_PILOT_V2'
MARKER='RESULT=R81_OPSS_BOUNDED_LAN_WARP_PILOT_COMPLETE'
RECOVERY_MARKER='RESULT=R81_OPSS_LAN_WARP_EXACT_RECOVERY_PASS'
AL=policy.AL
TTL=60
RETURN_GROUP=('return-drop','return-counter','return-jump')
SETTLE_SAMPLES=6

def emit(k,d):print('R81_DDOS_LAN_PILOT_'+k+'='+json.dumps(d,sort_keys=True),flush=True)

def legacy_plan(tag,*args):
    items=s.plan(tag,*args);w=tag+'w';dev,src,target=args[-3:]
    for a in items:
        if a['label'] in ('guard','mark','nat'):
            a['match']['dst-address-list']=tag+'-lease'
    def add(label,**f):
        items.append(dict(label=label,path=c.FILTER,match=dict(f,comment=tag+'-'+label,chain='forward'),id=None,attempted=False))
    # No accepting rules. Only allow the existing policy to decide whether
    # an authenticated client may forward. Prevent unsolicited WARP traffic
    # and unleased traffic from using the temporary tunnel.
    items.append(dict(label='output-fence',path=c.FILTER,match={'comment':tag+'-output-fence','chain':'output','action':'drop','src-address':args[2],'out-interface':'!'+w},id=None,attempted=False))
    add('mark-egress-guard',action='drop',**{'routing-mark':tag+'t','out-interface':'!'+w})
    add('drop-warp-new',action='drop',**{'in-interface':w,'connection-state':'invalid,new,untracked,related'})
    add('drop-warp-other-lan',action='drop',**{'in-interface':w,'out-interface':'!'+dev})
    add('drop-warp-other-net',action='drop',**{'in-interface':w,'dst-address':'!'+src})
    add('drop-warp-unleased',action='drop',**{'out-interface':w,'dst-address-list':'!'+tag+'-lease'})
    # Return telemetry only; never accept/bypass customer firewall.
    add('return-counter',action='passthrough',**{'in-interface':w,'out-interface':dev,'src-address':target+'/32','dst-address':src,'protocol':'tcp','src-port':'443','connection-state':'established'})
    return items

def plan(tag,*args):
    # A private chain positively identifies permitted replies, then drops
    # everything else. No multi-state negation, accept, or broad bypass.
    # RETURN resumes the customer's existing forward chain.
    items=[a for a in legacy_plan(tag,*args) if a['label'] not in
           ('drop-warp-new','drop-warp-other-lan','drop-warp-other-net','return-counter')]
    w=tag+'w';dev,src,target=args[-3:];chain=tag+'r'
    def add(label,**f):
        items.append(dict(label=label,path=c.FILTER,match=dict(f,comment=tag+'-'+label),id=None,attempted=False))
    add('return-drop',chain=chain,action='drop')
    add('return-counter',chain=chain,action='return',**{'in-interface':w,'out-interface':dev,
        'src-address':target+'/32','dst-address':src,'protocol':'tcp','src-port':'443','connection-state':'established'})
    add('return-jump',chain='forward',action='jump',**{'in-interface':w,'jump-target':chain})
    return items

def shape(j):
    mode=j.get('route_mode')
    need(mode in (MODE,LEGACY_MODE),'LAN_PILOT_MODE')
    return (legacy_plan if mode==LEGACY_MODE else plan),mode

def validate(j,binding):
    planner,mode=shape(j)
    items=s.validate(j,binding,planner,mode)
    need(type(j.get('lease_attempted')) is bool and type(j.get('admitted')) is bool,'LEASE_JOURNAL')
    need(j.get('lease_id') is None or OID.fullmatch(j['lease_id']),'LEASE_ID')
    need(not j['admitted'] or j['lease_attempted'],'LEASE_JOURNAL')
    return items

def identity(a,r):
    # s.verified has the exact disabled-stage schema; normalize state only,
    # not identity. Explicit negated network is not accepted by c.objmatch,
    # so prove that field separately before applying the common verifier.
    if not r:return False
    if a['label']=='drop-warp-other-net':
        val=r.get('dst-address','')
        try:ok=val.startswith('!') and ip.IPv4Network(val[1:],strict=False)==ip.IPv4Network(a['match']['dst-address'][1:],strict=False)
        except (ValueError,TypeError):ok=False
        if not ok:return False
        a=dict(a,match=dict(a['match'],**{'dst-address':a['match']['dst-address'][1:]}))
        r=dict(r,**{'dst-address':val[1:]})
    return s.verified(a,dict(r,disabled='true',active='false'))

def checked(reader,a,disabled=None):
    r=s.row(reader,a)
    need(identity(a,r),'OBJECT_IDENTITY_'+a['label'].upper().replace('-','_'))
    if disabled is not None:
        need(c.disabled_flag(r)[0] is disabled,'OBJECT_STATE')
        if not disabled:
            # Never mistake a present-empty flag for false, nor silently
            # treat a new/unrecognized flag representation as valid.
            flag=r.get('invalid')
            if 'invalid' in r and flag not in ('false','no'):
                emit('INVALID_OBJECT',{'label':a['label'],'menu':a['path'],'chain':a['match'].get('chain'),
                    'invalid_form':'PRESENT_FLAG' if flag=='' else 'TRUE' if flag in ('true','yes') else 'UNKNOWN',
                    'disabled':False,'identity_proven':True})
                raise ValueError('OBJECT_INVALID')
    return r

def no_admission(reader,j):
    need(not j['lease_attempted'] and not j['admitted'] and not lease_rows(reader,j),'PREMATURE_LEASE')

def validity_snapshot(reader,a):
    # The precise object and the independently read ordered rule projection
    # must agree on owned identity and both show valid + enabled. RouterOS
    # may briefly expose an invalid state after set; it is never accepted.
    r=checked(reader,a)
    forms={'exact':invalid_form(r)}
    states={'exact_disabled':c.disabled_flag(r)[0]}
    if a['path'] in c.MENUS:
        rs=[q for q in c.rules(reader,a['path']) if q.get('.id')==a['id']]
        need(len(rs)==1,'SETTLE_ORDER_ID')
        q=rs[0]
        need(not p.switch_set(q,'dynamic') and all(q.get(k)==a['match'].get(k) for k in ('comment','chain','action')),'SETTLE_ORDER_IDENTITY')
        forms['order']=invalid_form(q);states['order_disabled']=c.disabled_flag(q)[0]
    return forms,states

def settled_enabled(reader,j,a):
    # Only pre-admission callers may wait for a transition. No repeated
    # writes, no enabling another object and no new customer lease until
    # every readback has settled. Normal live checks stay strictly immediate.
    need(a['attempted'] and a['id'] and sum(x is a for x in j['items'])==1,'SETTLE_SCOPE')
    consecutive=0
    for i in range(SETTLE_SAMPLES):
        no_admission(reader,j)
        forms,states=validity_snapshot(reader,a)
        need('UNKNOWN' not in forms.values(),'SETTLE_FLAG_UNKNOWN')
        ready=all(v in ('ABSENT','FALSE') for v in forms.values()) and not any(states.values())
        consecutive=consecutive+1 if ready else 0
        emit('OBJECT_SETTLE',{'label':a['label'],'attempt':i+1,'consecutive_valid':consecutive,
            'flags':forms,'states':states,'customer_admission':False})
        if consecutive==2:
            no_admission(reader,j)
            return
        if i+1<SETTLE_SAMPLES:time.sleep(1)
    checked(reader,a,False) # retain exact persistent-invalid diagnostics
    raise ValueError('OBJECT_SETTLE_UNPROVEN')

def toggle(j,journal,reader,call,a,disabled,settle=False):
    r=checked(reader,a)
    need(a['attempted'] and a['id']==r['.id'] and a['path']!=c.TABLE,'TOGGLE_ID')
    if settle:
        need(not disabled and sum(x is a for x in j['items'])==1,'SETTLE_SCOPE')
        no_admission(reader,j)
    if c.disabled_flag(r)[0] is disabled:
        if settle:settled_enabled(reader,j,a)
        else:checked(reader,a,disabled)
        return
    j['toggle']={'label':a['label'],'disabled':disabled};journal.save(j)
    call(p.cmd(a['path'],'set',{'.id':r['.id'],'disabled':'yes' if disabled else 'no'}))
    if settle:settled_enabled(reader,j,a)
    else:checked(reader,a,disabled)
    j.pop('toggle');journal.save(j)

def lease_rows(reader,j):
    tag=j['tag']+'-lease'
    rs=p.rows(reader,AL,'list,address,comment,dynamic,disabled,invalid,timeout',['?list='+tag])
    need(all(r.get('list')==tag for r in rs) and len(rs)<=1,'LEASE_LIST_COLLISION')
    return rs

def lease_fields_identity(j,r):
    # Independent of timeout: removing a previously read-back exact
    # dynamic row is different from proving a live auto-expiring lease.
    try:
        return bool(OID.fullmatch(r.get('.id','')) and
            (j['lease_id'] is None or r['.id']==j['lease_id']) and
            r.get('list')==j['tag']+'-lease' and r.get('comment')==j['tag']+'-lease' and
            ip.IPv4Network(r.get('address'),strict=False)==ip.IPv4Network(j['args'][-1]+'/32') and
            p.switch_set(r,'dynamic') and all(r.get(k) in (None,'false','no') for k in ('disabled','invalid')))
    except (TypeError,ValueError):return False

def lease_identity(j,r,limit):
    age=p.age_seconds(r.get('timeout'))
    return lease_fields_identity(j,r) and age is not None and 0<age<=limit

def lease_cleanup_identity(j,r):
    # A lost add acknowledgement (no ID) still needs a strictly valid TTL.
    # A saved, previously verified ID may be revoked even if it now reports
    # timeout=0 or an unrecognized timeout. This never proves expiry.
    return (lease_identity(j,r,TTL) or
            bool(j.get('lease_id') and lease_fields_identity(j,r)))

def lease_observation(j,r):
    age=p.age_seconds(r.get('timeout'))
    kind='UNKNOWN' if age is None else 'ZERO' if age==0 else 'POSITIVE_BOUNDED' if 0<age<=TTL else 'OUT_OF_BOUND'
    return {'present':True,'recorded_id':bool(j.get('lease_id')),
        'id_matches':bool(j.get('lease_id') and j['lease_id']==r.get('.id')),
        'dynamic':p.switch_set(r,'dynamic'),'exact_fields':lease_fields_identity(j,r),
        'timeout_class':kind,'cleanup_identity':lease_cleanup_identity(j,r),
        'admitted':j['admitted']}

def grant(j,journal,reader,call,ttl):
    need(ttl in (8,TTL) and not j['lease_attempted'] and not lease_rows(reader,j),'LEASE_NOT_EMPTY')
    j['lease_attempted']=True;j['lease_id']=None;journal.save(j)
    call(p.cmd(AL,'add',{'list':j['tag']+'-lease','comment':j['tag']+'-lease','address':j['args'][-1]+'/32','timeout':str(ttl)+'s'}))
    rs=lease_rows(reader,j)
    need(len(rs)==1 and lease_identity(j,rs[0],ttl),'LEASE_DYNAMIC_TIMEOUT_UNPROVEN')
    j['lease_id']=rs[0]['.id'];journal.save(j)

def expire(j,journal,reader,seconds):
    end=time.monotonic()+seconds
    def clear():
        j['lease_attempted']=False;j['lease_id']=None;j['admitted']=False;journal.save(j)
        return True
    rs=[]
    while time.monotonic()<end:
        rs=lease_rows(reader,j)
        if not rs:return clear()
        time.sleep(1)
    # An old management session must not be the only evidence of a
    # lingering timeout row; one fresh authenticated read under same lock.
    # Never extend/renew the lease and never treat timeout=0 as absence.
    if isinstance(reader,PilotAPI):
        reader.refresh()
        rs=lease_rows(reader,j)
        emit('LEASE_EXPIRY_FINAL_READ',{'fresh_authenticated_session':True,'remaining':len(rs)})
        if not rs:return clear()
    if rs:emit('LEASE_EXPIRY_REVIEW',lease_observation(j,rs[0]))
    return False

def revoke(j,journal,reader,call):
    rs=lease_rows(reader,j)
    if rs:
        need(j['lease_attempted'] and lease_cleanup_identity(j,rs[0]),'LEASE_CLEANUP_IDENTITY')
        try:call(p.cmd(AL,'remove',{'.id':rs[0]['.id']}))
        except ValueError:
            if lease_rows(reader,j):raise
    need(not lease_rows(reader,j),'LEASE_REMAINING')
    j['lease_attempted']=False;j['lease_id']=None;j['admitted']=False;journal.save(j)

# The authoritative R46 policy is deliberately root-private. The worker
# already runs as geniusautovpn5; never chmod the feed, grant root, or use
# a stale startup snapshot for admission. systemd-run --pipe gives this
# child a private stdin/stdout pair to its root launcher. Only a fixed
# request is accepted; only a boolean decision about the root-selected
# numeric candidate comes back. Every request rereads the live policy.
POLICY_REQUEST='R81_DDOS_LAN_PILOT_HOST_POLICY_REQUEST'
POLICY_REPLIES=(b'CLEAR\n',b'OVERLAP\n',b'REVIEW\n')

def host_overlap(target):
    dst=ip.IPv4Address(target)
    ports=port_config81.current_ports()
    feed=pre.readjson(FEED)['destinations']
    return 443 in ports or any(dst in n for n in pre.net4(feed))

def host_policy_reply(line,target,writer):
    if line!=POLICY_REQUEST:return False
    try:
        overlap=host_overlap(target)
        need(type(overlap) is bool,'HOST_POLICY_RESULT')
        result='OVERLAP' if overlap else 'CLEAR'
    except Exception as e:
        emit('HOST_POLICY_SOURCE_REVIEW',{'reason':type(e).__name__})
        result='REVIEW'
    writer.write(result+'\n');writer.flush()
    return True

def read_policy_reply(fd,timeout=10):
    end=time.monotonic()+timeout;out=b''
    while len(out)<9:
        left=end-time.monotonic()
        if left<=0 or not select.select([fd],[],[],left)[0]:raise TimeoutError('HOST_POLICY_TIMEOUT')
        part=os.read(fd,1)
        if not part:break
        out+=part
        if part==b'\n':break
    return out

def current_host_policy():
    try:
        print(POLICY_REQUEST,flush=True)
        result=read_policy_reply(sys.stdin.fileno())
    except OSError as e:
        emit('HOST_POLICY_IO_REVIEW',{'reason':type(e).__name__,'errno':e.errno})
        raise ValueError('HOST_POLICY_UNAVAILABLE') from None
    need(result in POLICY_REPLIES and result!=b'REVIEW\n','HOST_POLICY_UNAVAILABLE')
    need(result==b'CLEAR\n','GENIUS_POLICY_DRIFT')
    return True

def current_candidate(reader,base,j):
    # The monitor+per-router locks exclude concurrent controller writes.
    # Reread feed and port configuration just before admission, not just
    # the root-side snapshot. Do not route a candidate newly owned by GENIUS.
    from durable_router_stage import Store
    try:b=Store(base.path.parent).load()
    except OSError as e:
        emit('CANDIDATE_JOURNAL_IO_REVIEW',{'reason':type(e).__name__,'errno':e.errno})
        raise ValueError('BASE_JOURNAL_UNAVAILABLE') from None
    need(b and not b.get('pending'),'BASE_JOURNAL_PENDING')
    _,_,address,endpoint,_,_,dev,src,target=j['args']
    dst=ip.IPv4Address(target)
    current_host_policy()
    emit('CANDIDATE_HOST_POLICY',{'fresh_root_read':True,'overlap':False})
    pi=stage.prefix_items(7,b);po=stage.port_items(b)['objects']
    b4=pre.net4([a['fields']['dst-address'] for a in pi if a['kind']=='ROUTE' and a['fields'].get('dst-address')!='0.0.0.0/0'])
    need(not any(dst in n for n in b4),'GENIUS_POLICY_DRIFT')
    _,wan=p.topology(reader,endpoint)
    scopes=pre.owned_scopes(b,reader)
    need(set(scopes)=={(dev,ip.IPv4Network(src))} and not pre.live_scope_summary(scopes,reader,wan)['source_network_blockers'],'SCOPE_DRIFT')
    lists={}
    for r in p.rows(reader,AL,'list,address,disabled,dynamic,invalid'):
        if not p.switch_set(r,'disabled'):lists.setdefault(r.get('list'),[]).append(r)
    owned={a['id'] for a in pi if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting'}
    owned.update(a['row']['.id'] for a in po if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting')
    ours={a['id'] for a in j['items'] if a['path']==c.MANGLE}
    foreign=[r for r in p.rows(reader,c.MANGLE,policy.RULE_FIELDS,['=all=']) if r.get('.id') not in ours]
    reports=policy.analyze(foreign,owned,scopes,[(c.HOST,'tcp',443,ip.IPv4Network(target+'/32'),False)],lists)
    need(all(r['possible_overlap']==0 for r in reports),'FOREIGN_MANGLE_DRIFT')
    need(not any(r.get('action')=='fasttrack-connection' and not p.switch_set(r,'disabled') for r in c.rules(reader,c.FILTER)),'FASTTRACK_DRIFT')
    need(not any(not p.switch_set(r,'disabled') for r in c.rules(reader,c.RAW)),'RAW_DRIFT')
    current_host_policy()
    emit('CANDIDATE_FINAL_HOST_POLICY',{'fresh_root_read':True,'overlap':False})
    return True

def sole_source(reader,by):
    wg=by['warp']['match']['name'];a=by['address']
    rs=[r for r in p.rows(reader,c.ADDR,'address,interface,actual-interface,vrf,disabled,invalid,dynamic') if wg in (r.get('interface'),r.get('actual-interface'))]
    need(len(rs)==1 and rs[0].get('.id')==a['id'] and rs[0].get('address')==a['match']['address'] and rs[0].get('interface')==wg and rs[0].get('actual-interface')==wg and rs[0].get('vrf')=='main' and not any(p.switch_set(rs[0],k) for k in ('disabled','invalid','dynamic')),'SOLE_WARP_SOURCE')
    return True

def dynamic_safe(rs,r,chain,by,source_proven):
    if not p.switch_set(r,'dynamic') or p.switch_set(r,'invalid'):return False
    action=r.get('action')
    if action=='passthrough':return True
    if chain=='forward':return p.nv_dynamic_forward_proof(rs,r)[0]
    if chain=='srcnat':
        # Scope covers a subnet: NEVER reuse the single-source disjoint
        # arithmetic on its network address. Only a proven single egress
        # IPv4 makes earlier dynamic masquerade equivalent to owned NAT.
        return bool(source_proven and action=='masquerade' and not any(r.get(k) not in (None,'') for k in ('to-addresses','to-ports')))
    return False

def private_chain_absent(reader,tag):
    chain=tag+'r'
    need(not any(r.get('chain')==chain or r.get('jump-target')==chain
                 for r in c.rules(reader,c.FILTER)),'PRIVATE_RETURN_CHAIN_COLLISION')

def private_graph(reader,j):
    by={a['label']:a for a in j['items']}
    chain=j['tag']+'r';rs=c.rules(reader,c.FILTER)
    members=[r for r in rs if r.get('chain')==chain]
    jumps=[r for r in rs if r.get('jump-target')==chain]
    wanted=[by['return-counter'],by['return-drop'],by['return-jump']]
    need([r.get('.id') for r in members]==[a['id'] for a in wanted[:2]] and
         [r.get('.id') for r in jumps]==[wanted[2]['id']],'PRIVATE_RETURN_CHAIN_IDENTITY')
    for a,r in zip(wanted,members+jumps):
        need(a['attempted'] and a['id'] and not p.switch_set(r,'dynamic'),'PRIVATE_RETURN_CHAIN_STATE')
    return list(zip(wanted,members+jumps))

def private_chain_proof(reader,j,disabled):
    if j['route_mode']==LEGACY_MODE:return True
    for a,r in private_graph(reader,j):
        need(c.disabled_flag(r)[0] is disabled,'PRIVATE_RETURN_CHAIN_STATE')
        if not disabled:need(invalid_form(r) in ('ABSENT','FALSE'),'PRIVATE_RETURN_ORDER_INVALID')
        checked(reader,a,disabled)
    return True

def invalid_form(r):
    # Do not use truthiness or normalize unknown values to false.
    if 'invalid' not in r:return 'ABSENT'
    flag=r['invalid']
    return 'FALSE' if flag in ('false','no') else 'PRESENT_FLAG' if flag=='' else 'TRUE' if flag in ('true','yes') else 'UNKNOWN'

def group_snapshot(reader,j,enabled_labels):
    # This is a configuration/identity proof, NOT a valid-traffic proof.
    result={}
    for a,r in private_graph(reader,j):
        want=a['label'] not in enabled_labels
        detail=checked(reader,a)
        need(c.disabled_flag(r)[0] is want and c.disabled_flag(detail)[0] is want,'PRIVATE_RETURN_CHAIN_STATE')
        result[a['label']]={'order':invalid_form(r),'exact':invalid_form(detail)}
    return result

def arm_private_group(j,journal,reader,call):
    # RouterOS may temporarily report a custom chain invalid while its
    # referencing jump is disabled. That possibility is tested, not assumed.
    # The entire transition is on a disconnected, addressless WG. No data
    # can be admitted; never use this intermediate state on a live peer.
    need(j['route_mode']==MODE,'PRIVATE_RETURN_CHAIN_MODE')
    by={a['label']:a for a in j['items']}
    armed=('input-guard','output-fence')
    enabled=[]
    for label in RETURN_GROUP:
        unadmitted_warp(reader,j,True,armed=armed,pending=enabled)
        group_snapshot(reader,j,enabled)
        a=by[label];r=checked(reader,a,True)
        need(a['attempted'] and a['id']==r['.id'],'TOGGLE_ID')
        j['toggle']={'label':label,'disabled':False};journal.save(j)
        call(p.cmd(a['path'],'set',{'.id':a['id'],'disabled':'no'}))
        enabled.append(label)
        unadmitted_warp(reader,j,True,armed=armed,pending=enabled)
        snapshot=group_snapshot(reader,j,enabled)
        j.pop('toggle');journal.save(j)
        emit('RETURN_GROUP_STAGE',{'label':label,'flags':snapshot,
            'customer_admission':False,'peer_disabled':True,'address_disabled':True})
    # Two consecutive concordant valid snapshots, bounded wait. No validity
    # exception is accepted as a live rule and unknown flags fail closed.
    consecutive=0
    for i in range(SETTLE_SAMPLES):
        unadmitted_warp(reader,j,True,armed=armed,pending=enabled)
        snapshot=group_snapshot(reader,j,enabled)
        forms=[v for f in snapshot.values() for v in f.values()]
        need('UNKNOWN' not in forms,'PRIVATE_RETURN_FLAG_UNKNOWN')
        ready=all(v in ('ABSENT','FALSE') for v in forms)
        consecutive=consecutive+1 if ready else 0
        emit('RETURN_GROUP_SETTLE',{'attempt':i+1,'consecutive_valid':consecutive,
            'flags':snapshot,'customer_admission':False,'peer_disabled':True})
        if consecutive==2:
            private_chain_proof(reader,j,False)
            unadmitted_warp(reader,j,True,armed=armed+RETURN_GROUP)
            emit('RETURN_GROUP_VALID',{'all_valid':True,'two_readbacks':True,'customer_admission':False})
            return
        if i+1<SETTLE_SAMPLES:time.sleep(1)
    # Report the precise offending object by the full strict checker;
    # if only the order projection is invalid, also stop.
    for label in RETURN_GROUP:checked(reader,by[label],False)
    raise ValueError('PRIVATE_RETURN_GROUP_INVALID')

def active_order(reader,j,staged=False,early_only=False):
    by={a['label']:a for a in j['items']}
    need(c.foreign(reader,j['items'])==j['foreign_order'],'FOREIGN_ORDER_CHANGED')
    private_chain_proof(reader,j,False)
    source=not staged and sole_source(reader,by)
    for menu,chain,owned in c.fence_groups(j['items']):
        if early_only and (menu==c.NAT or (menu==c.MANGLE and chain=='prerouting')):continue
        for a in owned:checked(reader,a,False)
        rs=c.rules(reader,menu);live=[]
        for r in rs:
            if r.get('chain')!=chain or p.switch_set(r,'disabled'):continue
            if dynamic_safe(rs,r,chain,by,source):continue
            # No profile address or enabled tunnel during this preliminary
            # fence readback. Reprove the same NAT predecessor with actual
            # sole-source identity before granting any lease.
            if staged and chain=='srcnat' and dynamic_safe(rs,r,chain,by,True):continue
            live.append(r)
        # All owned chain entries must be first in their actual effective
        # order. Unknown dynamic rule before any fence fails closed.
        need(c.order_good(live,owned),'ACTIVE_ORDER_'+chain.upper())
        need(all(invalid_form(r) in ('ABSENT','FALSE') and not p.switch_set(r,'dynamic') for r in live[:len(owned)]),'ACTIVE_ORDER_INVALID_'+chain.upper())
    return True

def unadmitted_warp(reader,j,enabled,armed=(),pending=()):
    # RouterOS can mark dependent objects invalid while an interface or
    # address is disabled. Check an empty, unconnected WG interface in a
    # separate phase. No key-authenticated peer, live IPv4 address, route,
    # mark, or lease can exist during this transition.
    by={a['label']:a for a in j['items']}
    w=by['warp']['match']['name']
    need(not j['lease_attempted'] and not j['admitted'] and not lease_rows(reader,j),'PREMATURE_LEASE')
    need(c.foreign(reader,j['items'])==j['foreign_order'],'FOREIGN_ORDER_CHANGED')
    # Only the exact return-group members may have intermediate invalid
    # flags, and only here while every traffic-admission object is disabled.
    need(set(armed)<=set(('input-guard','output-fence')+RETURN_GROUP) and
         tuple(pending)==RETURN_GROUP[:len(pending)] and not set(armed)&set(pending) and
         (enabled or not (armed or pending)),'WG_BOOTSTRAP_SCOPE')
    for a in j['items']:
        label=a['label']
        if label in pending:
            need(a['path']==c.FILTER and c.disabled_flag(checked(reader,a))[0] is False,'WG_BOOTSTRAP_PENDING_STATE')
        else:
            checked(reader,a,None if a['path']==c.TABLE else not enabled if label=='warp' else label not in armed)
    for path,label in ((c.PEERS,'peer'),(c.ADDR,'address')):
        a=by[label]
        rs=[r for r in p.rows(reader,path,'interface,disabled') if r.get('interface')==w]
        need(len(rs)==1 and rs[0].get('.id')==a['id'] and c.disabled_flag(rs[0])[0],'WG_BOOTSTRAP_'+label.upper())
    rs=p.rows(reader,c.ROUTE,'gateway,immediate-gw,routing-table,disabled,active')
    def uses_wg(r):
        return any(w in r.get(k,'') for k in ('gateway','immediate-gw'))
    refs=[r for r in rs if uses_wg(r) or r.get('routing-table')==by['table']['match']['name']]
    need({r.get('.id') for r in refs}=={by['route']['id'],by['blackhole']['id']} and
        len(refs)==2 and all(c.disabled_flag(r)[0] and not p.switch_set(r,'active') for r in refs),'WG_BOOTSTRAP_ROUTE')
    for path in ('/interface/bridge/port/','/ip/hotspot/','/routing/rule/'):
        need(not any(r.get('interface')==w for r in p.rows(reader,path,'interface')),'WG_BOOTSTRAP_MEMBERSHIP')
    for r in p.rows(reader,'/interface/list/member/','interface,list,dynamic'):
        if r.get('interface')==w:
            need(p.switch_set(r,'dynamic') and r.get('list') in ('all','static','dynamic'),'WG_BOOTSTRAP_LIST')
    if enabled:
        r=p.exact_projection(reader,'/interface/','name,type,disabled,running','name',w)
        need(r and r.get('.id')==by['warp']['id'] and r.get('type')=='wg' and
             not c.disabled_flag(r)[0] and p.switch_set(r,'running'),'WG_BOOTSTRAP_RUNNING')
    return True

def route_paths(reader,endpoint,target):
    rs=p.rows(reader,c.ROUTE,'dst-address,routing-table,active,disabled,gateway,immediate-gw')
    return [p.best_route(rs,a) for a in (endpoint,target)]

def route_proof(reader,j,main):
    by={a['label']:a for a in j['items']};w=by['warp']['match']['name'];t=by['table']['match']['name']
    for a in j['items']:checked(reader,a,None if a['path']==c.TABLE else False)
    iface=p.exact_projection(reader,'/interface/','name,type,disabled,running','name',w)
    need(iface and iface.get('.id')==by['warp']['id'] and iface.get('type')=='wg' and p.switch_set(iface,'running') and not p.switch_set(iface,'disabled'),'WARP_INTERFACE_NOT_RUNNING')
    # Both routes must exist; only the primary must be active now. The
    # enabled higher-distance blackhole is a fallback in this owned table.
    for menu in (c.ROUTE,'/routing/route/'):
        rs=p.rows(reader,menu,p.ROUTE_DIAG,['?routing-table='+t])
        need(len(rs)==2 and all(r.get('routing-table')==t and r.get('dst-address')==j['args'][-1]+'/32' for r in rs),'TABLE_ROUTE_EXCLUSIVITY')
        r=exact.one(rs,'comment',by['route']['match']['comment']);b=exact.one(rs,'comment',by['blackhole']['match']['comment'])
        need(r and b and r.get('gateway') in (w,w+'@main') and r.get('immediate-gw')==w and p.switch_set(r,'active') and not any(p.switch_set(r,k) for k in ('disabled','inactive','invalid','unreachable','ecmp')),'WARP_ROUTE_NOT_ACTIVE')
        need(p.switch_set(b,'blackhole') and b.get('distance')=='254' and not p.switch_set(b,'disabled'),'BLACKHOLE_NOT_ENABLED')
    need(route_paths(reader,j['args'][3],j['args'][-1])==main,'MAIN_PATH_DRIFT')
    peer=checked(reader,by['peer'],False)
    need(p.fresh_peer(peer,j['args'][3],j['args'][4]),'WARP_HANDSHAKE')
    return peer

def no_existing_candidate(reader,j):
    target=j['args'][-1]
    # RouterOS APIs may report an endpoint as IP:port or split address and
    # port fields. Query both representations, refuse any returned row.
    for value in (target,target+':443'):
        rs=p.rows(reader,'/ip/firewall/connection/','protocol,dst-address,dst-port',['?protocol=tcp','?dst-address='+value])
        need(not rs,'EXISTING_CANDIDATE_CONNECTION')
    return True

def counters(reader,j):
    by={a['label']:a for a in j['items']}
    out={}
    for k in ('mark','guard','nat','return-counter'):
        # Only exact owned rules; absent stats remain unknown, never zero.
        r=checked(reader,by[k],False)
        if 'packets' not in r:
            rs=p.rows(reader,by[k]['path'],'comment,packets',['=stats=','?comment='+by[k]['match']['comment']])
            r=exact.one(rs,'comment',by[k]['match']['comment'])
            need(r and r.get('.id')==by[k]['id'],'STATS_IDENTITY')
        out[k]=c.packet_counter(r) if 'packets' in r else None
    return out

def cleanup(j,journal,binding,reader,call):
    items=validate(j,binding);by={a['label']:a for a in items}
    # If a lease add reply was lost, wait for the router-local TTL to
    # expire. Never disable any safety fence while the selector is live.
    if j['lease_attempted']:
        rs=lease_rows(reader,j)
        if rs:emit('LEASE_CLEANUP_OBSERVATION',lease_observation(j,rs[0]))
        if rs and not lease_cleanup_identity(j,rs[0]):
            # An unexpected static entry is never removed as a lease. The
            # exact owned mark can still be disabled to halt admission.
            a=by['mark']
            if a['attempted'] and a['id']:toggle(j,journal,reader,call,a,True)
            raise ValueError('LEASE_CLEANUP_REVIEW')
        revoke(j,journal,reader,call)
    else:need(not lease_rows(reader,j),'LEASE_UNOWNED')
    # Disable route selection first; keep ingress/forward fences until
    # the tunnel is disabled. All resources remain exact-journal owned.
    labels=['mark','route','peer','warp','address','blackhole','nat','guard','input-guard','output-fence','mark-egress-guard','drop-warp-unleased','return-jump','return-counter','return-drop','drop-warp-new','drop-warp-other-lan','drop-warp-other-net']
    for label in labels:
        if label not in by:continue
        a=by[label]
        if a['attempted']:
            r=s.row(reader,a)
            if r:
                need(identity(a,r),'CLEANUP_IDENTITY')
                if a['id'] is None:a['id']=r['.id'];journal.save(j)
                toggle(j,journal,reader,call,a,True)
    # The base stage verifier is deliberately strict about negated
    # addresses, so remove that single exact disabled owned entry here
    # then retain its journal intent until the common cleanup confirms it.
    a=by.get('drop-warp-other-net')
    if a and a['attempted']:
        r=s.row(reader,a)
        if r:
            checked(reader,a,True);call(p.cmd(a['path'],'remove',{'.id':r['.id']}))
            need(s.row(reader,a) is None,'CLEANUP_READBACK')
        a['attempted']=False;journal.save(j)
    planner,mode=shape(j)
    s.cleanup(j,journal,binding,reader,call,planner,mode)
    emit('CLEANUP',{'remaining':0,'lease_remaining':0,'foreign_static_order_unchanged':True})

class PilotAPI:
    # This adapter is used only by the temporary LAN pilot, within the
    # existing identity-checked per-router lock. Writes are never retried.
    def __init__(self,connect,exchange):
        self.connect=connect;self.exchange=exchange;self.sock=None
    def __enter__(self):
        self.refresh();return self
    def __exit__(self,*args):
        self.close()
    def close(self):
        if self.sock is not None:
            self.sock.close();self.sock=None
    def refresh(self):
        self.close()
        self.sock=self.connect()
    def invoke(self,words,operation):
        try:return self.exchange(self.sock,words)
        except (TimeoutError,ConnectionError,OSError) as e:
            # Only the API menu/verb and exception class, never arguments,
            # credentials, query contents, socket addresses or raw message.
            emit('API_TRANSPORT',{'command':words[0],'operation':operation,'reason':type(e).__name__})
            self.close()
            raise
    def __call__(self,path,fields,q=()):
        return self.invoke([path+'print','=.proplist='+fields,*q],'READ')
    def write(self,words):
        return self.invoke(words,'WRITE')

def admission_readback(reader,base,j,main):
    # All operations here are read-only. Start a fresh authenticated
    # management TCP session after enabling the WARP peer. If a read is
    # interrupted, repeat the WHOLE gate once on another fresh session,
    # under the same lock. No configuration write or lease is replayed.
    by={a['label']:a for a in j['items']}
    endpoint,port=j['args'][3:5]
    live=isinstance(reader,PilotAPI)
    for attempt in range(1,3 if live else 2):
        phase='MANAGEMENT_SESSION'
        try:
            if live:
                reader.refresh()
                emit('ADMISSION_SESSION',{'attempt':attempt,'fresh_authenticated_session':True})
            phase='ACTIVE_GUARDS';no_admission(reader,j);active_order(reader,j)
            emit('ADMISSION_CHECK',{'attempt':attempt,'stage':phase,'passed':True})
            phase='HANDSHAKE'
            for _ in range(15):
                r=checked(reader,by['peer'],False)
                if p.fresh_peer(r,endpoint,port):break
                time.sleep(2)
            need(p.fresh_peer(r,endpoint,port),'WARP_HANDSHAKE')
            emit('ADMISSION_CHECK',{'attempt':attempt,'stage':phase,'passed':True})
            phase='ROUTE_PROOF';route_proof(reader,j,main)
            emit('ADMISSION_CHECK',{'attempt':attempt,'stage':phase,'passed':True})
            phase='CURRENT_CANDIDATE';current_candidate(reader,base,j)
            emit('ADMISSION_CHECK',{'attempt':attempt,'stage':phase,'passed':True})
            phase='EXISTING_CONNECTIONS';no_existing_candidate(reader,j)
            emit('ADMISSION_CHECK',{'attempt':attempt,'stage':phase,'passed':True})
            phase='COUNTERS';before=counters(reader,j)
            no_admission(reader,j)
            emit('ADMISSION_CHECK',{'attempt':attempt,'stage':phase,'passed':True})
            phase='FINAL_HOST_POLICY';current_host_policy()
            emit('ADMISSION_CHECK',{'attempt':attempt,'stage':phase,'passed':True})
            return before
        except (TimeoutError,ConnectionError,OSError) as e:
            retry=live and attempt==1
            emit('ADMISSION_TRANSPORT',{'attempt':attempt,'stage':phase,'reason':type(e).__name__,'retry_read_gate':retry})
            if not retry:raise
        except Exception as e:
            emit('ADMISSION_CHECK',{'attempt':attempt,'stage':phase,'passed':False,'reason':code(e)})
            raise
    raise ValueError('ADMISSION_READBACK_UNPROVEN')

def job(version,peer,binding,base,reader,call):
    need(version==7 and peer==c.PEER,'OPSS_ONLY')
    journal=Journal(base.path.with_name('r81-warp-router-pilot.json'))
    old=journal.load()
    if old:
        if old.get('route_mode') in (MODE,LEGACY_MODE):cleanup(old,journal,binding,reader,call)
        else:s.cleanup(old,journal,binding,reader,call)
        emit('RECOVERY_ONLY',True);return False
    data=json.loads((HERE/'lan-pilot.json').read_text())
    cfg=configparser.ConfigParser(interpolation=None,strict=True);cfg.read(Path(os.environ['CREDENTIALS_DIRECTORY'])/'warp-profile')
    address=str(ip.IPv4Interface(cfg['Interface']['Address'].split(',')[0].strip()))
    private=cfg['Interface']['PrivateKey'];public=p.pub(private);server=cfg['Peer']['PublicKey'];port=int(cfg['Peer']['Endpoint'].rsplit(':',1)[1])
    endpoint,target=data['endpoint'],data['target']
    dev,src=s.qualify(reader,base,target,endpoint,address,data['ports'],data['feed'])
    # Test the exact privilege boundary before adding any router resource.
    # Recovery above remains independent of the feed and even of this pipe.
    current_host_policy()
    emit('HOST_POLICY_PRETEST',{'fresh_root_read':True,'overlap':False,'customer_admission':False})
    main=route_paths(reader,endpoint,target)
    wg=p.rows(reader,c.WG,'name,public-key,listen-port')
    need(not any(r.get('public-key')==public for r in wg),'PROFILE_ACTIVE')
    used={r.get('listen-port') for r in wg};listen=next(n for n in range(49152+secrets.randbelow(12000),65536) if str(n) not in used)
    tag='g81dp'+secrets.token_hex(4);args=[public,server,address,endpoint,port,listen,dev,src,target]
    items=plan(tag,*args);by={a['label']:a for a in items};baseline=c.foreign(reader,items)
    j=dict(schema=1,route_mode=MODE,peer=peer,binding=binding,tag=tag,args=args,items=items,foreign_order=baseline,lease_attempted=False,lease_id=None,admitted=False)
    validate(j,binding);need(not any(s.row(reader,a) for a in items) and not lease_rows(reader,j),'OBJECT_COLLISION')
    private_chain_absent(reader,tag)
    journal.save(j);good=False;step='ADD';interrupted=False
    emit('PLAN',{'router':'OPSS','host':c.HOST,'objects':len(items),'tcp443_exact_ipv4':True,'ttl_seconds':TTL,'permanent':False})
    try:
        for a in items:
            step='ADD_'+a['label'];f=s.add_fields(a,private,reader)
            a['attempted']=True;journal.save(j);call(p.cmd(a['path'],'add',f))
            r=checked(reader,a,None if a['path']==c.TABLE else True);a['id']=r['.id'];journal.save(j)
        step='DISABLED_RETURN_CHAIN'
        private_chain_proof(reader,j,True)
        step='LEASE_PRETEST_GRANT'
        # Prove RouterOS dynamic expiry with all traffic rules disabled.
        grant(j,journal,reader,call,8)
        step='LEASE_PRETEST_EXPIRY'
        need(expire(j,journal,reader,18),'LEASE_PRETEST_NOT_EXPIRED')
        emit('LEASE_PRETEST',{'dynamic':True,'expired':True,'customer_admission':False})
        step='WG_BOOTSTRAP_DISABLED_DEPENDENCIES'
        unadmitted_warp(reader,j,False)
        step='WG_BOOTSTRAP_ENABLE'
        toggle(j,journal,reader,call,by['warp'],False,settle=True)
        step='WG_BOOTSTRAP_READBACK'
        unadmitted_warp(reader,j,True)
        need(route_paths(reader,endpoint,target)==main,'MAIN_PATH_DRIFT')
        emit('WG_BOOTSTRAP',{'interface_running':True,'peer_disabled':True,'address_disabled':True,
            'routes_disabled':True,'mark_disabled':True,'lease_absent':True,'customer_admission':False})
        for label in ('input-guard','output-fence'):
            step='ARM_'+label.upper().replace('-','_')
            toggle(j,journal,reader,call,by[label],False,settle=True)
        step='ARM_PRIVATE_RETURN_GROUP'
        arm_private_group(j,journal,reader,call)
        for label in ('drop-warp-unleased','guard','mark-egress-guard'):
            step='ARM_'+label.upper().replace('-','_')
            toggle(j,journal,reader,call,by[label],False,settle=True)
        step='EARLY_FENCE_ORDER'
        need(not lease_rows(reader,j),'PREMATURE_LEASE');active_order(reader,j,staged=True,early_only=True)
        # The independent input/output and forward fences must be valid
        # before assigning the profile address. NAT is checked only after
        # its sole actual source exists; peer and selection remain off.
        step='ENABLE_ADDRESS'
        toggle(j,journal,reader,call,by['address'],False,settle=True)
        sole_source(reader,by)
        for label in ('blackhole','nat','mark'):
            step='ARM_'+label.upper().replace('-','_')
            toggle(j,journal,reader,call,by[label],False,settle=True)
        step='ARMED_FENCE_ORDER'
        need(not lease_rows(reader,j),'PREMATURE_LEASE');active_order(reader,j)
        emit('FENCE_STAGE',{'active_order_proven':True,'customer_admission':False,'nat_sole_source_proven':True,'private_return_chain_proven':True})
        # No peer or route admission until all fences, including NAT, are
        # independently proven active. Lease remains empty.
        for label in ('route','peer'):
            step='ENABLE_'+label.upper()
            toggle(j,journal,reader,call,by[label],False,settle=True)
        step='ACTIVE_GUARD_AND_ROUTE'
        before=admission_readback(reader,base,j,main)
        step='ADMIT'
        # Journal intent before admission; no renewal. A dead worker cannot
        # keep this destination selected beyond the router-local TTL.
        grant(j,journal,reader,call,TTL);j['admitted']=True;journal.save(j)
        emit('LIVE_ADMISSION',{'router':'OPSS','ttl_seconds':TTL,'policy_guard':True,'permanent':False})
        time.sleep(12)
        step='LIVE_READBACK'
        active_order(reader,j);route_proof(reader,j,main);current_candidate(reader,base,j)
        rs=lease_rows(reader,j);need(len(rs)==1 and lease_identity(j,rs[0],TTL),'LIVE_LEASE_NOT_PRESENT')
        after=counters(reader,j)
        delta={k:after[k]-before[k] if before[k] is not None and after[k] is not None and after[k]>=before[k] else None for k in before}
        emit('LIVE_COUNTERS',{'delta':delta,'actual_lan_packets_observed':bool((delta.get('mark') or 0)>0),'return_packets_observed':bool((delta.get('return-counter') or 0)>0),'customer_tls_egress_proven':False})
        step='AUTO_EXPIRY'
        need(expire(j,journal,reader,TTL+15),'LIVE_LEASE_NOT_EXPIRED');emit('LEASE_EXPIRED',{'router_local_expiry':True,'ordinary_routing_restored_for_new_connections':True})
        good=True
    except (TimeoutError,ConnectionError,OSError) as e:
        interrupted=True
        emit('TRANSPORT_INTERRUPTED',{'stage':step,'reason':type(e).__name__,
            'lease_attempted':j['lease_attempted'],'admitted':j['admitted'],'recovery_only':True})
        raise
    except Exception as e:
        info={'stage':step,'reason':code(e)}
        if isinstance(e,(TypeError,AttributeError,NameError,KeyError,ImportError,IndexError)):
            tb=e.__traceback__
            while tb and tb.tb_next:tb=tb.tb_next
            if tb:info['location']={'file':Path(tb.tb_frame.f_code.co_filename).name,'function':tb.tb_frame.f_code.co_name,'line':tb.tb_lineno}
        emit('REVIEW',info)
    finally:
        if not interrupted:cleanup(j,journal,binding,reader,call)
    return good

def recovery_job(version,peer,binding,base,reader,call):
    need(version==7 and peer==c.PEER,'OPSS_ONLY')
    journal=Journal(base.path.with_name('r81-warp-router-pilot.json'))
    old=journal.load()
    need(old is not None,'RECOVERY_JOURNAL_ABSENT')
    need(old.get('route_mode') in (MODE,LEGACY_MODE),'RECOVERY_JOURNAL_MODE')
    validate(old,binding)
    emit('RECOVERY_START',{'journal_present':True,'lease_attempted':old['lease_attempted'],
        'admitted':old['admitted'],'objects':len(old['items'])})
    cleanup(old,journal,binding,reader,call)
    need(not journal.path.exists(),'RECOVERY_JOURNAL_REMAINING')
    emit('RECOVERY_ONLY',True)
    return True

def worker(recovery=False):
    exact.TARGETS[7]=('OPSS',c.PEER,'unused');exact.exchange=p.exchange;exact.retry_lock=p.pilot_lock
    need(exact.run_v7(recovery_job if recovery else job,session_factory=PilotAPI),'PILOT_REVIEW')
    print(RECOVERY_MARKER if recovery else MARKER,flush=True)

def root(recovery=False):
    need(os.geteuid()==0,'ROOT_REQUIRED')
    # Recovery must not depend on external DNS, current policy, or WARP
    # private credentials. It uses only the original owned journal.
    if not recovery:
        cfg=safe_profile();endpoint=resolve4(cfg['Peer']['Endpoint'].rsplit(':',1)[0].strip('[]'));target=resolve4(c.HOST)
        feed=pre.readjson(FEED)['destinations'];pre.net4(feed)
    rows=[r for r in v7() if r[1:4]==('OPSS',c.PEER,c.DEV) and r[4] is not None and r[4]<180]
    need(len(rows)==1 and route_ok(7,c.PEER,c.DEV),'TARGET_NOT_READY')
    with p.profile_lock():
        p.check_profile_journals()
        with tempfile.TemporaryDirectory(prefix='genius-ddos-lan-pilot-',dir='/run') as tmp:
            d=Path(tmp);d.chmod(0o755)
            for f in HERE.glob('*.py'):shutil.copyfile(f,d/f.name);(d/f.name).chmod(0o644)
            if not recovery:
                (d/'lan-pilot.json').write_text(json.dumps(dict(endpoint=endpoint,target=target,ports=port_config81.current_ports(),feed=feed)));(d/'lan-pilot.json').chmod(0o644)
            args=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=1200s']
            if not recovery:args+=['--property=LoadCredential=warp-profile:'+str(PROFILE)]
            args+=['/usr/bin/python3','-B',str(d/Path(__file__).name),'--recovery-worker' if recovery else '--worker']
            with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1) as proc:
                passed=False
                for line in proc.stdout:
                    line=line.rstrip('\r\n')
                    if not recovery and host_policy_reply(line,target,proc.stdin):continue
                    if line.startswith(('R81_DDOS_LAN_PILOT_','R81_DDOS_PRODUCTION_STAGE_','R81_WARP_ROUTER_LOCK_','R81_WARP_ROUTER_PROFILE_','R81_WARP_ROUTER_DEPENDENCIES=','R81_EXACT_CLEANUP_API_CONNECTED=','R81_EXACT_CLEANUP_RECONNECT=','RESULT=')):print(line,flush=True)
                    passed|=line==(RECOVERY_MARKER if recovery else MARKER)
                need(proc.wait(timeout=15)==0 and passed,'PILOT_REVIEW')

if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:] in (['--worker'],['--recovery-worker']):worker(sys.argv[1:]==['--recovery-worker'])
        else:
            need(sys.argv[1:] in (['--pilot'],['--recover']),'EXPLICIT_PILOT_REQUIRED')
            root(sys.argv[1:]==['--recover'])
    except Exception as e:emit('REVIEW',code(e));sys.exit(1)
    finally:
        if not any(x in sys.argv for x in ('--worker','--recovery-worker')):print('PERMANENT_DDOS_ACTIVATION=NO; EXISTING_RULE_EDITS=0; VPS_FIREWALL_WRITES=0; VPN_SERVICE_RESTARTS=0; IPV6_CONFIGURATION_WRITES=0; NEW_WARP_REGISTRATIONS=0',flush=True)
