#!/usr/bin/env python3
"""OPSS: one temporary IPv4 TCP443 forwarding/outage/recovery canary, via IPIP inside the
already authorized management WireGuard. No LAN device required. No customer
routing edits, production relay, existing peer edits, IPv6 config or reboot.
Root owns a private network namespace and bounded packet relay; unprivileged
credential worker owns journaled router objects. Failure is REVIEW, not PASS.
"""
import base64, configparser, contextlib, fcntl, ipaddress as ip, json, os, pwd, re, secrets
import select, shutil, socket, stat, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
import source_wgcf_router_pilot81 as p
import source_failover_cleanup_exact81 as exact
import source_failover_router_stage81 as stage
from source_manual_audit81 import code
from r8125_disabled_stage import Journal, OID
from source_wgcf_packet_lab81 import safe_profile, resolve4, run, PROFILE
from source_failover_probe81 import v7, route_ok
import port_config81

HERE=Path(__file__).resolve().parent
HOST='api.ipify.org'; PEER=p.PEER; LOCAL='10.253.246.1'; DEV='g-auto-v7'
MARKER='RESULT=R81_OPSS_SYNTHETIC_IPV4_WARP_OUTAGE_RECOVERY_PASS'
PHASES=('UP','ROUTE_DOWN','PEER_DOWN','RECOVERED')
COUNTERS=('raw-ipip-tcp','send','return','drop-ipip-in')
IPIP='/interface/ipip/'; MANGLE='/ip/firewall/mangle/'
FILTER=p.FILTER; NAT=p.NAT; RAW='/ip/firewall/raw/'
TABLE=p.TABLE; WG=p.WG; ADDR=p.ADDR; ROUTE=p.ROUTE; PEERS=p.PEERS
MENUS=(FILTER,NAT,MANGLE,RAW)
need=p.need
# RouterOS documents an unset keepalive for a Linux IPIP peer; zero is
# not a valid configured interval/retry count.
IPIP_KEEPALIVE_OFF=(None,'','0,0','0s,0','00:00:00,0')
IPIP_KEEPALIVE_DEFAULT=('10s,10','00:00:10,10','10,10')
def classify_ipip_trap(sentence):
    message=next((w[len('=message='):] for w in sentence if w.startswith('=message=')),'').lower()
    category=next((w[len('=category='):] for w in sentence if w.startswith('=category=')),None)
    if category not in tuple(str(i) for i in range(8)):category=None
    if 'permission' in message or 'not allowed' in message or 'device-mode' in message or 'access denied' in message:
        reason='IPIP_PERMISSION_OR_DEVICE_MODE'
    elif 'keepalive' in message:reason='IPIP_KEEPALIVE_REJECTED'
    elif 'allow-fast-path' in message:reason='IPIP_FAST_PATH_FIELD_REJECTED'
    elif any(k in message for k in ('local-address','remote-address','local address','remote address')):reason='IPIP_ADDRESS_FIELD_REJECTED'
    elif 'unknown parameter' in message or 'unknown argument' in message or 'no such command' in message:reason='IPIP_API_FIELD_OR_COMMAND'
    elif 'mtu' in message:reason='IPIP_MTU_REJECTED'
    elif category=='1':reason='IPIP_ARGUMENT_REJECTED'
    else:reason='IPIP_API_REJECTED'
    return {'reason':reason,'category':category}

def canary_exchange(s,words):
    # Only diagnose the new, disabled IPIP add/unset. Preserve the existing
    # bounded API transport for every other request, including login.
    if words[0] not in (IPIP+'add',IPIP+'unset'):return p.exchange(s,words)
    end=time.monotonic()+12
    s.settimeout(12);s.sendall(b''.join(exact.encode(len(w.encode()))+w.encode() for w in words)+b'\0')
    rows=[];total=0;traps=[]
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
            traps.append(classify_ipip_trap(sentence));continue
        if kind=='!empty':continue
        need(kind in ('!re','!done'),'API_RESPONSE')
        if kind=='!done' and traps:
            emit('IPIP_API_TRAP',{'operation':words[0].rsplit('/',1)[-1],'traps':traps,'raw_message_logged':False})
            raise ValueError(traps[0]['reason'])
        row={}
        for w in sentence[1:]:
            need(w.startswith('=') and '=' in w[1:],'API_FIELD')
            k,v=w[1:].split('=',1);need(k not in row,'API_FIELD');row[k]=v
        if kind=='!done':
            if row:rows.append(row)
            return rows
        need(not traps and len(rows)<8192,'API_RESPONSE')
        rows.append(row)
    raise ValueError('API_ROWS')

def emit(k,d):
    print('R81_DDOS_FORWARD_'+k+'='+json.dumps(d,sort_keys=True),flush=True)

def net(x):return ip.IPv4Network(x,strict=False)
def host(x):return str(ip.IPv4Address(x))
def fieldrow(reader,path,a):
    f=a['match']
    if path in (WG,PEERS,ADDR,ROUTE,TABLE):
        return p.nv_object(reader,a)
    k='name' if path==IPIP else 'comment'
    fields=','.join(dict.fromkeys([*f,'disabled','dynamic','invalid','running','packets',
        *(MATCHERS if path in MENUS else ()),*(RAW_EXTRA_MATCHERS if path==RAW or a['label'].startswith('early-') else ())]))
    r=exact.one(p.rows(reader,path,fields,['?'+k+'='+f[k]]),k,f[k])
    if path==IPIP and r is not None and any(k not in r for k in ('comment','disabled')):
        generic=exact.one(p.rows(reader,'/interface/','name,comment,type,disabled',['?name='+f['name']]),'name',f['name'])
        need(generic is not None and generic.get('.id')==r.get('.id') and generic.get('type')=='ipip','IPIP_INTERFACE_IDENTITY')
        r=dict(r)
        for k in ('comment','disabled'):
            if k in generic:
                need(k not in r or r[k]==generic[k],'IPIP_GENERIC_DRIFT')
                r[k]=generic[k]
    return r

# Read all common selectors relevant to this narrow pilot, in addition to
# every expected field. No hidden matching constraint is accepted.
MATCHERS=('protocol','src-port','dst-port','connection-state','in-interface','out-interface',
          'src-address','dst-address','src-address-list','dst-address-list','in-interface-list',
          'out-interface-list','connection-mark','routing-mark','packet-mark','jump-target',
          'hotspot','ipsec-policy','src-address-type','dst-address-type','connection-nat-state',
          'tcp-flags','fragment','layer7-protocol','content','tls-host','connection-limit',
          'limit','time','src-mac-address','new-routing-mark','to-addresses','to-ports')
RAW_EXTRA_MATCHERS=('port','packet-size','in-bridge-port','in-bridge-port-list','tcp-mss','ttl','dscp','icmp-options','ipv4-options','nth','psd','random','dst-limit','per-connection-classifier')
def objmatch(a,r):
    if not r or not OID.fullmatch(r.get('.id','')) or (a.get('id') and a['id']!=r['.id']) or p.switch_set(r,'dynamic'):return False
    for k,v in a['match'].items():
        w=r.get(k)
        if k=='protocol':ok=w in ({'4','ipencap'} if v=='4' else {v,'6'} if v=='tcp' else {v})
        elif k in ('src-address','dst-address'):
            try:ok=net(w)==net(v)
            except (ValueError,TypeError):ok=False
        elif k=='fib':ok=p.switch_set(r,'fib') if v=='yes' else p.off(w)
        elif k in ('allow-fast-path','passthrough'):ok=(p.on(w) if v=='yes' else p.off(w))
        elif k=='keepalive':ok=w in IPIP_KEEPALIVE_OFF
        elif k=='connection-state':ok=set((w or '').split(','))==set(v.split(','))
        elif k=='gateway':ok=w in (v,v.removesuffix('@main'))
        else:ok=p.field_matches(k,w,v,a)
        if not ok:return False
    if a['path'] in MENUS:
        for k in (*MATCHERS,*(RAW_EXTRA_MATCHERS if a['path']==RAW or a['label'].startswith('early-') else ())):
            if k in a['match']:continue
            w=r.get(k)
            defaults=(None,'','none','0.0.0.0/0') if k in ('src-address','dst-address') else (None,'','none')
            if w not in defaults:return False
    return True

def cleanup_match(a,r):
    if objmatch(a,r):return True
    # The new disabled add intentionally omits keepalive (RouterOS 7.24.5
    # rejects both zero and empty values). The known default is permitted
    # only for staging/cleanup of an attempted, disabled exact object.
    return bool(a['path']==IPIP and a.get('attempted') and r and
        p.on(r.get('disabled')) and r.get('keepalive') in IPIP_KEEPALIVE_DEFAULT and
        objmatch(a,dict(r,keepalive='')))

def check(reader,a,enabled=True):
    r=fieldrow(reader,a['path'],a)
    if not objmatch(a,r):
        emit('OBJECT_REVIEW',{'label':a['label'],'present':bool(r),'missing_fields':[k for k in a['match'] if not r or k not in r]})
        raise ValueError('OBJECT_IDENTITY')
    if enabled:
        need(not any(p.switch_set(r,k) for k in ('disabled','invalid')),'OBJECT_INACTIVE')
        if a['path']==IPIP:need(p.off(r.get('disabled')),'IPIP_ENABLED_UNPROVEN')
    return r

def ipip_add_fields(a):
    need(a['path']==IPIP and a['match'].get('keepalive')=='','IPIP_ADD_INTENT')
    f=dict(a['match']);del f['keepalive'];f['disabled']='yes'
    return f

def finish_ipip(reader,call,a,j,journal):
    # Never send unset to an unowned, active, or ambiguous object. The
    # attempted journal was persisted before add; persist exact ID again
    # before this additional write. Cleanup supports either legal stage.
    row=fieldrow(reader,IPIP,a)
    need(a.get('attempted') and row and p.on(row.get('disabled')) and
        cleanup_match(a,row),'IPIP_DISABLED_ADD_IDENTITY')
    a['id']=row['.id'];journal.save(j)
    default=row.get('keepalive') in IPIP_KEEPALIVE_DEFAULT
    emit('IPIP_ADD_READBACK',{'disabled':True,'default_keepalive':default,
        'already_unset':not default})
    if default:
        call(p.cmd(IPIP,'unset',{'.id':a['id'],'value-name':'keepalive'}))
    row=check(reader,a,False)
    need(p.on(row.get('disabled')),'IPIP_NOT_DISABLED_AFTER_UNSET')
    emit('IPIP_DISABLED_READBACK',{'keepalive_unset':True,'disabled':True,
        'explicit_unset':default})
    return row

def plan(tag,public,server,address,endpoint,port,listen,source,router,mgmt,target,legacy=False):
    w,t,i=tag+'w',tag+'t',tag+'i';dst=target+'/32';src=source+'/32';wan_src=str(ip.IPv4Interface(address).ip)
    items=[]
    def item(label,path,**f):
        if path!=TABLE:f['comment']=tag+'-'+label
        items.append(dict(label=label,path=path,match=f,id=None,attempted=False))
    item('warp',WG,name=w,mtu='1280',vrf='main',**{'listen-port':str(listen),'public-key':public})
    item('ipip',IPIP,name=i,mtu='1200',**{'local-address':PEER,'remote-address':LOCAL,'allow-fast-path':'no','keepalive':''})
    item('table',TABLE,name=t,fib='yes')
    item('peer',PEERS,interface=w,**{'public-key':server,'allowed-address':dst,'endpoint-address':endpoint,'endpoint-port':str(port),'persistent-keepalive':'25s'})
    # Reverse insertion order: each is inserted before the first static rule
    # in its chain. Drops are initially installed before exact accepts.
    item('drop-ipip-out',FILTER,chain='forward',action='drop',**{'out-interface':i})
    item('drop-ipip-in',FILTER,chain='forward',action='drop',**{'in-interface':i})
    item('drop-warp-out',FILTER,chain='forward',action='drop',**{'out-interface':w})
    item('drop-warp-in',FILTER,chain='forward',action='drop',**{'in-interface':w})
    item('return',FILTER,chain='forward',action='accept',protocol='tcp',**{'in-interface':w,'out-interface':i,'src-address':dst,'dst-address':src,'src-port':'443','connection-state':'established'})
    item('send',FILTER,chain='forward',action='accept',protocol='tcp',**{'in-interface':i,'out-interface':w,'src-address':src,'dst-address':dst,'dst-port':'443'})
    item('drop-test-input',FILTER,chain='input',action='drop',**{'in-interface':i})
    item('drop-warp-input',FILTER,chain='input',action='drop',**{'in-interface':w})
    # The exact outer source/destination cannot be spoofed into IPIP from
    # another ingress even if a dynamic HotSpot input rule precedes us.
    item('raw-spoof',RAW,chain='prerouting',action='drop',protocol='4',**{'in-interface':'!'+mgmt,'src-address':LOCAL+'/32','dst-address':PEER+'/32'})
    if not legacy:
        # RAW is before conntrack and INPUT. On the two newly owned
        # interfaces admit only the exact IPv4 TCP test tuple. Reverse
        # insertion puts the accepts before the interface-wide drops.
        # No RAW accept is a filter accept; INPUT and FORWARD still run.
        item('raw-ipip-drop',RAW,chain='prerouting',action='drop',**{'in-interface':i})
        item('raw-warp-drop',RAW,chain='prerouting',action='drop',**{'in-interface':w})
        item('raw-ipip-tcp',RAW,chain='prerouting',action='accept',protocol='tcp',**{'in-interface':i,'src-address':src,'dst-address':dst,'src-port':'1024-65535','dst-port':'443'})
        item('raw-warp-tcp',RAW,chain='prerouting',action='accept',protocol='tcp',**{'in-interface':w,'src-address':dst,'dst-address':address,'src-port':'443','dst-port':'1024-65535'})
    item('drop-spoof',FILTER,chain='input',action='drop',protocol='4',**{'src-address':LOCAL+'/32','dst-address':PEER+'/32'})
    item('allow-outer',FILTER,chain='input',action='accept',protocol='4',**{'in-interface':mgmt,'src-address':LOCAL+'/32','dst-address':PEER+'/32'})
    if not legacy:
        # Mangle INPUT follows routing/DSTNAT and precedes Filter INPUT.
        # Drop all local delivery from the two pilot interfaces and spoofed
        # outer IPIP. The legitimate management IPIP continues untouched.
        # These are not Mangle accepts: no existing policy is bypassed.
        item('early-test-input',MANGLE,chain='input',action='drop',**{'in-interface':i})
        item('early-warp-input',MANGLE,chain='input',action='drop',**{'in-interface':w})
        item('early-spoof-input',MANGLE,chain='input',action='drop',protocol='4',**{'in-interface':'!'+mgmt,'src-address':LOCAL+'/32','dst-address':PEER+'/32'})
    item('output-fence',FILTER,chain='output',action='drop',**{'src-address':address,'dst-address':dst,'out-interface':'!'+w})
    item('nat',NAT,chain='srcnat',action='src-nat',protocol='tcp',**{'src-address':src,'dst-address':dst,'dst-port':'443','out-interface':w,'to-addresses':wan_src})
    # No dstnat on either test interface. Preserve all ordinary customer rules.
    item('nat-in',NAT,chain='dstnat',action='accept',**{'in-interface':i})
    item('nat-back',NAT,chain='dstnat',action='accept',**{'in-interface':w})
    # Do not bypass reverse conntrack translation: NAT accept stops later
    # destination NAT rules, not the existing connection's inverse srcnat.
    item('mangle-in',MANGLE,chain='prerouting',action='accept',**{'in-interface':i})
    item('mangle-back',MANGLE,chain='prerouting',action='accept',**{'in-interface':w})
    item('mark',MANGLE,chain='prerouting',action='mark-routing',protocol='tcp',passthrough='no',**{'in-interface':i,'src-address':src,'dst-address':dst,'dst-port':'443','new-routing-mark':t})
    item('warp-address',ADDR,address=address,network=wan_src,interface=w)
    item('test-address',ADDR,address=router+'/32',network=source,interface=i)
    item('route',ROUTE,**{'dst-address':dst,'gateway':w+'@main','routing-table':t})
    return items

def validate(j,binding):
    need((j.get('schema'),j.get('route_mode')) in ((3,'FORWARDED_IPIP_V1'),(4,'FORWARDED_IPIP_RAW_V2')) and j.get('peer')==PEER and j.get('binding')==binding,'JOURNAL_BINDING')
    tag=j.get('tag','');need(re.fullmatch('g81fc[0-9a-f]{8}',tag),'TAG')
    args=j.get('args',[]);need(len(args)==10,'JOURNAL_ARGS')
    public,server,address,endpoint,port,listen,source,router,mgmt,target=args
    need(all(len(base64.b64decode(k,validate=True))==32 for k in (public,server)),'JOURNAL_KEYS')
    need(net(address).prefixlen==32 and not ip.IPv4Interface(address).ip.is_global,'JOURNAL_PROFILE')
    need(ip.IPv4Address(endpoint).is_global and ip.IPv4Address(target).is_global and target!=endpoint,'JOURNAL_ENDPOINT')
    need(type(port) is int and 0<port<65536 and type(listen) is int and 49152<=listen<65536,'JOURNAL_PORT')
    need(net(source+'/30').subnet_of(net('198.18.0.0/15')) and ip.IPv4Address(router)==ip.IPv4Address(source)-1 and net(source+'/30')==net(router+'/30'),'JOURNAL_TEST_SOURCE')
    need(isinstance(mgmt,str) and re.fullmatch('[A-Za-z0-9_.:-]{1,128}',mgmt),'JOURNAL_MGMT')
    baseline=j.get('foreign_order')
    need(isinstance(baseline,dict) and set(baseline)==set(MENUS),'JOURNAL_ORDER')
    for ids in baseline.values():need(isinstance(ids,list) and len(ids)<=8192 and all(isinstance(x,str) and OID.fullmatch(x) for x in ids) and len(ids)==len(set(ids)),'JOURNAL_ORDER_IDS')
    wanted=plan(tag,*args,legacy=j['schema']==3);items=j.get('items',[])
    need(len(items)==len(wanted),'JOURNAL_SHAPE')
    for a,b in zip(items,wanted):
        # Recover old journals without broadening their exact identity.
        if b['label']=='ipip' and a.get('match',{}).get('keepalive')=='0s,0':
            b['match']['keepalive']='0s,0'
        need(all(a.get(k)==b[k] for k in ('label','path','match')) and type(a.get('attempted')) is bool and (a.get('id') is None or OID.fullmatch(a['id'])),'JOURNAL_ITEM')
    return items

FIELDS='chain,action,jump-target,disabled,dynamic,invalid,in-interface,out-interface,src-address,dst-address,protocol,src-port,dst-port,to-addresses,to-ports,comment,packets,hotspot'
def rules(reader,path):
    rs=p.rows(reader,path,FIELDS,['=all='])
    ids=[r.get('.id') for r in rs if not p.switch_set(r,'dynamic')]
    need(all(OID.fullmatch(x or '') for x in ids) and len(set(ids))==len(ids),'RULE_IDS')
    return rs
def foreign(reader,items):
    return {m:[r['.id'] for r in rules(reader,m) if not p.switch_set(r,'dynamic') and r['.id'] not in {a['id'] for a in items if a['path']==m}] for m in MENUS}
def dynamic_safe(rs,row,chain,items,hotspot_safe=False):
    a=row.get('action')
    if a=='passthrough':return True
    if hotspot_safe and row.get('hotspot') in ('from-client','to-client'):
        return True
    if chain=='forward':return p.nv_dynamic_forward_proof(rs,row)[0]
    if chain=='input':
        if a in ('drop','reject'):return True
        if a=='jump':return p.nv_nonaccepting_jump(rs,row.get('jump-target'))[0]
        return False
    if chain=='srcnat':
        # Matching dynamic masquerade selects sole owned WARP IPv4 address.
        return p.nv_dynamic_nat_proof(row,items['nat']['match'],'SOLE_SOURCE')[0]
    # Dynamic dstnat/mangle can change a test packet before the fences.
    return False

def fence_context(reader,by):
    devs={by['warp']['match']['name'],by['ipip']['match']['name'],by['allow-outer']['match']['in-interface']}
    hs=p.rows(reader,'/ip/hotspot/','interface,disabled')
    hp={r.get('interface') for r in hs if not p.switch_set(r,'disabled')}
    bp=p.rows(reader,'/interface/bridge/port/','interface,bridge,disabled')
    hotspot_safe=not (devs&hp) and not any(r.get('interface') in devs and r.get('bridge') in hp and not p.switch_set(r,'disabled') for r in bp)
    names={r.get('name') for r in p.rows(reader,'/interface/','name')}
    return hotspot_safe,names

def fence_groups(items):
    # Prove the earlier RAW table before relying on it in INPUT.
    for menu in (RAW,MANGLE,FILTER,NAT):
        for chain in sorted({a['match']['chain'] for a in items if a['path']==menu}):
            yield menu,chain,[a for a in reversed(items) if a['path']==menu and a['match']['chain']==chain]

def positive_protocol(value):
    # Only explicit, positive and recognized protocol identities.
    proto={'4':'ipencap','6':'tcp','17':'udp','1':'icmp','47':'gre','50':'ipsec-esp','51':'ipsec-ah'}
    v=proto.get(value,value)
    return v if v in proto.values() else None

def raw_ingress_proof(reader,by):
    # Read exact complete RAW identities and ordered active sequence. No
    # other enabled rule, dynamic or static, is accepted in this proof.
    labels=('raw-warp-tcp','raw-ipip-tcp','raw-warp-drop','raw-ipip-drop','raw-spoof')
    need(all(k in by for k in labels),'RAW_SCOPE_MISSING')
    expected=[by[k] for k in labels]
    need(all(a['attempted'] and a['id'] and OID.fullmatch(a['id']) for a in expected),'RAW_SCOPE_UNJOURNALED')
    for a in expected:check(reader,a)
    live=[r for r in rules(reader,RAW) if not p.switch_set(r,'disabled')]
    need(len(live)==len(expected) and all(r.get('chain')=='prerouting' and not p.switch_set(r,'dynamic') and not p.switch_set(r,'invalid') and r.get('.id')==a['id'] for r,a in zip(live,expected)),'RAW_INGRESS_ORDER')
    w=by['warp']['match']['name'];i=by['ipip']['match']['name']
    # Cross-check exact ingress, action and protocol even in the proof
    # function. The validated journal supplies all packet selectors.
    for label,dev in (('warp',w),('ipip',i)):
        allow=by['raw-'+label+'-tcp']['match'];drop=by['raw-'+label+'-drop']['match']
        need(allow['in-interface']==dev and allow['action']=='accept' and allow['protocol']=='tcp' and drop['in-interface']==dev and drop['action']=='drop' and set(drop)=={'chain','action','in-interface','comment'},'RAW_INGRESS_SCOPE')
    return frozenset((w,i))

def input_disjoint(row,remaining,names,raw_devs=frozenset()):
    # A dynamic predecessor can be ignored only when disjoint from every
    # still-required INPUT guard. Exact ingress works as before. The
    # verified earlier RAW gates now also prove TCP-only admission on the
    # two test interfaces. Do not infer ports after NAT or allow same/
    # unknown/negated protocols just because a port matcher is present.
    if not remaining or p.switch_set(row,'invalid'):return False
    ingress=row.get('in-interface')
    rp=positive_protocol(row.get('protocol'))
    def disjoint(a):
        f=a['match'];other=f.get('in-interface')
        if ingress and not ingress.startswith('!') and ingress in names and other and not other.startswith('!') and other in names and other!=ingress:return True
        fp=positive_protocol(f.get('protocol'))
        if rp and fp and rp!=fp:return True
        return bool(rp and rp!='tcp' and other in raw_devs and other in names)
    return all(disjoint(a) for a in remaining)

def effective_rows(reader,menu,chain,owned,by,source_proven,context=None,raw_devs=frozenset(),early_input=False):
    rs=rules(reader,menu)
    hotspot_safe,names=context if context is not None else fence_context(reader,by)
    live=[];prefix=0
    for r in rs:
        if r.get('chain')!=chain or p.switch_set(r,'disabled'):continue
        if p.switch_set(r,'dynamic'):
            if chain=='srcnat' and not source_proven:
                safe=p.nv_dynamic_nat_proof(r,by['nat']['match'],'PLAN_ONLY')[0]
            else:
                safe=dynamic_safe(rs,r,chain,by,hotspot_safe)
                # Only reason over the not-yet-proven suffix of this
                # exact ordered input block. Once order is disturbed,
                # require the complete block again, not a partial proof.
                if not safe and menu==FILTER and chain=='input':
                    rest=owned[prefix:] if prefix==len(live) else owned
                    if early_input and r.get('action')=='accept' and not p.switch_set(r,'invalid'):
                        # Every forbidden test-local packet is already
                        # dropped at the proven Mangle INPUT fence.
                        safe=True
                        emit('DYNAMIC_INPUT_EARLY_DROP_PROOF',{'protocol_class':positive_protocol(r.get('protocol')) or 'UNKNOWN','foreign_rule_unchanged':True,'mangle_input_drops':3})
                    else:safe=input_disjoint(r,rest,names,raw_devs)
                    if safe and raw_devs and not early_input and not input_disjoint(r,rest,names):
                        emit('DYNAMIC_INPUT_RAW_PROOF',{'protocol_class':positive_protocol(r.get('protocol')),'raw_tcp_only_interfaces':len(raw_devs),'required_input_guards':len(rest),'foreign_rule_unchanged':True})
            if safe:continue
        if prefix==len(live) and prefix<len(owned) and r.get('.id')==owned[prefix]['id']:
            prefix+=1
        live.append(r)
    return live

def early_input_proof(reader,by,context):
    labels=('early-spoof-input','early-warp-input','early-test-input')
    need(all(k in by for k in labels),'EARLY_INPUT_SCOPE_MISSING')
    owned=[by[k] for k in labels]
    need(all(a['attempted'] and a['id'] and OID.fullmatch(a['id']) for a in owned),'EARLY_INPUT_UNJOURNALED')
    for a in owned:check(reader,a)
    w=by['warp']['match']['name'];i=by['ipip']['match']['name'];mgmt=by['allow-outer']['match']['in-interface']
    for label,dev in (('early-warp-input',w),('early-test-input',i)):
        f=by[label]['match']
        need(by[label]['path']==MANGLE and f['chain']=='input' and f['action']=='drop' and f['in-interface']==dev and set(f)=={'chain','action','in-interface','comment'},'EARLY_INPUT_SCOPE')
    a=owned[0];f=a['match']
    need(a['path']==MANGLE and f['chain']=='input' and f['action']=='drop' and f['protocol']=='4' and f['in-interface']=='!'+mgmt and f['src-address']==LOCAL+'/32' and f['dst-address']==PEER+'/32' and set(f)=={'chain','action','in-interface','protocol','src-address','dst-address','comment'},'EARLY_SPOOF_SCOPE')
    live=effective_rows(reader,MANGLE,'input',owned,by,False,context)
    need(order_good(live,owned) and all(not p.switch_set(r,'invalid') and not p.switch_set(r,'dynamic') for r in live[:3]),'EARLY_INPUT_ORDER')
    return True

def order_good(live,owned):
    return [r.get('.id') for r in live[:len(owned)]]==[a['id'] for a in owned]

def order_diag(menu,chain,live,owned,phase):
    labels={a['id']:a['label'] for a in owned}
    allowed={'accept','drop','reject','jump','return','passthrough','fasttrack-connection','src-nat','dst-nat','masquerade','redirect','mark-connection','mark-routing','mark-packet','log','notrack'}
    summary=[]
    for r in live[:len(owned)+3]:
        if r.get('.id') in labels:summary.append({'owned':labels[r['.id']]})
        else:summary.append({'foreign_action':r.get('action') if r.get('action') in allowed else 'OTHER',
            'dynamic':p.switch_set(r,'dynamic'),'invalid':p.switch_set(r,'invalid'),
            'has_ingress_match':bool(r.get('in-interface')),'has_protocol_match':bool(r.get('protocol')),
            'protocol_class':positive_protocol(r.get('protocol')) or 'UNKNOWN',
            'has_dst_port':bool(r.get('dst-port'))})
    emit('ORDER_DIAGNOSTIC',{'menu':menu,'chain':chain,'phase':phase,
        'expected_owned':len(owned),'leading_owned':sum(r.get('.id') in labels for r in live[:len(owned)]),
        'effective_prefix':summary})

def staged_identity(reader,a):
    need(a.get('attempted') and a.get('id') and OID.fullmatch(a['id']),'GUARD_UNJOURNALED')
    r=check(reader,a,False)
    need(not p.switch_set(r,'disabled'),'GUARD_DISABLED')
    return r

def stage_order(reader,call,items,baseline):
    # No addresses assigned and no forwarding interfaces enabled. Never
    # move a foreign/static/dynamic rule: only an exact journaled pilot
    # rule may be moved, to a static same-chain destination.
    by={a['label']:a for a in items}
    for label in ('warp','ipip'):
        a=by[label];need(a.get('attempted') and a.get('id') and p.on(check(reader,a,False).get('disabled')),'GUARD_STAGE_INTERFACE_ACTIVE')
    need(not any(a['attempted'] for a in items if a['path'] in (ADDR,ROUTE)),'GUARD_STAGE_ADDRESS_PRESENT')
    need(foreign(reader,items)==baseline,'FOREIGN_STATIC_ORDER_DRIFT')
    context=fence_context(reader,by);raw_devs=frozenset();early=False
    for menu,chain,owned in fence_groups(items):
        for a in owned:staged_identity(reader,a)
        live=effective_rows(reader,menu,chain,owned,by,False,context,raw_devs,early)
        if order_good(live,owned):
            if menu==RAW:raw_devs=raw_ingress_proof(reader,by)
            if menu==MANGLE and chain=='input':early=early_input_proof(reader,by,context)
            continue
        order_diag(menu,chain,live,owned,'INITIAL')
        ids={a['id'] for a in owned}
        need(all(sum(r.get('.id')==a['id'] for r in live)==1 for a in owned),'GUARD_MISSING')
        # An unproven dynamic rule cannot be made safe by assuming it is
        # movable or by ignoring it. If the obstruction remains after
        # exact static reordering, REVIEW and cleanup without activation.
        moved=0
        static=[r for r in live if not p.switch_set(r,'dynamic')]
        if order_good(static,owned):
            emit('ORDER_REPAIR',{'menu':menu,'chain':chain,'owned_moves':0,
                'foreign_static_order_unchanged':True,'order_proven':False})
            raise ValueError('GUARD_DYNAMIC_ORDER_UNPROVEN')
        for a in reversed(owned):
            need(foreign(reader,items)==baseline,'FOREIGN_STATIC_ORDER_DRIFT')
            staged_identity(reader,a)
            current=[r for r in rules(reader,menu) if r.get('chain')==chain and
                not p.switch_set(r,'dynamic') and not p.switch_set(r,'disabled')]
            need(current and sum(r.get('.id')==a['id'] for r in current)==1,'GUARD_MOVE_IDENTITY')
            anchor=current[0]
            need(OID.fullmatch(anchor.get('.id','')) and
                (anchor['.id'] in ids or anchor['.id'] in baseline[menu]),'GUARD_MOVE_ANCHOR')
            if anchor['.id']==a['id']:continue
            call(p.cmd(menu,'move',{'.id':a['id'],'destination':anchor['.id']}))
            staged_identity(reader,a)
            need(foreign(reader,items)==baseline,'FOREIGN_STATIC_ORDER_DRIFT')
            moved+=1
        live=effective_rows(reader,menu,chain,owned,by,False,context,raw_devs,early)
        order_diag(menu,chain,live,owned,'AFTER_OWNED_MOVE')
        emit('ORDER_REPAIR',{'menu':menu,'chain':chain,'owned_moves':moved,
            'foreign_static_order_unchanged':True,'order_proven':order_good(live,owned)})
        need(order_good(live,owned),'GUARD_ORDER_UNPROVEN')
        if menu==RAW:raw_devs=raw_ingress_proof(reader,by)
        if menu==MANGLE and chain=='input':early=early_input_proof(reader,by,context)
    return order(reader,items,baseline,False)

def order(reader,items,baseline,source_proven):
    by={a['label']:a for a in items}
    need(foreign(reader,items)==baseline,'FOREIGN_STATIC_ORDER_DRIFT')
    if source_proven:
        w=by['warp']['match']['name']
        ar=[r for r in p.rows(reader,ADDR,'address,interface,actual-interface,disabled') if r.get('interface')==w or r.get('actual-interface')==w]
        need(len(ar)==1 and ar[0].get('address')==by['warp-address']['match']['address'] and not p.switch_set(ar[0],'disabled'),'WARP_SOLE_SOURCE_DRIFT')
    context=fence_context(reader,by);raw_devs=raw_ingress_proof(reader,by);early=early_input_proof(reader,by,context)
    for menu,chain,owned in fence_groups(items):
        live=effective_rows(reader,menu,chain,owned,by,source_proven,context,raw_devs,early)
        if not order_good(live,owned):
            order_diag(menu,chain,live,owned,'GUARD_REVIEW')
            raise ValueError('GUARD_ORDER')
    return True

def select_check(reader,base_journal,target,source,router,profile,endpoint,mgmt):
    from durable_router_stage import Store
    j=Store(base_journal.path.parent).load()
    need(j and not j.get('pending'),'BASE_JOURNAL_PENDING')
    pi=stage.prefix_items(7,j);stage.port_items(j)
    dst=ip.IPv4Address(target)
    for a in pi:
        if a['kind']=='ROUTE':
            n=net(a['fields']['dst-address'])
            need(not n.prefixlen or dst not in n,'GENIUS_PREFIX_OVERLAP')
    need(443 not in port_config81.PORTS,'GENIUS_PORT_OVERLAP')
    # Check all configured network/address collisions before creating any
    # connected route or assigning the WARP profile address.
    addrs=p.rows(reader,ADDR,'address,interface,actual-interface,disabled')
    routes=p.rows(reader,ROUTE,'dst-address,routing-table,active,disabled,immediate-gw,gateway')
    for x in (source,router,str(ip.IPv4Interface(profile).ip)):
        a=ip.IPv4Address(x)
        need(p.nondefault_covering(addrs,a,'address')==(0,0) and p.nondefault_covering(routes,a,'dst-address')==(0,0),'TEST_SOURCE_COLLISION')
    need(not any(r.get('local-address')==PEER or r.get('remote-address')==LOCAL for r in p.rows(reader,IPIP,'name,local-address,remote-address')),'IPIP_PAIR_COLLISION')
    need(not any(not p.switch_set(r,'disabled') for r in rules(reader,RAW)),'RAW_POLICY_REVIEW')
    need(not any(r.get('action')=='fasttrack-connection' and not p.switch_set(r,'disabled') for r in rules(reader,FILTER)),'FASTTRACK_REVIEW')
    # Existing active routing rules could defeat the exact synthetic mark.
    need(not any(not p.switch_set(r,'disabled') and not p.switch_set(r,'dynamic') for r in p.rows(reader,p.RULE,'disabled,dynamic')),'ROUTING_RULE_REVIEW')
    # Check actual management interface for outer traffic, not hardcoded name.
    outer=p.best_route(routes,LOCAL)
    need(len(outer)==1 and outer[0].get('immediate-gw','').rsplit('%',1)[-1] in (mgmt,LOCAL) and (mgmt in outer[0].get('gateway','') or mgmt in outer[0].get('immediate-gw','')),'MANAGEMENT_ROUTE_REVIEW')
    need(p.best_route(routes,endpoint) and p.best_route(routes,target),'MAIN_ROUTE_REVIEW')
    return [p.best_route(routes,x) for x in (LOCAL,target,endpoint)]

def cleanup(j,journal,binding,reader,call):
    items=validate(j,binding);by={a['label']:a for a in items};removed=0
    # Stop both paths first, leaving all fences in place. After an uncertain
    # API reply this is repeated using the exact journal on reconnect.
    for label in ('ipip','warp'):
        a=by[label]
        if not a['attempted']:continue
        r=fieldrow(reader,a['path'],a)
        if r is None:continue
        need(cleanup_match(a,r),'CLEANUP_INTERFACE_IDENTITY')
        if not p.on(r.get('disabled')):
            call(p.cmd(a['path'],'set',{'.id':r['.id'],'disabled':'yes'}))
        row=fieldrow(reader,a['path'],a)
        need(cleanup_match(a,row) and p.on(row.get('disabled')),'CLEANUP_DISABLE')
    # Verify all attempted resources before deleting. Do not delete any
    # named interface or table with unexpected foreign dependencies.
    for a in items:
        if a['attempted']:
            r=fieldrow(reader,a['path'],a)
            need(r is None or cleanup_match(a,r),'CLEANUP_OWNERSHIP')
    for a in reversed(items):
        if not a['attempted']:continue
        r=fieldrow(reader,a['path'],a)
        if r:
            need(cleanup_match(a,r),'CLEANUP_DRIFT')
            if a['path'] in (WG,IPIP):
                name=a['match']['name']
                for path,fs in ((ADDR,'interface,actual-interface'),(PEERS,'interface'),('/interface/bridge/port/','interface'),('/interface/list/member/','interface,dynamic'),(FILTER,'in-interface,out-interface'),(NAT,'in-interface,out-interface'),(MANGLE,'in-interface,out-interface'),(RAW,'in-interface,out-interface')):
                    for row in p.rows(reader,path,fs):
                        relevant=any(v.lstrip('!')==name for k,v in row.items() if k in ('interface','actual-interface','in-interface','out-interface'))
                        need(not relevant or (path=='/interface/list/member/' and p.switch_set(row,'dynamic')),'CLEANUP_FOREIGN_REFERENCE')
                need(not any(name in r.get(k,'') for r in p.rows(reader,ROUTE,'gateway,immediate-gw') for k in ('gateway','immediate-gw')),'CLEANUP_ROUTE_REFERENCE')
            if a['path']==WG:
                need(p.orphan_wg_proven({'items':[{'attempted':True}]+[{'attempted':False}]*4},a,dict(r,disabled='true'),reader),'CLEANUP_WG_DEPENDENCIES')
            if a['path']==TABLE:
                name=a['match']['name']
                need(not any(x.get('routing-table')==name for x in p.rows(reader,ROUTE,'routing-table')),'CLEANUP_TABLE_REFERENCE')
                need(not any(x.get(k)==name for x in p.rows(reader,MANGLE,'routing-mark,new-routing-mark') for k in ('routing-mark','new-routing-mark')),'CLEANUP_TABLE_MARK')
            call(p.cmd(a['path'],'remove',{'.id':r['.id']}))
            need(fieldrow(reader,a['path'],a) is None,'CLEANUP_READBACK')
            removed+=1
        a['attempted']=False;journal.save(j)
    need(not any(fieldrow(reader,a['path'],a) for a in items),'CLEANUP_REMAINING')
    same=foreign(reader,items)==j['foreign_order']
    journal.path.unlink()
    emit('CLEANUP',{'removed':removed,'remaining':0,'foreign_static_order_unchanged':same,'router':'OPSS'})
    need(same,'FOREIGN_ORDER_CHANGED')

def rpc(sock,mode):
    need(mode in PHASES,'RELAY_MODE')
    sock.sendall((mode+'\n').encode())
    f=sock.makefile('rb');data=f.readline(1025);f.close()
    need(len(data)<=1024 and data.endswith(b'\n'),'RELAY_REPLY')
    d=json.loads(data)
    need(d.get('mode')==mode and all(type(d.get(k)) is int and 0<=d[k]<=256 for k in ('sent','received')) and type(d.get('tls')) is bool and type(d.get('returncode')) is int,'RELAY_SCHEMA')
    return d

def disabled_flag(row):
    # RouterOS print projection omits unset properties; flag booleans can
    # also appear as an empty *present* value. Only interpret this flag
    # after exact object identification. Never normalize an unknown value.
    if 'disabled' not in row:return False,'ABSENT'
    value=row['disabled']
    if value in ('false','no'):return False,'FALSE'
    if value in ('true','yes'):return True,'TRUE'
    if value=='':return True,'PRESENT_FLAG'
    raise ValueError('OUTAGE_DISABLED_FLAG_UNKNOWN')

def require_disabled(item,row,expected,phase):
    actual,form=disabled_flag(row)
    emit('OUTAGE_STATE_READBACK',{'phase':phase,'object':item['label'],'disabled':actual,'flag_form':form,'expected_disabled':expected})
    need(actual is expected,'OUTAGE_DISABLED_UNPROVEN' if expected else 'OUTAGE_ENABLED_UNPROVEN')
    return actual

def packet_counter(row,zero_if_absent=False):
    if 'packets' not in row:
        # New rule counters sometimes omit zero. Never treat a missing
        # counter as a successful negative-phase return/send proof.
        need(zero_if_absent,'OUTAGE_PACKET_COUNTER_MISSING')
        return 0
    v=row['packets']
    need(isinstance(v,str) and re.fullmatch('[0-9]+',v),'OUTAGE_PACKET_COUNTER_FORMAT')
    return int(v)

def owned_packet_counter(reader,item,zero_if_absent=False):
    row=check(reader,item)
    if 'packets' not in row:
        # Some ROS print projections expose counters only in stats mode.
        # Correlate the stats row to the already verified exact object.
        comment=item['match']['comment']
        stats=p.rows(reader,item['path'],'comment,packets',['=stats=','?comment='+comment])
        statrow=exact.one(stats,'comment',comment)
        need(statrow is not None and statrow.get('.id')==item['id'],'OUTAGE_STATS_IDENTITY')
        row=statrow
    return packet_counter(row,zero_if_absent)

def owned_toggle(reader,call,j,journal,item,disabled):
    # Only the already-created test route or peer, never the production
    # interface or routing table. Cleanup accepts either enabled state.
    need((item['label'],item['path']) in (('route',ROUTE),('peer',PEERS)) and
         item.get('attempted') and OID.fullmatch(item.get('id') or '') and
         sum(a is item for a in j['items'])==1 and type(disabled) is bool,'OUTAGE_TOGGLE_SCOPE')
    row=check(reader,item,False)
    require_disabled(item,row,not disabled,'BEFORE_TOGGLE')
    j['outage_intent']={'label':item['label'],'disabled':disabled};journal.save(j)
    call(p.cmd(item['path'],'set',{'.id':item['id'],'disabled':'yes' if disabled else 'no'}))
    row=check(reader,item,False)
    require_disabled(item,row,disabled,'AFTER_TOGGLE')
    j.pop('outage_intent');journal.save(j)

def phase_evidence(mode,result,before,after):
    need(mode in PHASES and result.get('mode')==mode and type(result.get('sent')) is int and result['sent']>0,'OUTAGE_NO_TEST_PACKETS')
    need(len(before)==len(after)==6,'OUTAGE_COUNTER_SHAPE')
    delta=[b-a for a,b in zip(before,after)]
    # A disabled peer may reset its byte counters, so compare only filter
    # and raw counters in negative phases.
    need(all(d>=0 for d in delta[2:]) and delta[2]>0,'OUTAGE_INGRESS_UNPROVEN')
    detail=dict(phase=mode,tls_public_ipv4=result['tls'],curl_returncode=result['returncode'],
        synthetic_sent=result['sent'],synthetic_return=result['received'],
        raw_ingress_packets=delta[2],forward_send_packets=delta[3],
        forward_return_packets=delta[4],forward_drop_packets=delta[5])
    if mode in ('UP','RECOVERED'):
        detail.update(warp_rx_delta=delta[0],warp_tx_delta=delta[1])
        emit('PACKET_READBACK',detail)
        need(result['tls'] is True and result['returncode']==0 and result['received']>0 and all(d>0 for d in delta[:5]),'FORWARDED_TLS_UNPROVEN')
    else:
        # Connection refusal or timeout, plus router ingress attribution.
        # No returned TCP packet, no admitted return. Route failure may
        # drop before FORWARD; peer failure must target only the owned WG.
        emit('OUTAGE_PACKET_READBACK',detail)
        need(result['tls'] is False and result['returncode'] in (7,28) and result['received']==0 and delta[4]==0,'OUTAGE_UNEXPECTED_RETURN')
        if mode=='ROUTE_DOWN':need(delta[3]==0,'OUTAGE_ROUTE_SEND')
        else:need(delta[3]>0,'OUTAGE_PEER_PATH_UNPROVEN')
    return detail

def job(version,peer,binding,base_journal,reader,call):
    need(version==7 and peer==PEER,'PEER_SCOPE')
    journal=Journal(base_journal.path.with_name('r81-warp-router-pilot.json'))
    old=journal.load()
    if old:
        cleanup(old,journal,binding,reader,call)
        emit('RECOVERY_ONLY',True);return False
    cfg=configparser.ConfigParser(interpolation=None,strict=True)
    cfg.read(Path(os.environ['CREDENTIALS_DIRECTORY'])/'warp-profile')
    address=str(ip.IPv4Interface(cfg['Interface']['Address'].split(',')[0].strip()))
    private=cfg['Interface']['PrivateKey'];public=p.pub(private);server=cfg['Peer']['PublicKey']
    data=json.loads((HERE/'canary.json').read_text());target=data['target'];endpoint=data['endpoint'];source=data['source'];router=data['router']
    need(443 not in data['genius_ports'],'GENIUS_PORT_OVERLAP')
    port=int(cfg['Peer']['Endpoint'].rsplit(':',1)[1])
    p.topology(reader,endpoint)
    ar=[r for r in p.rows(reader,ADDR,'address,interface,actual-interface,disabled') if r.get('address')==PEER+'/32' and not p.switch_set(r,'disabled')]
    need(len(ar)==1 and ar[0].get('interface')==ar[0].get('actual-interface'),'MANAGEMENT_ADDRESS')
    mgmt=ar[0]['interface']
    need(any(r.get('name')==mgmt and not p.switch_set(r,'disabled') and p.on(r.get('running')) and r.get('type')=='wg' for r in p.rows(reader,'/interface/','name,type,running,disabled')),'MANAGEMENT_IFACE')
    baseline_paths=select_check(reader,base_journal,target,source,router,address,endpoint,mgmt)
    wg=p.rows(reader,WG,'name,public-key,listen-port')
    need(not any(r.get('public-key')==public for r in wg),'WARP_PROFILE_ACTIVE')
    used={r.get('listen-port') for r in wg};listen=next(n for n in range(49152+secrets.randbelow(12000),65536) if str(n) not in used)
    tag='g81fc'+secrets.token_hex(4);args=[public,server,address,endpoint,port,listen,source,router,mgmt,target]
    items=plan(tag,*args);by={a['label']:a for a in items};baseline=foreign(reader,items)
    need(not any(fieldrow(reader,a['path'],a) for a in items),'OBJECT_COLLISION')
    j={'schema':4,'route_mode':'FORWARDED_IPIP_RAW_V2','peer':peer,'binding':binding,'tag':tag,'args':args,'items':items,'foreign_order':baseline}
    validate(j,binding);journal.save(j)
    emit('PLAN',{'router':'OPSS','resources':len(items),'ipv4_only':True,'source_isolated':True,'genius_port_overlap':False,'customer_forwarding':False})
    interrupted=False;result=False;step='ADD'
    try:
        for a in items:
            step='ADD_'+a['label'];f=dict(a['match'])
            if a['path']==WG:
                del f['public-key'];f.update({'private-key':private,'disabled':'yes'})
            if a['path']==IPIP:f=ipip_add_fields(a)
            if a['path'] in MENUS:
                first=next((r for r in rules(reader,a['path']) if r.get('chain')==f['chain'] and not p.switch_set(r,'dynamic')),None)
                if first:f['place-before']=first['.id']
            if a['label']=='warp-address':stage_order(reader,call,items,baseline)
            a['attempted']=True;journal.save(j)
            rows=call(p.cmd(a['path'],'add',f))
            ret=[r.get('ret') for r in rows if OID.fullmatch(r.get('ret',''))]
            if len(ret)==1:a['id']=ret[0];journal.save(j)
            if a['path']==IPIP:
                step='UNSET_ipip_keepalive';r=finish_ipip(reader,call,a,j,journal)
            else:r=check(reader,a,False)
            a['id']=r['.id'];journal.save(j)
            if a['path'] in (WG,IPIP):need(p.on(r.get('disabled')),'INTERFACE_NOT_DISABLED')
        step='VERIFY_FENCES'
        w=by['warp']['match']['name'];i=by['ipip']['match']['name'];t=by['table']['match']['name']
        ar=[r for r in p.rows(reader,ADDR,'address,interface,actual-interface') if r.get('interface')==w or r.get('actual-interface')==w]
        need(len(ar)==1 and ar[0].get('address')==address,'WARP_SOLE_SOURCE')
        order(reader,items,baseline,True)
        emit('RAW_INGRESS_PROOF',{'exact_owned':5,'temporary_interfaces':2,'ipv4_tcp_only':True,'foreign_active_raw':0})
        emit('EARLY_INPUT_PROOF',{'exact_owned_drops':3,'mangle_before_filter':True,'temporary_interfaces':2,'foreign_rule_unchanged':True})
        for path,fields in (('/interface/bridge/port/','interface'),('/interface/list/member/','interface,dynamic')):
            need(not any(r.get('interface') in (w,i) and not (path.endswith('/member/') and p.switch_set(r,'dynamic')) for r in p.rows(reader,path,fields)),'TEST_INTERFACE_MEMBERSHIP')
        for label in ('warp','ipip'):
            a=by[label];call(p.cmd(a['path'],'set',{'.id':a['id'],'disabled':'no'}));check(reader,a)
            order(reader,items,baseline,True)
        step='HANDSHAKE'
        for _ in range(20):
            q=check(reader,by['peer'])
            if p.fresh_peer(q,endpoint,port):break
            time.sleep(2)
        else:raise ValueError('HANDSHAKE_TIMEOUT')
        def guard(mode='UP'):
            route_down=mode=='ROUTE_DOWN';peer_down=mode=='PEER_DOWN'
            need(not any(r.get('action')=='fasttrack-connection' and not p.switch_set(r,'disabled') for r in rules(reader,FILTER)),'FASTTRACK_DRIFT')
            order(reader,items,baseline,True)
            for a in items:
                expected_disabled=(a['label']=='route' and route_down) or (a['label']=='peer' and peer_down)
                r=check(reader,a,not expected_disabled)
                if a['label'] in ('route','peer'):require_disabled(a,r,expected_disabled,mode)
            route=check(reader,by['route'],not route_down)
            if route_down:need(disabled_flag(route)[0] and not p.switch_set(route,'active'),'OUTAGE_ROUTE_STILL_ACTIVE')
            else:need(p.switch_set(route,'active') and route.get('immediate-gw') in (w,w+'@main',target+'%'+w),'WARP_ROUTE_INACTIVE')
            # No alternate peer or route exists in the dedicated test table.
            peers=p.rows(reader,PEERS,'interface,disabled')
            need([r.get('.id') for r in peers if r.get('interface')==w]==[by['peer']['id']],'OUTAGE_OTHER_PEER')
            rs=p.rows(reader,ROUTE,'dst-address,routing-table,active,disabled,immediate-gw,gateway')
            need([r.get('.id') for r in rs if r.get('routing-table')==t]==[by['route']['id']],'OUTAGE_OTHER_ROUTE')
            need([p.best_route(rs,x) for x in (LOCAL,target,endpoint)]==baseline_paths,'MAIN_PATH_DRIFT')
            src_routes=p.best_route(rs,source)
            need(len(src_routes)==1 and src_routes[0].get('dst-address')==source+'/32' and i in src_routes[0].get('immediate-gw',''),'IPIP_RETURN_ROUTE')
        def measure(mode,initial=False):
            q=check(reader,by['peer'],mode!='PEER_DOWN')
            return [p.counter(q,'rx'),p.counter(q,'tx'),*(owned_packet_counter(reader,by[k],zero_if_absent=(initial and mode=='UP') or k=='drop-ipip-in') for k in COUNTERS)]
        def probe(mode):
            guard(mode);before=measure(mode,True)
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
                s.settimeout(45);s.connect(str(HERE/'relay.sock'))
                proof=rpc(s,mode)
            after=measure(mode);guard(mode)
            phase_evidence(mode,proof,before,after)
        step='FORWARDED_TLS_UP';probe('UP')
        step='ROUTE_DOWN'
        owned_toggle(reader,call,j,journal,by['route'],True)
        probe('ROUTE_DOWN')
        step='ROUTE_RESTORE'
        owned_toggle(reader,call,j,journal,by['route'],False)
        for _ in range(6):
            r=check(reader,by['route'])
            if p.switch_set(r,'active'):break
            time.sleep(1)
        else:raise ValueError('OUTAGE_ROUTE_RESTORE_INACTIVE')
        guard()
        step='PEER_DOWN'
        owned_toggle(reader,call,j,journal,by['peer'],True)
        probe('PEER_DOWN')
        step='PEER_RESTORE'
        owned_toggle(reader,call,j,journal,by['peer'],False)
        for _ in range(20):
            if p.fresh_peer(check(reader,by['peer']),endpoint,port):break
            time.sleep(2)
        else:raise ValueError('RECOVERY_HANDSHAKE_TIMEOUT')
        step='FORWARDED_TLS_RECOVERED';probe('RECOVERED')
        emit('OUTAGE_RECOVERY_PROOF',{'router':'OPSS','route_loss_blocked':True,'peer_disabled_blocked':True,'tls_recovered':True,'synthetic_ipv4_only':True,'production_activated':False})
        result=True
    except (TimeoutError,ConnectionError,OSError):
        interrupted=True;emit('STAGE_REVIEW',{'stage':step,'reason':'CONNECTION_INTERRUPTED'});raise
    except Exception as e:
        emit('STAGE_REVIEW',{'stage':step,'reason':code(e)});result=False
    finally:
        if not interrupted:cleanup(j,journal,binding,reader,call)
    return result is True

# Minimal, bounded IPv4/TCP relay. No host route, firewall, peer or forwarding
# setting is changed. WireGuard authenticates the exact IPIP outer peers.
def ipv4_packet(buf):
    if len(buf)<20 or buf[0]!=0x45:return None
    n=int.from_bytes(buf[2:4],'big')
    if n<20 or n!=len(buf) or int.from_bytes(buf[6:8],'big')&0x3fff:return None
    return (str(ip.IPv4Address(buf[12:16])),str(ip.IPv4Address(buf[16:20])),buf[9],buf[20:])
def tcp_scope(buf,source,target,reply,ports):
    pkt=ipv4_packet(buf)
    if not pkt:return False
    a,b,proto,t=pkt
    if proto!=6 or len(t)<20 or (t[12]>>4)<5 or (t[12]>>4)*4>len(t):return False
    sport,dport=struct.unpack('!HH',t[:4])
    if reply:return (a,b,sport)==(target,source,443) and dport in ports
    if (a,b,dport)!=(source,target,443) or sport<1024:return False
    if sport not in ports:
        if len(ports)>=4 or not(t[13]&2) or t[13]&16:return False
        ports.add(sport)
    return True

def tun_create(ns,source,target):
    run('ip','netns','add',ns)
    try:
        with open('/proc/self/ns/net','rb') as original,open('/run/netns/'+ns,'rb') as other:
            os.setns(other.fileno(),os.CLONE_NEWNET)
            fd=None
            try:
                fd=os.open('/dev/net/tun',os.O_RDWR|os.O_NONBLOCK|os.O_CLOEXEC)
                fcntl.ioctl(fd,0x400454ca,struct.pack('16sH22x',b'g81test',0x0001|0x1000))
            finally:os.setns(original.fileno(),os.CLONE_NEWNET)
        run('ip','-n',ns,'-4','addr','add',source+'/32','dev','g81test')
        run('ip','-n',ns,'link','set','g81test','mtu','1200','up')
        run('ip','-n',ns,'-4','route','add',target+'/32','dev','g81test','src',source)
        need({r['ifname'] for r in json.loads(run('ip','-n',ns,'-j','link','show'))}=={'lo','g81test'},'NAMESPACE_SCOPE')
        return fd
    except BaseException:
        if 'fd' in locals() and fd is not None:os.close(fd)
        run('ip','netns','del',ns);raise

def relay(ns,fd,tx,rx,source,target,mode):
    need(mode in PHASES,'RELAY_MODE')
    ports=set();sent=received=0
    localport=53000+PHASES.index(mode)
    connect,max_time=('5','9') if mode in ('ROUTE_DOWN','PEER_DOWN') else ('8','18')
    args=['ip','netns','exec',ns,'curl','-4','-fsS','--noproxy','*','--proto','=https','--local-port',str(localport),'--connect-timeout',connect,'--max-time',max_time,'--max-filesize','128','--resolve',f'{HOST}:443:{target}',f'https://{HOST}/']
    with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as child:
        try:
            end=time.monotonic()+22
            while child.poll() is None and time.monotonic()<end:
                ready,_,_=select.select([fd,rx],[],[],.1)
                for f in ready:
                    if f==fd:
                        data=os.read(fd,2048)
                        if len(data)>=24 and int.from_bytes(data[20:22],'big')==localport and tcp_scope(data,source,target,False,ports):
                            need(sent<256,'PACKET_LIMIT');tx.send(data);sent+=1
                    else:
                        data,addr=rx.recvfrom(65535)
                        if len(addr)<3 or addr[2]!=socket.PACKET_HOST:continue
                        outer=ipv4_packet(data)
                        if outer and outer[:3]==(PEER,LOCAL,4) and tcp_scope(outer[3],source,target,True,ports):
                            need(received<256,'PACKET_LIMIT');os.write(fd,outer[3]);received+=1
            if child.poll() is None:child.kill()
            body=child.communicate(timeout=2)[0]
            tls=False
            if child.returncode==0:
                try:tls=ip.IPv4Address(body.decode().strip()).is_global
                except (ValueError,UnicodeError):pass
            return dict(mode=mode,sent=sent,received=received,tls=tls,returncode=child.returncode)
        finally:
            if child.poll() is None:child.kill();child.wait()

def worker():
    exact.TARGETS[7]=('OPSS',PEER,'unused');exact.exchange=canary_exchange;exact.retry_lock=p.pilot_lock
    need(exact.run_v7(job),'FORWARD_CANARY_REVIEW')
    print(MARKER,flush=True)

def root():
    need(os.geteuid()==0 and hasattr(os,'setns') and Path('/dev/net/tun').exists(),'HOST_TUN_CAPABILITY')
    cfg=safe_profile();endpoint=resolve4(cfg['Peer']['Endpoint'].rsplit(':',1)[0].strip('[]'))
    target=resolve4(HOST);need(target!=endpoint,'TARGET_ENDPOINT_OVERLAP')
    ports=port_config81.current_ports();need(443 not in ports,'GENIUS_PORT_OVERLAP')
    need(any(r[1:4]==('OPSS',PEER,DEV) and r[4] is not None and r[4]<180 for r in v7()) and route_ok(7,PEER,DEV),'OPSS_NOT_READY')
    base=ip.IPv4Address(int(ip.IPv4Address('198.18.0.0'))+4*secrets.randbelow(32768));router=str(base+1);source=str(base+2)
    ns='g81fc-'+secrets.token_hex(4)
    with p.profile_lock(), tempfile.TemporaryDirectory(prefix='g81fc-',dir='/run') as tmp, socket.socket(socket.AF_INET,socket.SOCK_RAW,4) as tx, socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,0) as rx:
        p.check_profile_journals()
        tx.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,DEV.encode()+b'\0');tx.bind((LOCAL,0));tx.connect((PEER,0))
        rx.setblocking(False)
        d=Path(tmp);d.chmod(0o755)
        for f in HERE.glob('*.py'):shutil.copyfile(f,d/f.name);(d/f.name).chmod(0o644)
        (d/'canary.json').write_text(json.dumps(dict(endpoint=endpoint,target=target,source=source,router=router,genius_ports=list(ports))));(d/'canary.json').chmod(0o644)
        fd=tun_create(ns,source,target);relay_ok=[]
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as srv:
                srv.bind(str(d/'relay.sock'));u=pwd.getpwnam('geniusautovpn5');os.chown(d/'relay.sock',0,u.pw_gid);os.chmod(d/'relay.sock',0o660);srv.listen(1);srv.settimeout(1)
                stop=threading.Event()
                def serve():
                    try:
                        for phase in PHASES:
                            while not stop.is_set():
                                try:c,_=srv.accept();break
                                except TimeoutError:continue
                            else:return
                            with c:
                                c.settimeout(5);pid,uid,gid=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                                with c.makefile('rb') as request:
                                    mode=request.readline(16)
                                need(uid==u.pw_uid and mode==(phase+'\n').encode(),'RELAY_CALLER')
                                need(route_ok(7,PEER,DEV),'MANAGEMENT_ROUTE_DRIFT')
                                if phase=='UP':rx.bind((DEV,0x0800))
                                result=relay(ns,fd,tx,rx,source,target,phase)
                                relay_ok.append((phase,result.get('tls') is True))
                                c.sendall((json.dumps(result)+'\n').encode())
                    except Exception as e:emit('HOST_RELAY_REVIEW',code(e))
                thread=threading.Thread(target=serve,daemon=True);thread.start()
                args=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=LoadCredential=warp-profile:'+str(PROFILE),'--property=RuntimeMaxSec=1200s','/usr/bin/python3','-B',str(d/Path(__file__).name),'--worker']
                try:
                    passed=False
                    with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1) as proc:
                        for line in proc.stdout:
                            line=line.rstrip('\r\n')
                            if line.startswith(('R81_DDOS_FORWARD_','R81_WARP_ROUTER_LOCK_','R81_WARP_ROUTER_PROFILE_','R81_EXACT_CLEANUP_API_CONNECTED=')):print(line,flush=True)
                            passed|=line==MARKER
                        need(proc.wait(timeout=15)==0 and passed and relay_ok==[(phase,phase in ('UP','RECOVERED')) for phase in PHASES],'CANARY_REVIEW')
                finally:stop.set();thread.join(timeout=25)
                need(not thread.is_alive(),'RELAY_STILL_RUNNING')
        finally:
            os.close(fd);run('ip','netns','del',ns)
            emit('HOST_CLEANUP',{'namespace_removed':True,'production_routes_edited':False,'production_firewall_edited':False})
    print(MARKER,flush=True)

if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:]==['--worker']:worker()
        else:need(not sys.argv[1:],'ARGUMENTS');root()
    except Exception as e:emit('REVIEW',code(e));sys.exit(1)
    finally:
        if '--worker' not in sys.argv:print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; VPN_SERVICE_RESTARTS=0; IPV6_CONFIGURATION_WRITES=0; NEW_WARP_REGISTRATIONS=0; PRODUCTION_DDOS_ACTIVATION=NO',flush=True)
