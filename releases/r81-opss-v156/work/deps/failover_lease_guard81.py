"""R81 reboot-safe WAN permission lease and deterministic production intent.

The controller's timed admission lists are NOT the guard's policy store.
A permanent, independently namespaced copy defines selected destinations.
WAN fallback is allowed only while a router-local, short-lived source
lease exists. The guard stays enabled even during fallback and reboot.
This module constructs intents and scripts, never writes a router.
"""
import hashlib,ipaddress,json,re
from r8125_disabled_stage import exact_ports

PERIOD=3
MISSES=3
LEASE=8
MARKER='G81HEALTHPROBE'
PATHS={'FILTER':'/ip/firewall/filter/','MANGLE':'/ip/firewall/mangle/',
       'LIST':'/ip/firewall/address-list/','SCHED':'/system/scheduler/'}

def need(ok,why):
    if not ok:raise ValueError(why)

def digest(v,n=12):
    return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:n]

def net(value):
    a=ipaddress.IPv4Network(value)
    need(a.prefixlen>0,'GUARD_NETWORK')
    return str(a)

def tag_for(identity,version,pilot=False):
    need(version in (6,7) and isinstance(identity,str) and len(identity)>0,'GUARD_BINDING')
    return ('g81lp' if pilot else 'g81fg')+digest([version,identity])

def check_tag(t):
    need(re.fullmatch(r'g81(?:lp|fg)[0-9a-f]{12}',t),'GUARD_TAG')

def control_script(t,flush_marks=()):
    check_tag(t)
    need(all(re.fullmatch(r'(?:g47-[a-f0-9]{16}|g71-[a-f0-9]{12}|g8125-[a-f0-9]{12}|g81fg[a-f0-9]{12}-fb)',m) for m in flush_marks),'GUARD_FLUSH_SCOPE')
    src=t+'-src';down=t+'-down';lc=t+'-lease';rx=t+'-rx';state=t+'-state'
    # The source network list contains only static, controller-owned entries.
    # Do not put a permanent entry in the DOWN list: expiry and reboot must
    # atomically withdraw the permission even if the scheduler never runs.
    clear='/ip firewall address-list remove [/ip firewall address-list find where list="'+down+'" and comment="'+lc+'"];'
    flush=lambda marks:''.join('/ip firewall connection remove [/ip firewall connection find where connection-mark="'+m+'"];' for m in marks)
    # Empty address-list remove is allowed by RouterOS; protect each call
    # with length check to avoid a failed no-op blocking the transition.
    clear=':local leases [/ip firewall address-list find where list="'+down+'" and comment="'+lc+'"];:if ([:len $leases] > 0) do={'+clear+'};'
    def purge(marks):
        return ''.join(':local flows [/ip firewall connection find where connection-mark="'+m+'"];:if ([:len $flows] > 0) do={/ip firewall connection remove $flows;};' for m in marks)
    fm=t+'-fb'
    recovery=purge((fm,)) if flush_marks else ''
    falling=purge(tuple(flush_marks)) if flush_marks else ''
    return ('{:do {'
      ':local r [/ip firewall filter find where comment="'+rx+'"];'
      ':local s [/ip firewall filter find where chain="'+state+'"];'
      ':if (([:len $r] != 1) || ([:len $s] != 1)) do={:error "lease guard identity"};'
      ':local memo [/ip firewall filter get $s comment];'
      ':local sep [:find $memo ":"];'
      ':local previous [:tonum [:pick $memo 0 $sep]];'
      ':local missed [:tonum [:pick $memo ($sep + 1) [:len $memo]]];'
      ':local current [:tonum [/ip firewall filter get $r packets]];'
      ':if ($current > $previous) do={'+clear+
      (':if ($missed >= 3) do={'+recovery+'};' if recovery else '')+
      '/ip firewall filter set $s disabled=no comment=($current . ":0");'
      '} else={:if ($current < $previous) do={'+clear+
      '/ip firewall filter set $s disabled=yes comment=($current . ":0");'
      '} else={:local was $missed;:set missed ($missed + 1);'
      ':if ($missed >= 3) do={'+
      (':if ($was < 3) do={'+falling+'};' if falling else '')+
      ':foreach entry in=[/ip firewall address-list find where list="'+src+'"] do={'
      ':local network [/ip firewall address-list get $entry address];'
      ':local old [/ip firewall address-list find where list="'+down+'" and comment="'+lc+'" and address=$network];'
      ':if ([:len $old] > 0) do={/ip firewall address-list remove $old;};'
      '/ip firewall address-list add list="'+down+'" address=$network timeout=8s comment="'+lc+'";'
      '};/ip firewall filter set $s disabled=yes comment=($current . ":3");'
      '} else={/ip firewall filter set $s comment=($current . ":" . $missed);}}}'
      '} on-error={'+clear+'};}')

def static_entry(t,kind,n):
    check_tag(t);need(kind in ('src','prefix','port'),'GUARD_LIST_KIND');n=net(n)
    return {'list':t+'-'+kind,'address':n,'comment':t+'-'+kind+'-'+digest(n,10),'disabled':'false'}

def health_specs(version,peer,t,source_nets,pilot=False,flush_marks=()):
    check_tag(t);need(version in (6,7),'GUARD_VERSION')
    pool=ipaddress.IPv4Network('10.253.'+str(246 if version==7 else 247)+'.0/24')
    addr=ipaddress.IPv4Address(peer);need(addr in pool and 2<=int(addr)-int(pool.network_address)<=254,'GUARD_PEER')
    iface='genius-auto-vpn-r16' if version==7 else 'genius-l2tp-r70'
    rx={'chain':'input','action':'passthrough','in-interface':iface,
        'src-address':str(pool.network_address+1)+'/32','dst-address':str(addr)+'/32',
        'protocol':'icmp','icmp-options':'8:0','content':MARKER,'comment':t+'-rx','disabled':'false'}
    sentinel={'chain':t+'-state','action':'passthrough','comment':'0:0','disabled':'true'}
    sched={'name':t,'interval':'3s','start-time':'00:00:00','policy':'read,write',
           'on-event':control_script(t,() if pilot else flush_marks),
           'comment':t+'-scheduler','disabled':'true'}
    sources=[static_entry(t,'src',n) for n in sorted(set(map(net,source_nets)))]
    need(sources and len(sources)<=64,'GUARD_SOURCE_COUNT')
    return rx,sentinel,sched,sources

def rule_plan(version,identity,peer,prefixes,port_coverage,prefix_matches,port_matches,source_nets,base_marks):
    """Stable intent for a future identity-bound journal reconciler.

    All selectors are copies of the currently accepted LAN/source scopes.
    Static mirror lists are independent of the existing timed admission.
    A DOWN mark excludes fallback flows from no-mark FastTrack; on recovery
    the local script withdraws WAN permission before purging that mark.
    Existing FastTrack entries and hardware bypass require separate proof.
    """
    t=tag_for(identity,version);iface='genius-auto-vpn-r16' if version==7 else 'genius-l2tp-r70'
    prefixes=sorted(set(map(net,prefixes)));coverage=sorted(set(map(net,port_coverage)))
    need(0<len(prefixes)<=4096 and 0<len(coverage)<=2048,'GUARD_POLICY_BOUNDS')
    rx,state,sched,sources=health_specs(version,peer,t,source_nets,flush_marks=base_marks)
    resources=[]
    for kind,values in (('prefix',prefixes),('port',coverage)):
        resources.extend(('LIST',static_entry(t,kind,n)) for n in values)
    resources.extend(('LIST',a) for a in sources)
    resources.extend((('FILTER',rx),('FILTER',state),('SCHED',sched)))
    for kind,selectors in (('prefix',prefix_matches),('port',port_matches)):
        for a in selectors:
            allowed={'in-interface','in-interface-list','src-address','dst-address-type','protocol','dst-port'}
            need(set(a)<=allowed and a.get('protocol') in ('tcp','udp') and a.get('dst-address-type')=='!local','GUARD_SELECTOR')
            need(bool(a.get('in-interface'))!=bool(a.get('in-interface-list')),'GUARD_INGRESS')
            if 'src-address' in a:net(a['src-address'])
            if kind=='port':need('dst-port' in a and exact_ports(a['dst-port']),'GUARD_PORT')
            else:need('dst-port' not in a,'GUARD_PREFIX_PORT')
            f=dict(a,**{'dst-address-list':t+'-'+kind})
            k=digest([kind,f])
            # Both guard and WAN selector use the same dynamic permission.
            resources.append(('FILTER',dict(f,chain='forward',action='drop',**{'src-address-list':'!'+t+'-down','out-interface':'!'+iface,'disabled':'true','comment':t+'-guard-'+k})))
            source=dict(f,chain='prerouting',**{'src-address-list':t+'-down','disabled':'true'})
            resources.append(('MANGLE',dict(source,action='mark-connection',**{'new-connection-mark':t+'-fb','passthrough':'true','comment':t+'-track-'+k})))
            resources.append(('MANGLE',dict(source,action='mark-routing',**{'new-routing-mark':'main','passthrough':'false','comment':t+'-wan-'+k})))
    # Defense in depth for old marked WAN connections when permission expires.
    resources.append(('FILTER',{'chain':'forward','action':'drop','connection-mark':t+'-fb','src-address-list':'!'+t+'-down','out-interface':'!'+iface,'disabled':'true','comment':t+'-old-wan-fence'}))
    keys=[(k,f.get('name',f.get('chain') if f.get('chain')==t+'-state' else f['comment'])) for k,f in resources]
    need(len(keys)==len(set(keys)),'GUARD_DUPLICATE')
    return {'tag':t,'version':version,'binding':identity,'resources':resources,'lease_seconds':LEASE,'period_seconds':PERIOD,'misses':MISSES,
            'activation':'DISABLED_INTENT_ONLY','fasttrack_and_hardware_proof_required':True}
