#!/usr/bin/env python3
"""R76 exact-production integration probe, no production mutations."""
import hashlib, json, os, sys, time, subprocess, re
from pathlib import Path
import qualify as q
import fresh_install as fresh

V7='genius_auto_vpn_r8'
V6='genius_l2tp_r70'
R55='/opt/genius-auto-vpn-r55'
R70='/opt/genius-l2tp-r70'

def draft(version,dev):
    import fast77
    return fast77.draft(version,[dev])

def shape(lab,table):
    rows=json.loads(lab.ex('edge','nft','-j','-s','list','table','inet',table))['nftables']
    out=[]
    for row in rows:
        if 'metainfo' in row or 'element' in row:continue
        for k,v in row.items():
            v.pop('handle',None);v.pop('index',None)
            if k=='set':v.pop('elem',None)
            for e in v.get('expr',[]):
                if 'counter' in e:e['counter']=None
        out.append(row)
    return out

def exact_v6(guard=None):
    if guard is None:
        sys.path.insert(0,R70)
        import fleet as f
        guard=f.GUARD
    with q.Lab('l2tp') as lab:
        lab.setup()
        lab.nft(guard)
        dev,peer=lab.ppp()
        lab.nft(fresh.perimeter_text(q.WAN))
        lab.nft(draft(6,dev))
        def reset():
            lab.nft(f'flush set inet {V6} bound\nflush set inet {V6} ready\nflush set inet {V6} targets\nadd element inet {V6} bound {{ "{dev}" . {peer} timeout 25s }}\nadd element inet {V6} ready {{ "{dev}" . {peer} timeout 60s }}\nadd element inet {V6} targets {{ {q.TARGET} timeout 60s }}\n')
        def count():
            rows=json.loads(lab.ex('edge','nft','-j','list','chain','inet',V6,'forward'))['nftables']
            a=[]
            for comment in ('R71-OUT','R71-BACK'):
                rules=[x['rule'] for x in rows if x.get('rule',{}).get('comment')==comment]
                q.need(len(rules)==1,'RULE_COUNT')
                a.append(next(e['counter']['packets'] for e in rules[0]['expr'] if 'counter' in e))
            return a
        lab.count=count
        reset()
        s=lab.start('wan',sys.executable,'-u',str(q.HERE/'echo_lab.py'),'server',pipe=True)
        q.need(s.line()=='READY','SERVER')
        c=lab.start('router',sys.executable,'-u',str(q.HERE/'echo_lab.py'),'client',pipe=True)
        q.need(c.line()=='READY','CLIENT')
        warm=lab.traffic(c,12);q.emit('R76_V6_WARMUP',warm)
        after=lab.traffic(c,80);q.emit('R76_V6_FAST',after)
        q.need(after['udp_echo']==80 and after['tcp_echo']==80 and after['slow_out']<10 and after['slow_reply']>=160,'WILDCARD_FASTPATH_NOT_PROVEN')
        q.need(c.count('bad 3')==0,'UNAUTHORIZED_TARGET')
        zero={'outbound_echo':0,'inbound_push':0,'tcp_echo':0}
        for name in ('targets','ready','bound'):
            reset()
            q.need(c.count('tcpreset')==1,'TCP_RESET')
            q.need(c.count('udp 8')==8 and c.count('tcp 8')==8,'REWARM')
            solo=f'flush set inet {V6} {name}\n'
            if name=='targets':
                lab.nft(solo+f'add element inet {V6} targets {{ {q.TARGET} timeout 2s }}\n')
                time.sleep(3.2)
            else:lab.nft(solo)
            z=lab.fenced(c,s);q.emit('R76_V6_FENCE_'+name.upper(),z)
            q.need(z==zero,'ADMISSION_BYPASS')
            if name!='bound':
                # Management ICMP remains usable when customer routing is closed.
                lab.ex('router','ping','-I',peer,'-c','2','-W','2','10.253.247.1',timeout=6)
                q.emit('R76_V6_MANAGEMENT_WITH_'+name.upper()+'_CLOSED','PASS')
        q.emit('R76_V6_EXACT_GATE','PASS')

def v7_management_routes(lab,peer):
    # Both lab WG addresses are /32. The WG AllowedIPs authorize traffic,
    # but wg set does not install an IP route to the remote /32. Without the
    # router-side return route, the final management ping has no reply path.
    lab.ip('router','route','replace','10.253.246.1/32','dev','g-auto-v7')
    lab.ip('edge','route','replace',peer+'/32','dev','g-auto-v7')
    for role,dst,src in (('router','10.253.246.1',peer),('edge',peer,'10.253.246.1')):
        result=json.loads(lab.ip(role,'-j','-4','route','get',dst,'from',src))
        q.need(len(result)==1 and result[0].get('dev')=='g-auto-v7','V7_MANAGEMENT_ROUTE_READBACK')

def v7_management_ping(lab,peer):
    raw=lab.ex('edge','ping','-q','-I','10.253.246.1','-c','2','-W','2',peer,timeout=6)
    q.need(re.search(r'2 packets transmitted, 2 received',raw) is not None,'V7_MANAGEMENT_PING_2_OF_2')

def exact_v7(guard=None,batch=None):
    if guard is None or batch is None:
        sys.path.insert(0,R55)
        from production_host import create_batch
        guard=Path('/opt/genius-auto-vpn-r8/guard.nft').read_text()
        batch=create_batch()
    with q.Lab('wireguard') as lab:
        lab.setup()
        old,peer=lab.wireguard()
        for role in ('edge','router'):
            lab.ip(role,'link','set',old,'down')
            lab.ip(role,'link','set',old,'name','g-auto-v7')
            lab.ip(role,'link','set','g-auto-v7','up')
        lab.ip('router','route','replace','198.18.10.0/24','dev','g-auto-v7')
        v7_management_routes(lab,peer)
        lab.nft(guard)
        lab.nft(fresh.perimeter_text(q.WAN))
        lab.nft(batch)
        lab.nft(f"""add counter inet {V7} r76_probe_out
add counter inet {V7} r76_probe_back
add chain inet {V7} r76_probe {{ type filter hook forward priority 80; policy accept; }}
add rule inet {V7} r76_probe iifname "g-auto-v7" oifname "{q.WAN}" ct mark 0x47333601 counter name r76_probe_out
add rule inet {V7} r76_probe iifname "{q.WAN}" oifname "g-auto-v7" ct mark 0x47333601 counter name r76_probe_back
""")
        lab.nft(f"""add element inet {V7} r36_armed {{ {peer} }}
add element inet {V7} r55_sources {{ {peer} timeout 60s }}
add element inet {V7} r55_destinations {{ {q.TARGET} timeout 60s }}
""")
        def count():
            out=[]
            for name in ('r76_probe_out','r76_probe_back'):
                rows=json.loads(lab.ex('edge','nft','-j','list','counter','inet',V7,name))['nftables']
                out.append(next(x['counter']['packets'] for x in rows if 'counter' in x))
            return out
        lab.count=count
        s=lab.start('wan',sys.executable,'-u',str(q.HERE/'echo_lab.py'),'server',pipe=True)
        q.need(s.line()=='READY','SERVER')
        c=lab.start('router',sys.executable,'-u',str(q.HERE/'echo_lab.py'),'client',pipe=True)
        q.need(c.line()=='READY','CLIENT')
        base=lab.traffic(c,40);q.emit('R76_V7_BASELINE',base)
        q.need(base['udp_echo']==40 and base['tcp_echo']==40,'BASELINE')
        v7_management_ping(lab,peer)
        q.emit('R76_V7_MANAGEMENT_ROUTE_AND_BASELINE','PASS')
        lab.nft(draft(7,"g-auto-v7"))
        q.emit('R76_V7_WARMUP',lab.traffic(c,12))
        after=lab.traffic(c,80);q.emit('R76_V7_FAST',after)
        q.need(after['udp_echo']==80 and after['tcp_echo']==80 and after['slow_out']<10 and after['slow_reply']>=160,'FASTPATH')
        q.need(c.count('bad 3')==0,'UNAUTHORIZED_TARGET')
        # In production v7 a withdrawal closes NEW admissions, not existing
        # marked connections: R55 deliberately allows them to drain.
        lab.nft(f'flush set inet {V7} r55_sources\nflush set inet {V7} r55_destinations\n')
        drain=lab.traffic(c,8);q.emit('R76_V7_EXISTING_DRAIN',drain)
        q.need(drain['udp_echo']==8 and drain['tcp_echo']==8,'DRAIN_REGRESSION')
        code="""import socket
for kind in (socket.SOCK_DGRAM,socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET,kind) as x:
        x.settimeout(1)
        try:
            x.connect(('198.18.10.2',45751));x.sendall(b'new-connection-test');data=x.recv(100)
            if data:raise SystemExit(1)
        except (TimeoutError,ConnectionRefusedError):pass
print('NEW_CONNECTIONS_DENIED')
"""
        lab.ex('router',sys.executable,'-c',code,timeout=5)
        q.emit('R76_V7_NEW_AFTER_WITHDRAWAL','DENIED')
        # Removal/final revocation immediately fences previously offloaded data.
        lab.nft(f'flush set inet {V7} r36_armed\n')
        z=lab.fenced(c,s);q.emit('R76_V7_REVOKED',z)
        q.need(z=={'outbound_echo':0,'inbound_push':0,'tcp_echo':0},'REVOKE_BYPASS')
        v7_management_ping(lab,peer)
        q.emit('R76_V7_LOCAL_MANAGEMENT_WHILE_UNARMED','PASS')
        q.emit('R76_V7_EXACT_GATE','PASS')

def qualify(wan, *, v7_guard=None, v7_batch=None, v6_guard=None):
    q.need(wan not in ('uplink','underlay','labwg','g-auto-v7'),'LAB_WAN_COLLISION')
    supplied=[x is not None for x in (v7_guard,v7_batch,v6_guard)]
    q.need(all(supplied) or not any(supplied),'PARTIAL_LAB_RUNTIME_OVERRIDE')
    q.WAN=wan
    exact_v7(v7_guard,v7_batch)
    exact_v6(v6_guard)
    print('R81_ISOLATED_FASTPATH_QUALIFICATION=PASS',flush=True)
