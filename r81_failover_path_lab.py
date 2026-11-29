#!/usr/bin/env python3
"""Dual-path real Linux kernel failover experiment, isolated namespaces only.

The real WireGuard/L2TP tunnels are reused from the previously qualified lab,
but the new customer-LAN and separate direct-WAN links are synthetic.
This is a data-path contract test, NOT RouterOS production qualification.
"""
import json,os,re,signal,sys,time
from pathlib import Path
import r8122_lab as base
q=base.q
TABLE='r81_failover'
LAN='r81lan'; DIRECT='r81direct'; PREFIX='198.19.10.10'; OTHER='198.19.10.20'
PORT=3478; NONPORT=8080
VPN_EXIT='198.18.10.1'; WAN_EXIT='198.18.13.1'
SEL=(('ip daddr '+PREFIX+' meta l4proto { tcp, udp }'),
     ('ip daddr '+OTHER+' tcp dport '+str(PORT)),
     ('ip daddr '+OTHER+' udp dport '+str(PORT)))
SERVER=r"""
import selectors,socket,sys
s=selectors.DefaultSelector()
for addr in sys.argv[1:]:
 for port in (3478,8080):
  for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
   x=socket.socket(socket.AF_INET,kind);x.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);x.bind((addr,port));x.setblocking(False)
   if kind==socket.SOCK_STREAM:x.listen(32)
   s.register(x,selectors.EVENT_READ,('listen' if kind==socket.SOCK_STREAM else 'udp',None))
print('READY',flush=True)
while True:
 for key,_ in s.select():
  x=key.fileobj;kind,source=key.data
  try:
   if kind=='listen':
    c,a=x.accept();c.setblocking(False);s.register(c,selectors.EVENT_READ,('tcp',a[0]))
   elif kind=='udp':
    b,a=x.recvfrom(128)
    if b:x.sendto(a[0].encode(),a)
   else:
    b=x.recv(128)
    if not b:s.unregister(x);x.close()
    else:x.sendall(source.encode())
  except (BlockingIOError,ConnectionError):
   if kind=='tcp':s.unregister(x);x.close()
"""
CLIENT=r"""
import json,socket,sys
out=[]
for addr,port,want,l4 in json.loads(sys.argv[1]):
 kind=socket.SOCK_STREAM if l4=='tcp' else socket.SOCK_DGRAM
 got=''
 with socket.socket(socket.AF_INET,kind) as s:
  s.settimeout(1.2)
  try:
   s.connect((addr,port));s.sendall(b'R81');got=s.recv(64).decode()
  except (TimeoutError,ConnectionError,OSError):pass
 if got!=want:
  print('FAIL '+json.dumps(dict(dst=addr,port=port,protocol=l4,expected=want,got=got)),flush=True)
  sys.exit(1)
 out.append(got or 'DROP')
print(json.dumps(out))
"""
HOLD=r"""
import socket,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.settimeout(1.2);s.connect((sys.argv[1],int(sys.argv[2])))
 print('READY',flush=True)
 for line in sys.stdin:
  try:s.sendall(b'R81');print(s.recv(64).decode(),flush=True)
  except (TimeoutError,ConnectionError,OSError):print('DROP',flush=True)
"""
def need(ok,reason):q.need(ok,reason)
def nft(lab,role,text):
    lab.ex(role,'nft','-c','-f','-',stdin=text)
    lab.ex(role,'nft','-f','-',stdin=text)
def router_device(lab,peer):
    rows=json.loads(lab.ip('router','-j','-4','addr','show'))
    hits=[r['ifname'] for r in rows if any(a.get('local')==peer for a in r.get('addr_info',[]))]
    need(len(hits)==1,'TUNNEL_DEVICE_READBACK')
    return hits[0]
def links(lab):
    # A fourth namespace is tracked by the existing exact cleanup.
    name=lab.token+'-lan';q.run(['ip','netns','add',name]);lab.ns['lan']=name
    lab.ip('lan','link','set','lo','up')
    lab.ip('router','link','add',LAN,'type','veth','peer','name','client','netns',name)
    lab.ip('router','link','add',DIRECT,'type','veth','peer','name','directpeer','netns',lab.ns['wan'])
    for role,dev,addr in [('router',LAN,'198.18.12.1/30'),('lan','client','198.18.12.2/30'),('router',DIRECT,WAN_EXIT+'/30'),('wan','directpeer','198.18.13.2/30')]:
        lab.ip(role,'addr','add',addr,'dev',dev);lab.ip(role,'link','set',dev,'up')
    for addr in (PREFIX,OTHER):lab.ip('wan','addr','add',addr+'/32','dev','lo')
    lab.ip('lan','route','add','default','via','198.18.12.1')
    lab.ip('router','route','add','198.19.10.0/24','via','198.18.13.2','dev',DIRECT)
    lab.ip('edge','route','add','198.19.10.0/24','via',q.TARGET,'dev',q.WAN)
    for role in ('edge','router'):
        for key,val in (('ip_forward',1),('conf.all.rp_filter',0),('conf.default.rp_filter',0)):
            lab.ex(role,'sysctl','-w','net.ipv4.'+key+'='+str(val))
    # Explicitly disable reverse path filtering on every lab interface,
    # including the PPP and direct-WAN links that already exist.
    for role in ('edge','router','wan'):
        for row in json.loads(lab.ip(role,'-j','link','show')):
            dev=row['ifname'];need(re.fullmatch('[A-Za-z0-9_.-]{1,15}',dev),'LAB_DEV')
            lab.ex(role,'sysctl','-w','net.ipv4.conf.'+dev+'.rp_filter=0')
def setup(lab,version):
    lab.setup()
    _,peer=lab.wireguard() if version==7 else lab.ppp()
    dev=router_device(lab,peer);need(re.fullmatch('[A-Za-z0-9_.-]{1,15}',dev),'TUNNEL_DEV')
    if version==7:
        keys=lab.ex('router','wg','show',dev,'peers').splitlines();need(len(keys)==1 and re.fullmatch('[A-Za-z0-9+/]{43}=',keys[0]),'WG_PEER')
        lab.ex('router','wg','set',dev,'peer',keys[0],'allowed-ips','10.253.246.1/32,198.18.10.0/24,198.19.10.0/24')
    links(lab)
    lab.ip('router','rule','add','priority','81','fwmark','81','lookup','81')
    lab.ip('router','route','add','blackhole','default','metric','32760','table','81')
    lab.ip('router','route','add','default','dev',dev,'metric','10','table','81')
    nft(lab,'edge',f'''table inet r81_edge_nat {{
 chain post {{ type nat hook postrouting priority 100; policy accept;
 oifname "{q.WAN}" ip saddr {peer} snat ip to {VPN_EXIT}
 }}
}}\n''')
    matches='\n'.join(f'  iifname "{LAN}" {s} jump choose' for s in SEL)
    fences='\n'.join(f'  iifname "{LAN}" {s} jump fence' for s in SEL)
    direct_counts='\n'.join(f'  iifname "{LAN}" oifname "{DIRECT}" {s} counter name selected_wan' for s in SEL)
    vpn_counts='\n'.join(f'  iifname "{LAN}" oifname "{dev}" {s} counter name selected_vpn' for s in SEL)
    nft(lab,'router',f'''table inet {TABLE} {{
 counter selected_wan {{}}
 counter selected_vpn {{}}
 counter blocked_wan {{}}
 chain choose {{}}
 chain fence {{}}
 chain pre {{ type filter hook prerouting priority -150; policy accept;
{matches}
 }}
 chain r81_forward {{ type filter hook forward priority -20; policy accept;
{fences}
{direct_counts}
{vpn_counts}
 }}
 chain post {{ type nat hook postrouting priority 100; policy accept;
  iifname "{LAN}" oifname "{dev}" snat ip to {peer}
  iifname "{LAN}" oifname "{DIRECT}" snat ip to {WAN_EXIT}
 }}
}}\n''')
    return dev
def mode(lab,dev,*,mark,guard):
    lines=[f'flush chain inet {TABLE} choose',f'flush chain inet {TABLE} fence']
    if mark:lines.append(f'add rule inet {TABLE} choose meta mark set 81')
    if guard:lines.append(f'add rule inet {TABLE} fence oifname != "{dev}" counter name blocked_wan drop')
    nft(lab,'router','\n'.join(lines)+'\n')
def counters(lab):
    out={}
    for name in ('selected_wan','selected_vpn','blocked_wan'):
        r=json.loads(lab.ex('router','nft','-j','list','counter','inet',TABLE,name))['nftables']
        hits=[x['counter']['packets'] for x in r if x.get('counter',{}).get('name')==name]
        need(len(hits)==1,'COUNTER_READBACK');out[name]=hits[0]
    return out
def probe(lab,want):
    jobs=[[a,p,want,l4] for a,p in ((PREFIX,PORT),(PREFIX,NONPORT),(OTHER,PORT)) for l4 in ('tcp','udp')]
    jobs.extend([[OTHER,NONPORT,WAN_EXIT,l4] for l4 in ('tcp','udp')])
    result=json.loads(lab.ex('lan',sys.executable,'-c',CLIENT,json.dumps(jobs),timeout=22))
    need(len(result)==8,'PROBE_COUNT')
    return {'selected_tcp_udp':result[:6],'unselected_tcp_udp':result[6:]}
def exercise(v):
    with q.Lab('r81-failover-'+str(v)) as lab:
        dev=setup(lab,v)
        server=lab.start('wan',sys.executable,'-u','-c',SERVER,PREFIX,OTHER,pipe=True)
        need(server.line()=='READY','SERVER')
        mode(lab,dev,mark=True,guard=True)
        up=probe(lab,VPN_EXIT);initial=counters(lab)
        need(initial['selected_wan']==0 and initial['selected_vpn']>0,'INITIAL_WAN_LEAK')
        # A selector error while VPN is declared healthy must fail closed,
        # not leak via the perfectly working alternate direct-WAN path.
        mode(lab,dev,mark=False,guard=True)
        incorrect=probe(lab,'');a=counters(lab)
        need(a['selected_wan']==0 and a['blocked_wan']>initial['blocked_wan'],'GUARD_BYPASS')
        # Tunnel route withdrawal while the health lease has not expired.
        mode(lab,dev,mark=True,guard=True)
        lab.ip('router','route','del','default','dev',dev,'metric','10','table','81')
        lost=probe(lab,'');b=counters(lab)
        need(b['selected_wan']==0,'BLACKHOLE_FALLTHROUGH')
        # Health state has now expired; allow ordinary direct WAN fallback.
        mode(lab,dev,mark=False,guard=False)
        down=probe(lab,WAN_EXIT);c=counters(lab)
        need(c['selected_wan']>b['selected_wan'],'WAN_FALLBACK')
        held=lab.start('lan',sys.executable,'-u','-c',HOLD,OTHER,str(PORT),pipe=True)
        need(held.line()=='READY' and held.ask('warm')==WAN_EXIT,'ESTABLISHED_WAN')
        # Recovery closes WAN first. Old established flows must not bypass
        # the guard even while the route has not been switched.
        mode(lab,dev,mark=False,guard=True)
        before=counters(lab)
        need(held.ask('fenced',timeout=6)=='DROP','ESTABLISHED_WAN_LEAK')
        transition=probe(lab,'');after=counters(lab)
        need(after['selected_wan']==before['selected_wan'] and after['blocked_wan']>before['blocked_wan'],'RECOVERY_TRANSITION_LEAK')
        lab.ip('router','route','add','default','dev',dev,'metric','10','table','81')
        mode(lab,dev,mark=True,guard=True)
        recovered=probe(lab,VPN_EXIT);end=counters(lab)
        need(end['selected_wan']==after['selected_wan'] and end['selected_vpn']>after['selected_vpn'],'RECOVERY_WAN_LEAK')
        q.emit('R81_FAILOVER_PATH_V'+str(v),{'vpn_up':up,'guard_selector_fault':incorrect,'vpn_route_lost_before_expiry':lost,'wan_fallback':down,'recovery_fence':transition,'vpn_recovered':recovered,'established_wan_fence':'PASS','selected_wan_leak_while_healthy':0,'actual_exit_ip_verified':True,'kernel_counters':end})
    q.emit('R81_FAILOVER_PATH_V'+str(v)+'_CLEANUP','PASS')
def main():
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    need(Path('/proc/1/ns/net').stat().st_ino==Path('/proc/self/ns/net').stat().st_ino,'HOST_NAMESPACE_REQUIRED')
    os.umask(0o077);q.WAN='r81wan'
    signal.signal(signal.SIGTERM,lambda *_:(_ for _ in ()).throw(KeyboardInterrupt()))
    for v in (7,6):exercise(v)
    print('PRODUCTION_ROUTER_WRITES=0; PRODUCTION_FIREWALL_WRITES=0; SERVICE_RESTARTS=0')
    print('RESULT=R81_ISOLATED_DUAL_PATH_FAILOVER_PASS',flush=True)
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print('RESULT=R81_ISOLATED_DUAL_PATH_FAILOVER_REVIEW_'+type(e).__name__,flush=True)
        if isinstance(e,q.Review):print('DETAIL='+str(e)[:180],flush=True)
        sys.exit(1)
