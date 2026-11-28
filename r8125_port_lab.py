#!/usr/bin/env python3
"""Real packets through synthetic WireGuard and L2TP; never live MikroTiks.

Runs in exclusively created namespaces using the existing R81.22 lab's
cleanup and isolated CHAP setup. No public packets or host firewall changes.
This qualifies only the candidate VPS gate, not RouterOS provisioning.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import sys
import tempfile
import time

import r8125_port_gate as g
import r8125_port_policy as p
import r8122_lab as base

q=base.q
HERE=Path(__file__).resolve().parent
PUB=('8.8.8.8','9.9.9.9')
ENDPOINT='8.8.4.4'
PRIVATE='192.168.250.1'
DENIED=(80,443,8080,65000)
SERVER=r"""
import json,selectors,socket,sys
s=selectors.DefaultSelector()
def listen(addr,port,kind):
    x=socket.socket(socket.AF_INET,kind)
    x.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    x.setblocking(False);x.bind((addr,port))
    if kind==socket.SOCK_STREAM:x.listen(32)
    s.register(x,selectors.EVENT_READ,'listen' if kind==socket.SOCK_STREAM else 'udp')
for addr,ports in json.loads(sys.argv[1]).items():
    for port in ports:
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):listen(addr,port,kind)
print('READY',flush=True)
while True:
    for key,_ in s.select():
        x=key.fileobj
        try:
            if key.data=='listen':
                c,_=x.accept();c.setblocking(False);s.register(c,selectors.EVENT_READ,'tcp')
            elif key.data=='udp':
                b,a=x.recvfrom(128);x.sendto(b,a)
            else:
                b=x.recv(128)
                if not b:s.unregister(x);x.close()
                else:x.sendall(b)
        except (BlockingIOError,ConnectionError):
            if key.data=='tcp':
                s.unregister(x);x.close()
"""
CLIENT=r"""
import json,socket,sys
ports=list(map(int,sys.argv[2].split(',')))
n=0
for addr in sys.argv[1].split(','):
    for port in ports:
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET,kind) as s:
                s.settimeout(0.8)
                yes=False
                try:
                    s.connect((addr,port));s.sendall(b'R8125');yes=s.recv(16)==b'R8125'
                except (TimeoutError,ConnectionError):pass
                if yes!=(sys.argv[3]=='allow'):
                    print('FAILED='+str(port)+':'+str(kind),flush=True)
                    sys.exit(1)
                n+=1
print(json.dumps({'probe_count':n,'expected':sys.argv[3]}))
"""
HOLD=r"""
import socket,sys
ss=[]
for kind in (socket.SOCK_DGRAM,socket.SOCK_STREAM):
    s=socket.socket(socket.AF_INET,kind);s.settimeout(0.8)
    s.connect((sys.argv[1],int(sys.argv[2])));ss.append(s)
print('READY',flush=True)
for a in sys.stdin:
    n=0
    for s in ss:
        try:
            s.sendall(b'R8125');n+=s.recv(16)==b'R8125'
        except (TimeoutError,ConnectionError):pass
    print('COUNT='+str(n),flush=True)
"""

def need(ok,code):q.need(ok,code)
def probe(lab,ips,ports,allow):
    out=lab.ex('router',sys.executable,'-c',CLIENT,','.join(ips),','.join(map(str,ports)),
               'allow' if allow else 'deny',timeout=max(15,len(ips)*len(ports)*2+10))
    result=json.loads(out);need(result['probe_count']==len(ips)*len(ports)*2,'PROBE_COUNT')
    return result['probe_count']

def configure(lab,version,guards,fast):
    lab.setup()
    if version==7:
        old,peer=lab.wireguard()
        for role in ('edge','router'):
            lab.ip(role,'link','set',old,'down')
            lab.ip(role,'link','set',old,'name','g-auto-v7')
            lab.ip(role,'link','set','g-auto-v7','up')
        dev=router_dev='g-auto-v7'
        lab.ip('router','route','replace','198.18.10.0/24','dev',dev)
        base.probe.v7_management_routes(lab,peer)
        keys=lab.ex('router','wg','show',dev,'peers').splitlines()
        need(len(keys)==1 and re.fullmatch(r'[A-Za-z0-9+/]{43}=',keys[0]),'WG_LAB_PEER')
        allowed=','.join(('10.253.246.1/32','198.18.10.0/24',*(x+'/32' for x in (*PUB,ENDPOINT,PRIVATE))))
        lab.ex('router','wg','set',dev,'peer',keys[0],'allowed-ips',allowed)
        lab.nft(guards[0]);lab.nft(guards[1])
    else:
        lab.nft(guards[2]);dev,peer=lab.ppp()
        rows=json.loads(lab.ip('router','-j','-4','addr','show'))
        hits=[r['ifname'] for r in rows if re.fullmatch('ppp[0-9]+',r['ifname']) and
              any(a.get('local')==peer for a in r.get('addr_info',[]))]
        need(len(hits)==1,'PPP_LAB_ROUTER_DEVICE');router_dev=hits[0]
    # The real-looking public addresses exist solely inside the lab WAN;
    # neither lab namespace has an external uplink or an Internet default.
    for ip in (*PUB,ENDPOINT,PRIVATE):
        lab.ip('wan','addr','add',ip+'/32','dev','uplink')
        lab.ip('edge','route','add',ip+'/32','via',q.TARGET,'dev',q.WAN)
        lab.ip('router','route','add',ip+'/32','dev',router_dev)
    lab.nft(base.fresh.perimeter_text(q.WAN))
    lab.nft(fast.draft(version,[dev]))
    t=g.TABLES[version]
    anchor=None
    if version==6:
        rows=json.loads(lab.ex('edge','nft','-j','-s','list','chain','inet',t,'r77_ingress'))['nftables']
        rules=[r['rule'] for r in rows if 'rule' in r]
        hits=[r for r in rules if '@targets' in json.dumps(r.get('expr')) and
              any('drop' in e for e in r.get('expr',[]))]
        need(len(hits)==1 and hits[0]==rules[-1],'V6_INGRESS_ANCHOR')
        anchor=hits[0]['handle']
    lab.nft(g.gate(version,q.WAN,ENDPOINT,v6_ingress_anchor=anchor))
    if version==7:
        lab.nft(f'add element inet {t} r36_armed {{ {peer} }}\nadd element inet {t} r55_sources {{ {peer} timeout 600s }}\nadd element inet {t} r55_destinations {{ {q.TARGET} timeout 600s }}\n')
    else:
        lab.nft(f'add element inet {t} bound {{ "{dev}" . {peer} timeout 600s }}\nadd element inet {t} ready {{ "{dev}" . {peer} timeout 600s }}\nadd element inet {t} targets {{ {q.TARGET} timeout 600s }}\n')
    return dev,peer

def exercise(version,guards,fast):
    with q.Lab('r8125-wg' if version==7 else 'r8125-l2tp') as lab:
        dev,peer=configure(lab,version,guards,fast)
        t=g.TABLES[version]
        listeners={ip:[*p.PORTS,*DENIED] for ip in PUB}
        listeners.update({ENDPOINT:[3478],PRIVATE:[3478],q.TARGET:[8080]})
        server=lab.start('wan',sys.executable,'-u','-c',SERVER,json.dumps(listeners),pipe=True)
        need(server.line()=='READY','ECHO_SERVER')
        # Port-only gate starts closed, then gets its own lease.
        need(probe(lab,PUB,(3478,),False)==4,'CLOSED_PORT_GATE')
        lab.nft(g.lease(version,peer,dev,300))
        def fast_packets():
            rs=json.loads(lab.ex('edge','nft','-j','list','chain','inet',t,'r77_late'))['nftables']
            rules=[r['rule'] for r in rs if 'rule' in r]
            counters=[e['counter']['packets'] for r in rules for e in r.get('expr',[])
                      if isinstance(e.get('counter'),dict) and 'packets' in e['counter']]
            need(len(rules)==len(counters)==1,'FASTPATH_COUNTER')
            return counters[0]
        before=fast_packets()
        n=probe(lab,PUB,p.PORTS,True)
        need(n==len(p.PORTS)*len(PUB)*2,'ALL_PORTS')
        need(fast_packets()==before,'PORT_ONLY_FASTPATH_BYPASS')
        negative=probe(lab,PUB,DENIED,False)+probe(lab,(ENDPOINT,PRIVATE),(3478,),False)
        # Existing feed path remains allowed even for a port removed from
        # the port-only selector. The feed's synthetic IP stays independent.
        need(probe(lab,(q.TARGET,), (8080,),True)==2,'PREFIX_REGRESSION')
        hold=lab.start('router',sys.executable,'-u','-c',HOLD,PUB[0],'3478',pipe=True)
        need(hold.line()=='READY' and hold.count('echo')==2,'PERSISTENT_WARMUP')
        lab.nft(f'flush set inet {t} {g.READY}\n')
        need(hold.count('echo')==0,'PORT_LEASE_REVOCATION')
        need(probe(lab,PUB,(3478,),False)==4,'REVOKED_NEW_ADMISSION')
        need(probe(lab,(q.TARGET,), (8080,),True)==2,'REVOKE_PREFIX_REGRESSION')
        lab.nft(g.lease(version,peer,dev,2));time.sleep(3.2)
        need(probe(lab,PUB,(3478,),False)==4,'PORT_LEASE_EXPIRATION')
        if version==7:base.probe.v7_management_ping(lab,peer)
        else:lab.ex('router','ping','-I',peer,'-c','2','-W','2','10.253.247.1',timeout=6)
        # No port-only connection may have the prefix flowtable mark.
        q.emit('R8125_V'+str(version)+'_PORT_GATE',{'selected_packet_probes':n,
             'nonmatching_or_protected_probes_denied':negative,
             'prefix_8080_unchanged':True,'port_only_fasttrack_excluded':'PASS','revocation_existing_and_new':'PASS',
             'lease_expiration':'PASS','management':'PASS','production_mutation':False})

def main():
    need(os.geteuid()==0,'ROOT_REQUIRED');os.umask(0o077)
    need(Path('/proc/1/ns/net').stat().st_ino==Path('/proc/self/ns/net').stat().st_ino,'HOST_NETWORK_REQUIRED')
    signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    q.WAN='r81wan'
    with tempfile.TemporaryDirectory(prefix='genius-r8125-stage-',dir='/run') as tmp:
        stage=Path(tmp)/'root'
        base.render.render(HERE/'payload',stage,dict(wan=q.WAN,public_ipv4=ENDPOINT,
            local_ipv4='198.18.10.1',wan_gateway=q.TARGET,
            collector_url='https://cdn.geniusapps.store/collector/history.json',owner='labadmin',coexist=True))
        guards=base.extract_runtime(stage)
        spec=importlib.util.spec_from_file_location('r8125_fast',stage/'opt/genius-fast77/fast77.py')
        fast=importlib.util.module_from_spec(spec);spec.loader.exec_module(fast)
        for version in (7,6):exercise(version,guards,fast)
    print('RESULT=R81_25_ISOLATED_PORT_GATE_PASS',flush=True)

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        code=str(e)
        if not re.fullmatch('[A-Z0-9_]{1,100}',code):code=type(e).__name__
        print('RESULT=R81_25_PORT_GATE_REVIEW_'+code,flush=True)
        raise SystemExit(2) from None
