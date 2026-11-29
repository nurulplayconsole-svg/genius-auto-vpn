#!/usr/bin/env python3
"""Probe reverse tunnel health without changing router/host configuration.

Source-bound, one small ICMP exchange, then a second differently sized
exchange only after the first succeeds. No health lease is installed here.
Never probe customer destinations, public Internet or unregistered peers.
"""
import concurrent.futures,ipaddress,json,os,re,sqlite3,subprocess,sys,time
from pathlib import Path

def need(ok,why):
    if not ok:raise ValueError(why)
def cmd(*args,timeout=8):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    need(p.returncode==0,'COMMAND_'+Path(args[0]).name.upper());return p.stdout
def read_json(*args):return json.loads(cmd(*args))
def valid_peer(version,peer,dev):
    pool=ipaddress.IPv4Network(f'10.253.{246 if version==7 else 247}.0/24')
    a=ipaddress.IPv4Address(peer)
    need(a in pool and 2<=int(a)-int(pool.network_address)<=254,'PEER_SCOPE')
    need(dev=='g-auto-v7' if version==7 else bool(re.fullmatch(r'ppp[0-9]+',dev)),'DEVICE_SCOPE')
    return str(pool.network_address+1)
def route_ok(version,peer,dev):
    source=valid_peer(version,peer,dev)
    r=read_json('ip','-j','-4','route','get',peer,'from',source)
    return len(r)==1 and r[0].get('dev')==dev and r[0].get('type','unicast')=='unicast'
def ping(peer,dev,source,size):
    # -I device AND -I source pin this health probe to the verified tunnel.
    p=subprocess.run(['ping','-4','-n','-I',dev,'-I',source,'-c','2','-i','0.25','-W','1','-s',str(size),peer],
        capture_output=True,text=True,timeout=5,env={**os.environ,'LC_ALL':'C'})
    m=re.search(r'2 packets transmitted, ([0-2]) received',p.stdout)
    return int(m.group(1)) if m else None
def probe(row):
    version,name,peer,dev,age=row
    result={'version':version,'name':name,'handshake_age_seconds':age}
    try:
        source=valid_peer(version,peer,dev)
        need(route_ok(version,peer,dev),'TUNNEL_ROUTE_DRIFT')
        initial=ping(peer,dev,source,56)
        confirm=ping(peer,dev,source,112) if initial==2 else None
        need(route_ok(version,peer,dev),'TUNNEL_ROUTE_DRIFT')
        return dict(result,initial_replies=initial,confirmation_replies=confirm,result='BIDIRECTIONAL_PROBE_PASS' if initial==confirm==2 else 'PROBE_NOT_PROVEN')
    except Exception as exc:
        return dict(result,result='REVIEW',reason=str(exc) if re.fullmatch(r'[A-Z0-9_]{1,80}',str(exc)) else type(exc).__name__)

def v7():
    # Private keys and peer public keys never emitted. Join reservations and
    # saved managed peer IPs against actual kernel WG /32 ownership.
    with sqlite3.connect('file:/opt/genius-auto-vpn-r8/peers.sqlite3?mode=ro',uri=True) as c:
        roster=c.execute('SELECT name,ip FROM reservations').fetchall()
    with sqlite3.connect('file:/var/lib/genius-auto-vpn-r18/managed.sqlite3?mode=ro',uri=True) as c:
        names={r[0] for r in c.execute('SELECT name FROM managed')}
    wg=cmd('wg','show','g-auto-v7','allowed-ips').splitlines()
    peers={}
    for line in wg:
        key,ips=line.split('\t',1)
        for ip in ips.replace(',',' ').split():
            if '/' not in ip:continue
            n=ipaddress.ip_network(ip)
            if n.version==4 and n.prefixlen==32 and n.subnet_of(ipaddress.IPv4Network('10.253.246.0/24')):
                need(str(n.network_address) not in peers,'WG_DUPLICATE_PEER')
                peers[str(n.network_address)]=key
    hs=dict(line.split('\t',1) for line in cmd('wg','show','g-auto-v7','latest-handshakes').splitlines())
    out=[]
    for name,ip in roster:
        if name not in names:continue
        key=peers.get(ip);age=None
        if key and hs.get(key,'0')!='0':age=max(0,int(time.time())-int(hs[key]))
        out.append((7,name,ip,'g-auto-v7' if key else '',age))
    return out

def v6():
    sys.path[:0]=['/opt/genius-l2tp-r70','/opt/genius-fast77']
    import fleet
    d=fleet.load();fleet.ready_secrets(d);links=fleet.live_links(d)
    return [(6,r['name'],fleet.peer(r['slot']),links.get(fleet.peer(r['slot']),''),None)
            for r in d['rows'] if r['control']=='active' and r.get('api')]

def main():
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    # Report exact currently-installed input chain verdicts (no full ruleset
    # or private service config). Legacy drop explains router-origin pings.
    rows=read_json('nft','-j','-s','list','chain','inet','genius_auto_vpn_r8','input')['nftables']
    rules=[r['rule'] for r in rows if 'rule' in r]
    print('R81_V7_EXISTING_INPUT_CHAIN='+json.dumps({'rules':len(rules),'final_drop':bool(rules and any('drop' in e for e in rules[-1]['expr']))}),flush=True)
    work=v7()+v6();need(1<=len(work)<=300,'ROSTER_LIMIT')
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:results=list(pool.map(probe,work))
    for row in results:print('R81_REVERSE_PROBE='+json.dumps(row,sort_keys=True),flush=True)
    count=sum(r['result']=='BIDIRECTIONAL_PROBE_PASS' for r in results)
    print('R81_REVERSE_PROBE_SUMMARY='+json.dumps({'checked':len(results),'passed':count,'review':len(results)-count}),flush=True)
    print('CONFIGURATION_WRITES=0; FIREWALL_WRITES=0; SERVICE_RESTARTS=0')
    print('RESULT=R81_REVERSE_TUNNEL_HEALTH_PROBE_'+('PASS' if count==len(results) else 'REVIEW'),flush=True)

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('RESULT=R81_REVERSE_PROBE_REVIEW_'+(str(exc) if re.fullmatch(r'[A-Z0-9_]{1,80}',str(exc)) else type(exc).__name__),flush=True)
        sys.exit(1)
