#!/usr/bin/env python3
"""One ephemeral WARP data-plane lab, no production rule writes.

The WireGuard UDP socket remains in the host namespace; cleartext packets
are generated in a new namespace with no WAN or veth fallback interface.
Registration is reused, never repeated, and the supplied private key is
never printed or put in a command line.
"""
import configparser, ipaddress, json, os, re, secrets, shutil, signal, socket, stat, struct, subprocess, sys, tempfile, time
from pathlib import Path
import source_wgcf_registration81 as registration
PROFILE=registration.HOME/'wgcf-profile.conf'
SELF=Path(__file__).resolve()
COOKIE=0x2112A442
class Review(RuntimeError):pass
def need(ok,reason):
    if not ok:raise Review(reason)
def run(*args,timeout=15,input=None):
    p=subprocess.run(args,input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    need(p.returncode==0,'COMMAND_'+Path(args[0]).name.upper()+'_FAILED')
    return p.stdout
def safe_profile():
    s=registration.HOME.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077,'UNSAFE_DIRECTORY')
    with os.fdopen(os.open(PROFILE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'r') as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077 and s.st_size<=8192,'UNSAFE_PROFILE')
        cfg=configparser.ConfigParser(interpolation=None,strict=True);cfg.read_string(f.read())
    registration.profile_info(PROFILE)
    return cfg
def resolve4(host):
    rows=socket.getaddrinfo(host,None,socket.AF_INET,socket.SOCK_STREAM)
    public=sorted({str(ipaddress.IPv4Address(x[4][0])) for x in rows if ipaddress.IPv4Address(x[4][0]).is_global})
    need(bool(public),'DNS_PUBLIC_IPV4_REQUIRED')
    return public[0]
def stun_decode(data,tx):
    need(len(data)>=20,'STUN_SHORT')
    typ,n,c,t=struct.unpack('!HHI12s',data[:20])
    need(typ==0x0101 and c==COOKIE and t==tx and n==len(data)-20 and n%4==0,'STUN_HEADER')
    q=20
    while q+4<=len(data):
        attr,size=struct.unpack('!HH',data[q:q+4]);q+=4
        need(q+size<=len(data),'STUN_ATTRIBUTE')
        v=data[q:q+size];q+=(size+3)&~3
        if attr==0x0020 and size==8 and v[:2]==b'\0\1':
            ip=ipaddress.IPv4Address(int.from_bytes(v[4:8],'big')^COOKIE)
            need(ip.is_global,'STUN_NONPUBLIC')
            return str(ip)
    raise Review('STUN_NO_XOR_IPV4')
def stun(addr):
    tx=secrets.token_bytes(12)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(5);s.connect((addr,3478))
        s.send(struct.pack('!HHI12s',0x0001,0,COOKIE,tx))
        return stun_decode(s.recv(2048),tx)
def get_https(ns,host,addr,path,family=4):
    addr='['+addr+']' if family==6 else addr
    args=['curl','-'+str(family),'-fsS','--noproxy','*','--proto','=https','--connect-timeout','5','--max-time','10','--max-filesize','32768','--resolve',f'{host}:443:{addr}',f'https://{host}{path}']
    if ns:args=['ip','netns','exec',ns]+args
    return run(*args,timeout=12).decode().strip()
def public_ip(raw):
    a=ipaddress.IPv4Address(raw)
    need(a.is_global,'NONPUBLIC_EGRESS')
    return str(a)
def sample(ns,ips):
    out={};errors={}
    for host,path in [('api.ipify.org','/'),('ifconfig.me','/ip')]:
        try:out[host]=public_ip(get_https(ns,host,ips[host],path))
        except Exception as e:errors[host]=type(e).__name__
    try:
        if ns:out['stun']=public_ip(run('ip','netns','exec',ns,sys.executable,'-B',str(SELF),'--stun',ips['stun.cloudflare.com'],timeout=8).decode().strip())
        else:out['stun']=stun(ips['stun.cloudflare.com'])
    except Exception as e:errors['stun']=type(e).__name__
    return out,errors
def main():
    need(os.geteuid()==0 and all(shutil.which(x) for x in ('ip','wg','curl')),'ROOT_OR_TOOLS_REQUIRED')
    os.umask(0o077);cfg=safe_profile()
    i,p=cfg['Interface'],cfg['Peer']
    ipv4=str(ipaddress.IPv4Interface(i['Address'].split(',')[0].strip()))
    host,port=p['Endpoint'].rsplit(':',1)
    endpoint=resolve4(host.strip('[]')) if not re.fullmatch(r'[0-9.]+',host) else str(ipaddress.IPv4Address(host))
    need(ipaddress.IPv4Address(endpoint).is_global,'NONPUBLIC_WARP_ENDPOINT')
    ips={h:resolve4(h) for h in ('api.ipify.org','ifconfig.me','stun.cloudflare.com','www.cloudflare.com')}
    v6=None
    for raw in i['Address'].split(',')[1:]:
        try:
            a=ipaddress.IPv6Interface(raw.strip())
            if not a.ip.is_unspecified and a.network.prefixlen==128: v6=str(a)
        except ValueError:pass
    v6dst=None
    try:
        answers=socket.getaddrinfo('api64.ipify.org',None,socket.AF_INET6,socket.SOCK_STREAM)
        v6dst=next(str(ipaddress.IPv6Address(x[4][0])) for x in answers if ipaddress.IPv6Address(x[4][0]).is_global)
    except (OSError,ValueError,StopIteration):pass
    base6=None
    if v6dst:
        try:base6=str(ipaddress.IPv6Address(get_https(None,'api64.ipify.org',v6dst,'/',6)))
        except Exception:pass
    before=run('ip','-j','-4','route','show','table','main')
    base,berr=sample(None,ips)
    print('R81_WARP_LAB_BASELINE='+json.dumps({'tcp_ipify':'api.ipify.org' in base,'tcp_ifconfig':'ifconfig.me' in base,'udp_stun':'stun' in base,'errors':berr},sort_keys=True),flush=True)
    public=run('wg','pubkey',input=(i['PrivateKey']+'\n').encode()).decode().strip()
    need(public not in run('wg','show','all','public-key').decode(),'PROFILE_ALREADY_LIVE')
    suffix=secrets.token_hex(4);ns='g81warp-'+suffix;dev='g81w'+suffix
    made_ns=False;made_dev=False;moved=False;after=None
    try:
        run('ip','netns','add',ns);made_ns=True
        run('ip','link','add',dev,'type','wireguard');made_dev=True
        run('ip','link','set',dev,'netns',ns);moved=True
        with tempfile.TemporaryDirectory(prefix='g81warp-',dir='/root') as d:
            file=Path(d)/'wg.conf'
            file.write_text('[Interface]\nPrivateKey = '+i['PrivateKey']+'\n[Peer]\nPublicKey = '+p['PublicKey']+'\nAllowedIPs = 0.0.0.0/0'+(', ::/0' if v6 else '')+'\nEndpoint = '+endpoint+':'+port+'\nPersistentKeepalive = 25\n')
            file.chmod(0o600)
            run('ip','netns','exec',ns,'wg','setconf',dev,str(file))
        run('ip','-n',ns,'address','add',ipv4,'dev',dev)
        run('ip','-n',ns,'link','set','lo','up')
        run('ip','-n',ns,'link','set',dev,'mtu','1280','up')
        run('ip','-n',ns,'-4','route','add','default','dev',dev)
        v6_configured=False
        if v6 and v6dst:
            try:
                run('ip','-n',ns,'-6','address','add',v6,'dev',dev,'nodad')
                run('ip','-n',ns,'-6','route','add','default','dev',dev)
                v6_configured=True
            except Exception:pass
        names={x['ifname'] for x in json.loads(run('ip','-n',ns,'-j','link','show'))}
        need(names=={'lo',dev},'ISOLATION_INTERFACE_SCOPE')
        print('R81_WARP_LAB_ONLY_EGRESS=TEMPORARY_WIREGUARD',flush=True)
        try:
            trace=get_https(ns,'www.cloudflare.com',ips['www.cloudflare.com'],'/cdn-cgi/trace')
            t=dict(line.split('=',1) for line in trace.splitlines() if '=' in line)
            warp=t.get('warp') in ('on','plus')
        except Exception:warp=False
        remote,errors=sample(ns,ips)
        compared={k:(k in remote and k in base and remote[k]!=base[k]) for k in ('api.ipify.org','ifconfig.me','stun')}
        handshake=run('ip','netns','exec',ns,'wg','show',dev,'latest-handshakes').decode().strip().split()
        fresh=len(handshake)==2 and 0<=time.time()-int(handshake[1])<=90
        print('R81_WARP_LAB_PACKET_PROOF='+json.dumps({'warp_trace':warp,'wireguard_handshake':fresh,'https_ipify_egress_changed':compared['api.ipify.org'],'https_ifconfig_egress_changed':compared['ifconfig.me'],'udp_stun_egress_changed':compared['stun'],'errors':errors,'ipv6_report_separate':True},sort_keys=True),flush=True)
        v6proof=False
        if v6_configured:
            try:
                result6=ipaddress.IPv6Address(get_https(ns,'api64.ipify.org',v6dst,'/',6))
                v6proof=result6.is_global and str(result6)!=base6
            except Exception:pass
        print('R81_WARP_LAB_IPV6='+json.dumps({'profile_ipv6_present':bool(v6),'configured':v6_configured,'https_public_egress_verified':v6proof,'direct_ipv6_baseline_available':base6 is not None},sort_keys=True),flush=True)
        after=warp and fresh and all(compared.values())
    finally:
        if moved:run('ip','-n',ns,'link','del',dev)
        elif made_dev:run('ip','link','del',dev)
        if made_ns:run('ip','netns','del',ns)
        need(not any(x.split()[0]==ns for x in run('ip','netns','list').decode().splitlines() if x.split()),'NAMESPACE_REMAINS')
        need(run('ip','-j','-4','route','show','table','main')==before,'HOST_MAIN_ROUTE_DRIFT')
        print('R81_WARP_LAB_CLEANUP=PASS; HOST_MAIN_ROUTE_UNCHANGED=YES',flush=True)
    need(after,'DATA_PLANE_NOT_PROVEN')
    print('RESULT=R81_WGCF_ISOLATED_IPV4_TCP_UDP_WARP_EGRESS_PASS',flush=True)
if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--stun':
        try:print(stun(str(ipaddress.IPv4Address(sys.argv[2]))))
        except Exception:sys.exit(1)
    else:
        def terminate(*args):raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM,terminate)
        try:main()
        except (Exception,KeyboardInterrupt) as e:
            print('RESULT=R81_WARP_LAB_REVIEW_'+(str(e) if isinstance(e,Review) else type(e).__name__),flush=True);sys.exit(1)
        finally:print('ROUTER_WRITES=0; VPN_SERVICE_RESTARTS=0; PRODUCTION_FIREWALL_WRITES=0; PROFILE_REUSED=YES',flush=True)
