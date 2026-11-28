#!/usr/bin/env python3
"""R81.24 bounded automatic shared-network candidate.

Only unclaimed ingress and a host with no pre-existing firewall are eligible.
Never take over an arbitrary web frontend or replace foreign rules. The
preprovisioned coexistence route remains supported for complex hosts.
"""
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile

DOMAIN="bgp.geniusapps.store"
NAME="genius-r81"
HOST_IF="r81host"
NS_IF="r81wan"
NETNS=Path("/run/netns")/NAME
CONFIG=Path("/etc/genius-r81-network")
CODE=Path("/opt/genius-r81-network")
RESOLVER=Path("/etc/netns")/NAME
UNIT=Path("/etc/systemd/system/genius-r81-netns.service")
FRONT_UNIT=Path("/etc/systemd/system/genius-r81-shared-front.service")
STATE=Path("/run/genius-r81-network-state.json")
NAT="genius_r81_auto_nat"
GUARD="genius_r81_auto_guard"
MODULE=Path("/usr/lib/nginx/modules/ngx_stream_module.so")
FORWARD=Path("/proc/sys/net/ipv4/ip_forward")
READY=Path("/etc/genius-r81/namespace-forward-enabled")
PORTS={"tcp":{80,443,18644},"udp":{1701,51826}}
POOLS=[ip.IPv4Network(s) for s in ("10.253.246.0/24","10.253.247.0/24")]
PRIVATE=[ip.IPv4Network(s) for s in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]
BLOCKED="0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4"
PACKAGE_MAP=("git","wireguard-tools","nftables","iptables","ppp","xl2tpd","nginx","libnginx-mod-stream",
             "certbot","python3-cryptography","gh","curl","ca-certificates","iproute2",
             "iputils-ping","openssl","conntrack","openssh-client")
DEFAULT_UNITS=("nginx.service","xl2tpd.service","certbot.timer","nftables.service")

class Review(RuntimeError):pass
def need(ok,code):
    if not ok:raise Review(code)
def run(*args,data=None,timeout=25,check=True,env=None):
    r=subprocess.run(args,input=data,capture_output=True,timeout=timeout,env=env)
    if check and r.returncode:raise Review("AUTO_COMMAND_FAILED_"+Path(args[0]).name.upper().replace("-","_"))
    return r
def out(*args):return run(*args).stdout.decode()
def obj(*args):return json.loads(out(*args))
def exists(p):return os.path.lexists(p)
def inode(p):
    s=p.stat()
    return [s.st_dev,s.st_ino]
def require_host():
    need(os.geteuid()==0 and inode(Path("/proc/self/ns/net"))==inode(Path("/proc/1/ns/net"))
         and Path("/run/systemd/system").is_dir(),"AUTO_HOST_ROOT_SYSTEMD_REQUIRED")
def say(x):print(x,flush=True)

def write_new(p,body,mode=0o600):
    fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        os.fchmod(f.fileno(),mode)
        f.write(body.encode() if isinstance(body,str) else body);f.flush();os.fsync(f.fileno())
def read_owned(p):
    s=p.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,"AUTO_FILE_OWNERSHIP")
    return p.read_text()

def validate(d):
    need(set(d)=={"wan","local","public","subnet","gateway","target","initial_forward"},"AUTO_CONFIG_SCHEMA")
    need(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",d["wan"]) is not None and d["wan"] not in ("lo",HOST_IF,NS_IF),"AUTO_WAN")
    local,pub=ip.IPv4Address(d["local"]),ip.IPv4Address(d["public"])
    need(not(local.is_unspecified or local.is_loopback or local.is_link_local or local.is_multicast)
         and pub.is_global and not pub.is_multicast and not pub.is_reserved,"AUTO_IP")
    n=ip.IPv4Network(d["subnet"],strict=True)
    need(n.prefixlen==30 and any(n.subnet_of(x) for x in PRIVATE)
         and not any(n.overlaps(x) for x in POOLS) and local not in n,"AUTO_SUBNET")
    need(list(map(str,n.hosts()))==[d["gateway"],d["target"]] and d["initial_forward"] in ("0","1"),"AUTO_CONFIG_VALUES")
    return d

def routes_networks(routes,addresses):
    nets=[]
    for r in routes:
        dst=r.get("dst","default")
        if dst!="default":nets.append(ip.IPv4Network(dst,strict=False))
    for l in addresses:
        for a in l.get("addr_info",[]):
            if a.get("family")=="inet":
                nets.append(ip.IPv4Network(f"{a['local']}/{a['prefixlen']}",strict=False))
    return nets

def select_network(defaults,addresses,routes,links,rules,public,initial_forward):
    need(len(defaults)==1 and not defaults[0].get("multipath") and not defaults[0].get("nexthops"),"AUTO_DEFAULT_ROUTE")
    route=defaults[0];wan=route.get("dev","")
    need(route.get("dst")=="default" and route.get("gateway"),"AUTO_DEFAULT_GATEWAY")
    candidates=[a["local"] for l in addresses if l.get("ifname")==wan for a in l.get("addr_info",[])
                if a.get("family")=="inet" and a.get("scope")=="global"]
    need(len(candidates)==1 and route.get("prefsrc",candidates[0])==candidates[0],"AUTO_WAN_ADDRESS")
    names={l["ifname"] for l in links}
    need(not(names&{HOST_IF,NS_IF}) and wan in names,"AUTO_LINK_COLLISION")
    if initial_forward=="0":
        # Changing host ip_forward changes kernel forwarding defaults. Only
        # do it for a simple, non-routing host, after explicit authorization.
        need(names=={"lo",wan},"AUTO_FORWARDING_REQUIRES_SIMPLE_HOST")
    need({(r.get("priority"),r.get("table")) for r in rules}==
         {(0,"local"),(32766,"main"),(32767,"default")} and len(rules)==3 and all(r.get("src","all")=="all" and not set(r)-{"priority","src","table","protocol"} for r in rules),"AUTO_POLICY_ROUTE_REVIEW")
    # Do not accidentally reuse another project's VPN address or route pool.
    used=routes_networks(routes,addresses)
    need(not any(n.overlaps(pool) for n in used for pool in POOLS),"AUTO_EXISTING_VPN_POOL_COLLISION")
    for block in ("10.253.248.0/24","10.253.249.0/24","172.31.248.0/24"):
        for n in ip.IPv4Network(block).subnets(new_prefix=30):
            if not any(n.overlaps(x) for x in used+POOLS):
                a,b=map(str,n.hosts())
                return validate(dict(wan=wan,local=candidates[0],public=public,subnet=str(n),gateway=a,target=b,initial_forward=initial_forward))
    raise Review("AUTO_NO_FREE_LINK_SUBNET")

def host_snapshot(public):
    return select_network(obj("ip","-j","-4","route","show","default"),obj("ip","-j","-4","addr","show"),
                          obj("ip","-j","-4","route","show","table","all"),obj("ip","-j","link","show"),
                          obj("ip","-j","-4","rule","show"),public,FORWARD.read_text().strip())

def occupied_ports(listeners):
    return sorted(f"{proto}/{port}" for proto,port in listeners if port in PORTS.get(proto,()))

def legacy_empty(text):
    for line in text.splitlines():
        if line.startswith("-A ") or (line.startswith(":") and len(line.split())>=2 and line.split()[1]!="ACCEPT"):
            return False
    return True

def firewall_empty():
    need(not any("table" in x for x in obj("nft","-j","list","tables")["nftables"]),"AUTO_FOREIGN_FIREWALL_REVIEW")
    for tool in ("iptables-legacy-save","ip6tables-legacy-save"):
        need(shutil.which(tool) is not None and legacy_empty(out(tool)),"AUTO_LEGACY_FIREWALL_REVIEW")

def nft_text(d):
    d=validate(d);w,l,p,g,t=(d[k] for k in ("wan","local","public","gateway","target"))
    return f"""table ip {NAT} {{
 chain in_nat {{
  type nat hook prerouting priority dstnat + 5; policy accept;
  iifname "{w}" ip daddr {l} udp dport {{ 1701, 51826 }} dnat to {t}
  iifname "{w}" ip daddr {l} tcp dport 18644 dnat to {t}
  iifname "{HOST_IF}" ip saddr {t} ip daddr {p} tcp dport {{ 80, 443 }} dnat to {g}
  iifname "{HOST_IF}" ip saddr {t} ip daddr {p} tcp dport 18644 dnat to {t}
 }}
 chain out_nat {{
  type nat hook postrouting priority srcnat + 5; policy accept;
  iifname "{HOST_IF}" oifname "{HOST_IF}" ip saddr {t} ip daddr {t} tcp dport 18644 snat to {g}
  iifname "{HOST_IF}" oifname "{w}" ip saddr {t}/32 masquerade
 }}
}}
table inet {GUARD} {{
 chain input {{
  type filter hook input priority filter + 5; policy accept;
  iifname "{HOST_IF}" ct state established,related accept
  iifname "{HOST_IF}" ip saddr {t} ip daddr {g} ct status dnat tcp dport {{ 80, 443 }} accept
  iifname "{HOST_IF}" drop
 }}
 chain forward {{
  type filter hook forward priority filter + 5; policy accept;
  iifname "{HOST_IF}" ip saddr != {t} drop
  iifname "{HOST_IF}" oifname "{HOST_IF}" ip saddr {t} ip daddr {t} ct status dnat tcp dport 18644 accept
  iifname "{HOST_IF}" oifname "{HOST_IF}" ct state established,related accept
  iifname "{w}" oifname "{HOST_IF}" ip daddr {t} ct state established,related accept
  iifname "{w}" oifname "{HOST_IF}" ip daddr {t} ct status dnat udp dport {{ 1701, 51826 }} accept
  iifname "{w}" oifname "{HOST_IF}" ip daddr {t} ct status dnat tcp dport 18644 accept
  iifname "{HOST_IF}" oifname "{w}" ip daddr {{ {BLOCKED} }} drop
  iifname "{HOST_IF}" oifname "{w}" ip saddr {t}/32 accept
  iifname "{HOST_IF}" drop
  oifname "{HOST_IF}" drop
 }}
}}
"""

def proxy_text(d):
    d=validate(d);l,g,t=(d[k] for k in ("local","gateway","target"))
    return f"""load_module {MODULE};
user www-data;
worker_processes 1;
pid /run/genius-r81-shared-front/nginx.pid;
lock_file /run/genius-r81-shared-front/nginx.lock;
error_log stderr warn;
events {{ worker_connections 256; }}
stream {{
  map $ssl_preread_server_name $destination {{
    {DOMAIN} {t}:443;
    default "";
    include {CONFIG}/sni/*.map;
  }}
  server {{
    listen {l}:443;
    listen {g}:443;
    ssl_preread on;
    proxy_protocol on;
    preread_timeout 5s;
    proxy_connect_timeout 3s;
    proxy_timeout 60s;
    proxy_bind {g};
    proxy_pass $destination;
  }}
}}
http {{
  access_log off;
  server_tokens off;
  client_body_temp_path /run/genius-r81-shared-front/client_body;
  proxy_temp_path /run/genius-r81-shared-front/proxy;
  fastcgi_temp_path /run/genius-r81-shared-front/fastcgi;
  uwsgi_temp_path /run/genius-r81-shared-front/uwsgi;
  scgi_temp_path /run/genius-r81-shared-front/scgi;
  server {{
    listen {l}:80 default_server;
    listen {g}:80 default_server;
    server_name {DOMAIN};
    if ($host != {DOMAIN}) {{ return 444; }}
    location / {{
      proxy_pass http://{t}:80;
      proxy_set_header Host {DOMAIN};
      proxy_connect_timeout 3s;
      proxy_read_timeout 10s;
    }}
  }}
  include {CONFIG}/http/*.conf;
}}
"""

def unit_text():
    return f"""[Unit]
Description=GENIUS R81 isolated persistent shared-host network
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=/usr/bin/python3 -B {CODE}/auto_network81.py start
ExecStop=/usr/bin/python3 -B {CODE}/auto_network81.py stop
TimeoutStartSec=90
TimeoutStopSec=90
[Install]
WantedBy=multi-user.target
"""
def front_unit_text():
    cmd=f"/usr/sbin/nginx -e stderr -p {CONFIG}/ -c {CONFIG}/nginx.conf"
    return f"""[Unit]
Description=GENIUS R81 dedicated shared HTTP and SNI frontend
Requires=genius-r81-netns.service
After=genius-r81-netns.service
[Service]
Type=simple
RuntimeDirectory=genius-r81-shared-front
RuntimeDirectoryMode=0755
ExecStartPre={cmd} -t
ExecStart={cmd} -g 'daemon off;'
ExecReload={cmd} -s reload
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
"""

def table_present(family,name):
    return any(x.get("table",{}).get("name")==name and x["table"].get("family")==family for x in obj("nft","-j","list","tables")["nftables"])
def table_handle(family,name):
    rows=obj("nft","-j","-a","list","table",family,name)["nftables"]
    found=[x["table"] for x in rows if x.get("table",{}).get("family")==family and x["table"].get("name")==name]
    need(len(found)==1 and type(found[0].get("handle")) is int,"AUTO_TABLE_HANDLE_REVIEW")
    return found[0]["handle"]
def table_delete(family,name):
    if table_present(family,name):run("nft","delete","table",family,name)

def clean_start_state():
    need(not exists(NETNS) and not exists(STATE) and not table_present("ip",NAT) and not table_present("inet",GUARD),"AUTO_RESERVED_NETWORK_ALREADY_EXISTS")
    names={l["ifname"] for l in obj("ip","-j","link","show")}
    need(not names&{HOST_IF,NS_IF},"AUTO_LINK_COLLISION")

def start_network():
    require_host()
    d=validate(json.loads(read_owned(CONFIG/"network.json")))
    clean_start_state()
    live=host_snapshot(d["public"])
    # The persisted subnet may no longer be the first free candidate if
    # other services appeared. Never use a subnet that now overlaps them.
    need(live["wan"]==d["wan"] and live["local"]==d["local"],"AUTO_WAN_CHANGED")
    used=routes_networks(obj("ip","-j","-4","route","show","table","all"),obj("ip","-j","-4","addr","show"))
    need(not any(ip.IPv4Network(d["subnet"]).overlaps(x) for x in used),"AUTO_SUBNET_NOW_OCCUPIED")
    before=FORWARD.read_text().strip()
    created=link=rules=False
    try:
        run("ip","netns","add",NAME);created=True
        run("ip","link","add",HOST_IF,"type","veth","peer","name",NS_IF);link=True
        run("ip","link","set",NS_IF,"netns",NAME)
        run("ip","addr","add",d["gateway"]+"/30","dev",HOST_IF)
        run("ip","link","set",HOST_IF,"up")
        run("ip","-n",NAME,"link","set","lo","up")
        run("ip","-n",NAME,"addr","add",d["target"]+"/30","dev",NS_IF)
        run("ip","-n",NAME,"link","set",NS_IF,"up")
        run("ip","-n",NAME,"route","add","default","via",d["gateway"],"dev",NS_IF)
        # Only the persisted activation marker can enable forwarding inside
        # the namespace after a successful restore. No host activation here.
        enabled="1" if exists(READY) and read_owned(READY)=="1\n" else "0"
        if exists(READY):need(enabled=="1","AUTO_NAMESPACE_ACTIVATION_MARKER")
        run("ip","netns","exec",NAME,"sysctl","-w","net.ipv4.ip_forward="+enabled)
        batch=nft_text(d).encode()
        run("nft","-c","-f","-",data=batch)
        run("nft","-f","-",data=batch);rules=True
        if before=="0":run("sysctl","-w","net.ipv4.ip_forward=1")
        need(FORWARD.read_text().strip()=="1","AUTO_HOST_FORWARD_READBACK")
        state={"inode":inode(NETNS),"link":obj("ip","-j","link","show",HOST_IF)[0]["ifindex"],
               "tables":[table_handle("ip",NAT),table_handle("inet",GUARD)]}
        write_new(STATE,json.dumps(state))
        say("R81_AUTO_NAMESPACE=PASS")
    except BaseException:
        if rules:
            for family,name in (("ip",NAT),("inet",GUARD)):table_delete(family,name)
        if link:run("ip","link","del",HOST_IF,check=False)
        if created:run("ip","netns","del",NAME,check=False)
        if before=="0" and FORWARD.read_text().strip()=="1":run("sysctl","-w","net.ipv4.ip_forward=0")
        raise

def stop_network():
    require_host()
    s=json.loads(read_owned(STATE))
    need(exists(NETNS) and inode(NETNS)==s["inode"]
         and obj("ip","-j","link","show",HOST_IF)[0]["ifindex"]==s["link"]
         and not out("ip","netns","pids",NAME).strip()
         and s["tables"]==[table_handle("ip",NAT),table_handle("inet",GUARD)],"AUTO_STOP_OWNERSHIP_REVIEW")
    for family,name in (("ip",NAT),("inet",GUARD)):table_delete(family,name)
    run("ip","link","del",HOST_IF)
    run("ip","netns","del",NAME)
    STATE.unlink()
    # Do not turn off global forwarding during regular shutdown: another
    # future project may legitimately depend on it.

def safe_apt_plan(text):
    # A true install-only transaction, no upgrade/removal/downgrade.
    return (not re.search(r"(?m)^(?:Remv|Purg) |^Inst \S+ \[",text)
            and re.search(r"(?m)^0 upgraded, \d+ newly installed, 0 to remove and \d+ not upgraded\.",text) is not None)

def unit_state(unit):
    return run("systemctl","show",unit,"-p","LoadState","--value",check=False).stdout.decode().strip()
def is_active(unit):return run("systemctl","is-active","--quiet",unit,check=False).returncode==0
def ensure_deps(tools,listeners,d):
    try:import cryptography
    except ImportError:crypto=False
    else:crypto=True
    missing=any(shutil.which(t) is None for t in (*tools,"iptables-legacy-save","ip6tables-legacy-save")) or not crypto or not MODULE.is_file()
    if not missing:return
    # Do not run a package manager on an existing application/network stack.
    need(d["initial_forward"]=="0" and all(p in {22,53,68,123,323,5355,546} for _,p in listeners)
         and not exists(Path("/usr/sbin/policy-rc.d")),"AUTO_DEPENDENCIES_REQUIRE_CLEAN_HOST")
    before={u:unit_state(u) for u in DEFAULT_UNITS}
    policy=Path("/usr/sbin/policy-rc.d")
    write_new(policy,"#!/bin/sh\nexit 101\n",0o755)
    env={**os.environ,"LC_ALL":"C","DEBIAN_FRONTEND":"noninteractive","NEEDRESTART_MODE":"l"}
    args=("apt-get","--no-install-recommends","--no-upgrade","--no-remove")
    try:
        run("apt-get","update",timeout=600,env=env)
        plan=run(*args,"-s","install",*PACKAGE_MAP,timeout=120,env=env).stdout.decode()
        need(safe_apt_plan(plan),"AUTO_APT_UPGRADE_OR_REMOVAL_REFUSED")
        run(*args,"-y","-o","Dpkg::Options::=--force-confold","install",*PACKAGE_MAP,timeout=1200,env=env)
        for unit in DEFAULT_UNITS:
            if before[unit]=="not-found" and unit_state(unit)=="loaded":
                # Default daemons newly installed for our binaries must not
                # reserve our ports on reboot. Never disable existing units.
                need(not is_active(unit),"AUTO_NEW_DEFAULT_SERVICE_ACTIVE")
                run("systemctl","disable",unit)
    finally:
        if read_owned(policy)=="#!/bin/sh\nexit 101\n":policy.unlink()
    need(all(shutil.which(t) for t in (*tools,"iptables-legacy-save","ip6tables-legacy-save")) and MODULE.is_file(),"AUTO_DEPS_MISSING_AFTER_APT")
    import cryptography


# Synthetic, temporary listeners, before any router identity or account is
# restored. Actual new-target hairpin path (not public provider ingress).
PROBE_SERVER=r"""
import select,socket,ssl,sys,time
from pathlib import Path
root=Path(sys.argv[1]); gateway=sys.argv[2]; nonce=sys.argv[3]
contexts={}
for port,kind in ((443,"domain"),(18644,"ip")):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(root/(kind+".pem")),str(root/(kind+".key")))
    contexts[port]=ctx
listeners={}
for port in (80,443,18644):
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(("0.0.0.0",port));s.listen(8);listeners[s]=port
print("READY",flush=True)
until=time.monotonic()+75
while time.monotonic()<until:
    readable,_,_=select.select(listeners,[],[],.5)
    for server in readable:
        c,peer=server.accept();port=listeners[server]
        try:
            c.settimeout(4)
            if port==443:
                assert peer[0]==gateway
                line=b""
                while not line.endswith(b"\r\n") and len(line)<108:
                    part=c.recv(1)
                    if not part:break
                    line+=part
                assert line.startswith(b"PROXY TCP4 ") and line.endswith(b"\r\n")
            if port in contexts:c=contexts[port].wrap_socket(c,server_side=True)
            raw=b""
            while b"\r\n\r\n" not in raw and len(raw)<8192:
                part=c.recv(1024)
                if not part:break
                raw+=part
            assert raw.split(b"\r\n",1)[0] in [("GET /r81-"+nonce+" HTTP/"+v).encode() for v in ("1.0","1.1")]
            body=nonce.encode()
            c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body)
        except (OSError,AssertionError):pass
        finally:c.close()
"""

def probe_shared_ingress(d):
    import secrets
    nonce=secrets.token_hex(20)
    with tempfile.TemporaryDirectory(prefix="genius-r81-hairpin-",dir="/run") as tmp:
        root=Path(tmp)
        for kind,name,san in (("domain",DOMAIN,"DNS:"+DOMAIN),("ip",d["public"],"IP:"+d["public"])):
            run("openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-days","1",
                "-subj","/CN="+name,"-addext","subjectAltName="+san,
                "-keyout",str(root/(kind+".key")),"-out",str(root/(kind+".pem")),timeout=30)
        proc=subprocess.Popen(["ip","netns","exec",NAME,"/usr/bin/python3","-B","-c",PROBE_SERVER,tmp,d["gateway"],nonce],
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        try:
            ready,_,_=select.select([proc.stdout],[],[],10)
            need(bool(ready) and proc.stdout.readline()==b"READY\n","AUTO_HAIRPIN_PROBE_START")
            common=("ip","netns","exec",NAME,"curl","--noproxy","*","--fail","--silent","--show-error","--max-time","10")
            p=d["public"]
            for port,url,extra in (
                (80,"http://"+DOMAIN,("--resolve",f"{DOMAIN}:80:{p}")),
                (443,"https://"+DOMAIN,("--resolve",f"{DOMAIN}:443:{p}","--cacert",str(root/"domain.pem"))),
                (18644,f"https://{p}:18644",("--cacert",str(root/"ip.pem")))):
                result=run(*common,*extra,url+"/r81-"+nonce,timeout=15)
                need(result.stdout==nonce.encode(),"AUTO_HAIRPIN_"+str(port)+"_UNVERIFIED")
            say("R81_AUTO_HTTP_SNI_PROXY_DIRECT_IP_HAIRPIN=PASS")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
            proc.stdout.close()


def prepare(public):
    """Called only on a target in interactive coexist-auto mode."""
    import coexist81 as co
    import host_preflight as h
    import socket
    require_host()
    need(not any(exists(p) for p in (CONFIG,CODE,RESOLVER,UNIT,FRONT_UNIT,NETNS,STATE)),"AUTO_EXISTING_NAMESPACE_ARTIFACT")
    need(not any(exists(x) for x in co.ROUTING_PATHS),"AUTO_EXISTING_ROUTING")
    for unit in (UNIT,FRONT_UNIT):
        for base in (Path("/run/systemd/system"),Path("/usr/lib/systemd/system"),Path("/lib/systemd/system"),UNIT.parent):
            need(not exists(base/unit.name) and not exists(base/(unit.name+".d")),"AUTO_RESERVED_UNIT_CONFLICT")
    need(not any(is_active(u) for u in ("ufw.service","firewalld.service","nftables.service","netfilter-persistent.service","docker.service","containerd.service")),"AUTO_FOREIGN_NETWORK_OWNER")
    listeners=h.parse_listeners(out("ss","-H","-lntu"))
    need(not occupied_ports(listeners),"AUTO_SHARED_PUBLIC_PORTS_OCCUPIED")
    d=host_snapshot(public)
    # Apply requires DNS already pointing to the independently verified IP.
    answers={x[4][0] for x in socket.getaddrinfo(DOMAIN,None,socket.AF_INET)}
    need(answers=={public},"AUTO_TARGET_DNS_NOT_READY")
    if shutil.which("nft"):
        need(not any("table" in x for x in obj("nft","-j","list","tables")["nftables"]),"AUTO_FOREIGN_FIREWALL_REVIEW")
    for tool in ("iptables-legacy-save","ip6tables-legacy-save"):
        if shutil.which(tool):need(legacy_empty(out(tool)),"AUTO_LEGACY_FIREWALL_REVIEW")
    say("R81_AUTO_NETWORK_PLAN="+json.dumps(d,sort_keys=True))
    need(sys.stdin.isatty() and sys.stderr.isatty(),"AUTO_INTERACTIVE_REQUIRED")
    need(input("Reserve unclaimed ingress 80/443/18644 TCP and 1701/51826 UDP, create isolated network, install missing dependencies on a clean host and enable host forwarding if needed? Type AUTO NETWORK: ")=="AUTO NETWORK","AUTO_NETWORK_NOT_AUTHORIZED")
    ensure_deps(co.TOOLS,listeners,d)
    firewall_empty()
    need(not occupied_ports(h.parse_listeners(out("ss","-H","-lntu"))),"AUTO_PORT_CHANGED")
    need(host_snapshot(public)==d,"AUTO_HOST_CHANGED")
    # Refuse latent default daemon conflicts; never modify an existing unit.
    for unit in ("nginx.service","xl2tpd.service","nftables.service","ufw.service","firewalld.service","netfilter-persistent.service"):
        if not is_active(unit):
            enabled=run("systemctl","is-enabled",unit,check=False).stdout.decode().strip()
            need(enabled not in {"enabled","enabled-runtime","static","indirect","alias"},"AUTO_DEFAULT_DAEMON_BOOT_CONFLICT")
    made=[];started=False
    try:
        if not exists(RESOLVER.parent):
            RESOLVER.parent.mkdir(mode=0o755)
        rs=RESOLVER.parent.lstat()
        need(stat.S_ISDIR(rs.st_mode) and rs.st_uid==0 and not rs.st_mode&0o022,"AUTO_RESOLVER_PARENT_UNSAFE")
        for p,mode in ((CONFIG,0o700),(CODE,0o700),(RESOLVER,0o755),(CONFIG/"sni",0o700),(CONFIG/"http",0o700)):
            p.mkdir(mode=mode);p.chmod(mode);made.append(p)
        write_new(RESOLVER/"resolv.conf","nameserver 1.1.1.1\nnameserver 8.8.8.8\n",0o644)
        write_new(CONFIG/"network.json",json.dumps(d,sort_keys=True)+"\n")
        write_new(CONFIG/"nginx.conf",proxy_text(d))
        write_new(CODE/"auto_network81.py",Path(__file__).read_bytes())
        write_new(UNIT,unit_text(),0o644);made.append(UNIT)
        write_new(FRONT_UNIT,front_unit_text(),0o644);made.append(FRONT_UNIT)
        run("systemctl","daemon-reload")
        run("systemctl","start",UNIT.name,timeout=120);started=True
        run("systemctl","start",FRONT_UNIT.name,timeout=120)
        need(is_active(UNIT.name) and is_active(FRONT_UNIT.name),"AUTO_NETWORK_UNIT_HEALTH")
        co.check_namespace(inside=False)
        # Prove DNS and HTTPS egress from the real isolated target, not host.
        run("ip","netns","exec",NAME,"curl","--noproxy","*","--proto","=https",
            "--fail","--silent","--show-error","--max-time","20","--head","https://github.com/",timeout=25)
        probe_shared_ingress(d)
        run("systemctl","enable",UNIT.name,FRONT_UNIT.name)
        need(all(out("systemctl","is-enabled",u).strip()=="enabled" for u in (UNIT.name,FRONT_UNIT.name)),"AUTO_NETWORK_NOT_PERSISTENT")
        say("R81_AUTO_SHARED_NETWORK=PASS")
    except BaseException:
        # No target application has been installed yet. Only remove our own
        # services and files; never flush the foreign host ruleset.
        if FRONT_UNIT in made:run("systemctl","disable","--now",FRONT_UNIT.name,check=False)
        if UNIT in made:run("systemctl","disable","--now",UNIT.name,check=False)
        if exists(STATE) or exists(NETNS):raise Review("AUTO_ROLLBACK_NETWORK_REVIEW") from None
        if started and d["initial_forward"]=="0" and FORWARD.read_text().strip()=="1":
            names={l["ifname"] for l in obj("ip","-j","link","show")}
            if names=={"lo",d["wan"]}:run("sysctl","-w","net.ipv4.ip_forward=0")
        for p in reversed(made):
            if p.is_dir():shutil.rmtree(p)
            else:p.unlink(missing_ok=True)
        run("systemctl","daemon-reload",check=False)
        raise

if __name__=="__main__":
    try:
        need(len(sys.argv)==2 and sys.argv[1] in {"start","stop"},"AUTO_RUNTIME_MODE")
        (start_network if sys.argv[1]=="start" else stop_network)()
    except (Exception,KeyboardInterrupt) as e:
        say("RESULT=R81_AUTO_NETWORK_REVIEW_"+(str(e) if isinstance(e,Review) else type(e).__name__))
        raise SystemExit(1) from None
