#!/usr/bin/env python3
"""Real isolated kernel and shared HTTPS/UDP ingress rehearsal on the source.

Only temporary benchmark/private lab network namespaces, synthetic peers,
synthetic certificates and local echo payloads. No host network writes,
production router calls, certbot, DNS changes, service restarts or backup writes.
"""
import argparse
import ast
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import signal
import importlib.util

import panel_config as panel
import fresh_install as fresh
import render_payload as render
import shared_ingress81 as ingress
import source_https as https

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/"fastlab"))
import qualify as q
import probe81 as probe

def emit(name,value="PASS"):
    print("R81_22_"+name+"="+(value if isinstance(value,str) else json.dumps(value,sort_keys=True)),flush=True)

def need(value,code):
    if not value:raise q.Review(code)

def nginx_files(root,role):
    p=root/role
    p.mkdir(mode=0o755)
    p.chmod(0o755)
    return p

def certificate(p,host):
    q.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-days","1",
        "-subj","/CN="+host,"-addext","subjectAltName=DNS:"+host,
        "-keyout",str(p/"privkey.pem"),"-out",str(p/"fullchain.pem")],timeout=30)
    (p/"privkey.pem").chmod(0o600)

def temp_paths(p):
    return "\n".join(f"{k}_temp_path {p}/{k};" for k in ("client_body","proxy","fastcgi","uwsgi","scgi"))

def front_text(p,d,module):
    # The exact same SNI map entry and HTTP-01 location emitted by the
    # target render-only contract are exercised by a real nginx worker.
    return f"""load_module {module};
user www-data;
worker_processes 1;
pid {p}/nginx.pid;
lock_file {p}/nginx.lock;
error_log stderr warn;
events {{ worker_connections 128; }}
stream {{
  map $ssl_preread_server_name $destination {{
    {ingress.tls_map_entry(d)}
    default 127.0.0.1:18443;
  }}
  server {{
    listen 0.0.0.0:443;
    ssl_preread on;
    proxy_protocol on;
    preread_timeout 5s;
    proxy_connect_timeout 3s;
    proxy_timeout 10s;
    proxy_pass $destination;
  }}
}}
http {{
  access_log off;
  {temp_paths(p)}
  server {{
    listen 80 default_server;
    server_name legacy.r8122.test;
    location / {{ return 200 "legacy-http"; }}
  }}
  server {{
    listen 80;
    server_name {panel.DOMAIN};
    {ingress.acme_location(d)}
    location / {{ return 503; }}
  }}
  server {{
    listen 127.0.0.1:18443 ssl proxy_protocol;
    server_name legacy.r8122.test;
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    ssl_certificate {p}/fullchain.pem;
    ssl_certificate_key {p}/privkey.pem;
    location / {{ return 200 "legacy:$remote_addr"; }}
  }}
}}
"""

# Tiny servers never connect to any non-lab endpoint. All traffic is local.
UDP_SERVER="""import selectors,socket,sys
s=selectors.DefaultSelector()
for arg in sys.argv[2:]:
    x=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);x.bind(('0.0.0.0',int(arg)));s.register(x,selectors.EVENT_READ)
print('READY',flush=True)
while True:
    for k,_ in s.select():
        b,a=k.fileobj.recvfrom(256);k.fileobj.sendto(sys.argv[1].encode()+b,a)
"""
UDP_CLIENT="""import socket,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    s.settimeout(3);s.sendto(b'test',('198.18.11.1',int(sys.argv[1])));print(s.recv(256).decode())
"""
BACKEND="""from http.server import BaseHTTPRequestHandler,HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get('Host')!='bgp.geniusapps.store' or self.headers.get('X-Genius-Proxy')!='b'*64:
            self.send_error(403);return
        self.send_response(200);self.end_headers();self.wfile.write(b'backend-auth-proxy-pass')
    def log_message(self,*a):pass
HTTPServer(('127.0.0.1',18645),H).serve_forever()
"""

def nginx_start(lab,role,p,config,binary):
    path=p/"nginx.conf";path.write_text(config);path.chmod(0o600)
    args=[binary,"-e","stderr","-p",str(p)+"/","-c",str(path)]
    lab.ex(role,*args,"-t",timeout=15)
    log=(p/"log").open("w")
    try:return lab.start(role,*args,"-g","daemon off;",log=log)
    finally:log.close()

def curl(lab,host,port,path,p=None,extra=()):
    args=["curl","--noproxy","*","--fail","--silent","--show-error","--max-time","4",
          "--resolve",f"{host}:{port}:198.18.11.1"]
    if p:args+=["--cacert",str(p/"fullchain.pem")]
    return lab.ex("router",*args,*extra,("https" if port==443 else "http")+"://"+host+path,timeout=6).strip()

def retry_curl(lab,*args):
    for _ in range(12):
        try:return curl(lab,*args)
        except q.Review:time.sleep(.25)
    return curl(lab,*args)

def shared_lab():
    binary=https.BIN;module="/etc/genius-r81-source-https/ngx_stream_module.so"
    need(Path(binary).is_file() and Path(module).is_file(),"SOURCE_NGINX_COMPATIBILITY_REQUIRED")
    q.WAN="r81front"
    with q.Lab("r8122-shared-ingress") as lab:
        lab.setup() # edge=shared frontend, wan=Routing Panel, router=test client
        lab.root.chmod(0o755)
        d=ingress.endpoint("underlay","198.18.11.1","10.253.248.0/30",host_veth=q.WAN,peer_veth="uplink")
        lab.ip("edge","addr","add",d["gateway"]+"/30","dev",q.WAN)
        lab.ip("wan","addr","add",d["target"]+"/30","dev","uplink")
        lab.ip("wan","route","add","198.18.11.0/24","via",d["gateway"])
        lab.ip("router","route","add",d["subnet"],"via","198.18.11.1")
        # This simulates an independently existing owner firewall. The R81
        # NAT fragment must leave it bit-for-bit intact and must not override it.
        foreign=f"""table inet r8122_foreign {{
 chain forward {{
  type filter hook forward priority filter; policy drop;
  ct state established,related accept
  iifname "underlay" oifname "{q.WAN}" ip daddr {d['target']} udp dport {{ 1701, 51826 }} accept
  iifname "{q.WAN}" oifname "underlay" ip saddr {d['target']} accept
 }}
}}"""
        lab.nft(foreign)
        before=lab.ex("edge","nft","-j","-s","list","table","inet","r8122_foreign")
        lab.nft(ingress.ingress_nft(d))
        need(before==lab.ex("edge","nft","-j","-s","list","table","inet","r8122_foreign"),"FOREIGN_FILTER_CHANGED")
        # This global-drop perimeter is installed ONLY inside the lab Routing
        # Panel namespace; the independent shared frontend still forwards UDP.
        for suffix in (("-c","-f","-"),("-f","-")):
            lab.ex("wan","nft",*suffix,stdin=fresh.perimeter_text("uplink",management_only=True))
        front=nginx_files(lab.root,"front-nginx")
        route=nginx_files(lab.root,"route-nginx")
        nginx_files(route,"nginx")
        certificate(front,"legacy.r8122.test");certificate(route,panel.DOMAIN)
        token=secrets.token_hex(32)
        web=route/"webroot";challenge=web/".well-known"/"acme-challenge"
        challenge.mkdir(parents=True)
        for p in (web,web/".well-known",challenge):p.chmod(0o755)
        proof=challenge/token;proof.write_text(token);proof.chmod(0o644)
        conf=panel.nginx_text("b"*64,True,cert_path=str(route),probe_token=token,proxy_gateway=d["gateway"])
        conf=conf.replace("/run/genius-auto-vpn-r5-nginx",str(route/"nginx")).replace(panel.WEBROOT,str(web))
        conf=conf.replace("error_log stderr warn;",f"lock_file {route}/nginx.lock;\nerror_log stderr warn;")
        # Additional LAB-ONLY location proves PROXY protocol preserves the
        # original test client's address instead of the shared gateway.
        conf=conf.replace("    location / {\n      proxy_pass","    location = /r8122-client-ip { return 200 \"$remote_addr\"; }\n    location / {\n      proxy_pass")
        lab.start("wan",sys.executable,"-u","-c",BACKEND)
        nginx_start(lab,"wan",route,conf,binary)
        nginx_start(lab,"edge",front,front_text(front,d,module),binary)
        need(retry_curl(lab,panel.DOMAIN,443,"/r81-coexist-probe-"+token,route)==token,"SNI_BGP_NONCE")
        need(retry_curl(lab,panel.DOMAIN,443,"/r8122-client-ip",route)=="198.18.11.2","SNI_PROXY_REAL_IP")
        need(retry_curl(lab,panel.DOMAIN,443,"/login",route)=="backend-auth-proxy-pass","BACKEND_PROXY_BOUNDARY")
        need(retry_curl(lab,"legacy.r8122.test",443,"/",front)=="legacy:198.18.11.2","LEGACY_SNI_PRESERVATION")
        need(retry_curl(lab,panel.DOMAIN,80,"/.well-known/acme-challenge/"+token)==token,"HTTP01_CHALLENGE")
        need(retry_curl(lab,"legacy.r8122.test",80,"/")=="legacy-http","FOREIGN_HTTP_PRESERVATION")
        try:curl(lab,panel.DOMAIN,443,"/",route,extra=("-H","Host: legacy.r8122.test"))
        except q.Review:pass
        else:raise q.Review("FOREIGN_HOST_ACCEPTED")
        emit("LAB_SHARED_HTTPS_HTTP01_SNI_PROXY_REAL_IP")
        # Real UDP DNAT plus unrelated endpoint on the same isolated frontend.
        a=lab.start("wan",sys.executable,"-u","-c",UDP_SERVER,"routing:","1701","51826",pipe=True)
        b=lab.start("edge",sys.executable,"-u","-c",UDP_SERVER,"foreign:","51824",pipe=True)
        need(a.line()==b.line()=="READY","UDP_RESPONDER")
        for port,prefix in ((1701,"routing:"),(51826,"routing:"),(51824,"foreign:")):
            raw=lab.ex("router",sys.executable,"-c",UDP_CLIENT,str(port),timeout=5).strip()
            need(raw==prefix+"test","UDP_INGRESS")
        need(before==lab.ex("edge","nft","-j","-s","list","table","inet","r8122_foreign"),"FOREIGN_FILTER_CHANGED")
        emit("LAB_UDP_1701_51826_AND_FOREIGN_51824")
        emit("LAB_SHARED_FIREWALL_SCOPE")
    emit("SHARED_INGRESS_LAB_CLEANUP")

def extract_runtime(stage):
    # Only execute pure functions from pinned/rendered source, never import the
    # host-installed production worker or its potentially mutable state.
    root=stage/"opt"
    p=root/"genius-auto-vpn-r55"/"production_host.py"
    tree=ast.parse(p.read_text())
    names={"set_lines","rule_lines","create_batch"}
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    need({n.name for n in nodes}==names,"V7_BUILDER")
    env={"TABLE":"inet genius_auto_vpn_r8","SOURCE":"r55_sources","DEST":"r55_destinations",
         "COMMENTS":("GENIUS-R55-NEW","GENIUS-R55-RETRY"),"MARK":"0x47333601"}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(p),"exec"),env)
    fleet=root/"genius-l2tp-r70"/"fleet.py"
    assignments=[n.value for n in ast.parse(fleet.read_text()).body if isinstance(n,ast.Assign)
                 and any(isinstance(t,ast.Name) and t.id=="GUARD" for t in n.targets)]
    need(len(assignments)==1 and isinstance(assignments[0],ast.JoinedStr),"V6_BUILDER")
    guard=eval(compile(ast.Expression(assignments[0]),str(fleet),"eval"),
               {"__builtins__":{},"TABLE":"genius_l2tp_r70","POOL":"10.253.247.0/24","LOCAL":"10.253.247.1"})
    return (root/"genius-auto-vpn-r8"/"guard.nft").read_text(),env["create_batch"](),guard

def fast_lab():
    with tempfile.TemporaryDirectory(prefix="genius-r8122-staged-",dir="/run") as temp:
        stage=Path(temp)/"root"
        settings=dict(wan="r81wan",public_ipv4="8.8.4.4",local_ipv4="198.18.10.1",
           wan_gateway="198.18.10.2",collector_url="https://cdn.geniusapps.store/collector/history.json",
           owner="labadmin",coexist=True)
        render.render(HERE/"payload",stage,settings)
        v7,batch,v6=extract_runtime(stage)
        spec=importlib.util.spec_from_file_location("fast77",stage/"opt/genius-fast77/fast77.py")
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules["fast77"]=mod
        # The probe only calls draft(), and installs those rules inside random
        # lab namespaces with synthetic WG keys and private mounted CHAP config.
        probe.qualify("r81wan",v7_guard=v7,v7_batch=batch,v6_guard=v6)
    emit("STAGED_EXACT_DIRECTIONAL_FASTTRACK_KERNEL_LAB")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fasttrack-only',action='store_true',help='Resume after the previously passed shared ingress lab; fresh synthetic FastTrack namespaces only')
    args=parser.parse_args()
    need(os.geteuid()==0,"ROOT_REQUIRED")
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    host=Path("/proc/1/ns/net").stat().st_ino
    need(Path("/proc/self/ns/net").stat().st_ino==host,"HOST_NETWORK_REQUIRED")
    # This source-only lab is never an installation or cutover. Verify the
    # known source address and route, and leave the host sysctl unchanged.
    defaults=json.loads(q.run(["ip","-j","-4","route","show","default"]))
    need(len(defaults)==1 and defaults[0].get("dev")=="ens4" and defaults[0].get("gateway")=="10.148.0.1","SOURCE_WAN_REVIEW")
    addresses=json.loads(q.run(["ip","-j","-4","addr","show","dev","ens4"]))
    need(any(x.get("local")==https.LOCAL for row in addresses for x in row.get("addr_info",[])),"SOURCE_ADDRESS_REVIEW")
    forward=Path("/proc/sys/net/ipv4/ip_forward").read_text()
    render.check_payload(HERE/"payload")
    if args.fasttrack_only:emit("SHARED_INGRESS_LAB","NOT_REPEATED_PREVIOUS_PASS_REQUIRED")
    else:
        emit("LAB_STAGE","SHARED_INGRESS")
        shared_lab()
    emit("LAB_STAGE","STAGED_DIRECTIONAL_FASTTRACK")
    fast_lab()
    need(Path("/proc/self/ns/net").stat().st_ino==host and Path("/proc/sys/net/ipv4/ip_forward").read_text()==forward,
         "HOST_NETWORK_OR_FORWARDING_CHANGED")
    emit("PRODUCTION_FIREWALL_WRITES","0")
    emit("ROUTER_CONFIGURATION_WRITES","0")
    emit("SERVICE_RESTARTS","0")
    emit("ACTUAL_TARGET_INSTALLATION","DEFERRED")
    print("RESULT=R81_22A_FASTTRACK_ONLY_LAB_PASS" if args.fasttrack_only else "RESULT=R81_22_ISOLATED_SHARED_NETWORK_AND_FASTTRACK_LAB_PASS",flush=True)

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        code=str(e) if isinstance(e,q.Review) and str(e).replace("_","").isalnum() and len(str(e))<100 else type(e).__name__
        if isinstance(e,q.Review):emit("LAB_REVIEW_DETAIL",str(e)[:280])
        print("RESULT=R81_22_LAB_REVIEW_"+code,flush=True)
        raise SystemExit(1) from None
