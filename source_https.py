#!/usr/bin/env python3
"""R81.17: source-only TCP/TLS dispatch, standalone ACME renewal, rollback.

No changes to router state, VPN, firewall, collector data, or old panel database.
The front end selects the TLS upstream using SNI, not an HTTP Host header.
Legacy TLS stays in the existing web process with authenticated local PROXY
protocol and the original source address. Old panel 18644 remains unchanged.
"""
import argparse
import fcntl
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time

DOMAIN="bgp.geniusapps.store"
CDN="cdn.geniusapps.store"
PUBLIC="34.2.142.71"
LOCAL="10.148.0.3"
WEB=Path("/opt/genius-vpn-web-v14/web.py")
ADMIN=Path("/opt/genius-auto-vpn-r5-admin/admin_panel.py")
OLD_NGINX=Path("/etc/genius-auto-vpn-r5-admin/nginx.conf")
TOKEN=OLD_NGINX.parent/"proxy-token"
BASE=Path("/etc/genius-r81-source-https")
ACME=Path("/etc/genius-r81-bgp-acme")
LINEAGE=ACME/"live"/DOMAIN
CERT=LINEAGE/"fullchain.pem"
KEY=LINEAGE/"privkey.pem"
BIN="/opt/genius-auto-vpn-nginx/usr/sbin/nginx"
CERTBOT="/snap/bin/certbot"
UNIT=Path("/etc/systemd/system")
LEGACY="genius-vpn-web-v14.service"
BACK="genius-auto-vpn-r5-backend.service"
PANEL="genius-auto-vpn-r5-https.service"
FRONT="genius-r81-sni.service"
RENEW="genius-r81-bgp-renew.service"
TIMER="genius-r81-bgp-renew.timer"
DROP=UNIT/(LEGACY+".d")/"91-genius-r81-sni.conf"
LEGACY_SOCKET="/run/genius-r81-legacy/web.sock"
RUN="/run/genius-r81-sni"
BGPSOCK=RUN+"/private/bgp.sock"
ORIG={
    WEB:"8ad00ed4ebd3214da266c3227dc620e028e145e78fb5360ecfbf281bd26ac916",
    ADMIN:"f6c463b1b8f3a6d9c987ba215ad57fedbcde7f5fcc4da57fb9d27ffb72d1a93f",
    OLD_NGINX:"60d95ec8810b547a2f612efcd95b9b4e54126f43a921369c16c638b5e5211f9c",
}
PROTECTED=("genius-auto-vpn-r8-v7.service","genius-auto-vpn-r55.service",
           "genius-r70-l2tp.service","genius-r71-route.timer",
           "genius-r77-fastpath.service","genius-r81-github-backup.timer")

class Review(RuntimeError):pass
def need(ok,reason):
    if not ok:raise Review(reason)
def say(s):print(s,flush=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,timeout=60,cwd=None):
    p=subprocess.run(a,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                     timeout=timeout,cwd=cwd)
    # Do not emit configuration/token, child diagnostics or credential data.
    need(p.returncode==0,"COMMAND_"+Path(a[0]).name.upper().replace("-","_"))
    return p.stdout.decode(errors="replace").strip()
def prop(u,k):return run("systemctl","show",u,"-p",k,"--value")
def active(u):return prop(u,"ActiveState")=="active"
def root_regular(p):
    return p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and not p.stat().st_mode&0o022
def protected():
    result={}
    for u in PROTECTED:
        need(active(u),"PROTECTED_INACTIVE_"+u)
        result[u]=prop(u,"MainPID")
    return result
def replace(p,data,mode=0o600,uid=0,gid=0):
    if isinstance(data,str):data=data.encode()
    fd,tmp=tempfile.mkstemp(prefix=".r81-https-",dir=p.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),mode)
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:Path(tmp).unlink(missing_ok=True)
def replace_original(p,data):
    st=p.stat()
    replace(p,data,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
def once(s,old,new):
    need(s.count(old)==1,"BASELINE_SOURCE_SHAPE")
    return s.replace(old,new,1)

PROXY_PARSER=r'''# Only the local nginx worker may supply a source address.
import os, socket, struct, pwd
def r81_proxy_address(request, local_port=443):
    uid=struct.unpack("3i",request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]
    if uid!=pwd.getpwnam("www-data").pw_uid:
        raise OSError("untrusted local proxy")
    deadline=time.monotonic()+2
    line=bytearray()
    while len(line)<108:
        remaining=deadline-time.monotonic()
        if remaining<=0:raise OSError("proxy timeout")
        request.settimeout(remaining)
        ch=request.recv(1)
        if not ch:raise OSError("proxy EOF")
        line+=ch
        if line.endswith(b"\r\n"):break
    try:
        if not line.endswith(b"\r\n"):raise ValueError()
        a=line[:-2].decode("ascii").split(" ")
        if len(a)!=6 or a[:2]!=["PROXY","TCP4"]:raise ValueError()
        src=str(ipaddress.IPv4Address(a[2]))
        ipaddress.IPv4Address(a[3])
        if not a[4].isdigit() or a[5]!=str(local_port):raise ValueError()
        port=int(a[4])
        if not 1<=port<=65535:raise ValueError()
        return src,port
    except (ValueError,UnicodeError):
        raise OSError("invalid proxy header") from None
'''

def patch_web(b,check=True):
    if check:need(sha(b)==ORIG[WEB],"LEGACY_BASELINE")
    s=b.decode()
    s=once(s,"class Server(socketserver.ThreadingMixIn,http.server.HTTPServer):\n",PROXY_PARSER+"""
class Server(socketserver.ThreadingMixIn,http.server.HTTPServer):
    address_family=socket.AF_UNIX
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        os.chmod(self.server_address,0o666)
        self.server_name='localhost'
        self.server_port=443
""")
    s=once(s,"            request.settimeout(8)\n","            addr=r81_proxy_address(request)\n            request.settimeout(8)\n")
    s=once(s,"with Server(('0.0.0.0',443),s,ctx,a.host) as server:","with Server("+repr(LEGACY_SOCKET)+",s,ctx,a.host) as server:")
    compile(s,str(WEB),"exec")
    return s.encode()

def patch_admin(b,check=True):
    if check:need(sha(b)==ORIG[ADMIN],"ADMIN_BASELINE")
    s=b.decode()
    s=once(s,"    origin='https://'+host\n","    allowed_hosts=(host, 'bgp.geniusapps.store') if host=='34.2.142.71:18644' else (host,)\n")
    s=once(s,"            if self.headers.get('Host')!=host or not hmac.compare_digest(self.headers.get('X-Genius-Proxy','').encode(),proxy_token.encode()):self.send(403);return False",
        "            hosts=self.headers.get_all('Host',[])\n            credentials=self.headers.get_all('X-Genius-Proxy',[])\n            if len(hosts)!=1 or hosts[0] not in allowed_hosts or len(credentials)!=1 or not hmac.compare_digest(credentials[0].encode(),proxy_token.encode()):self.send(403);return False")
    s=once(s,"            if self.headers.get('Origin')!=origin:return self.send(403)",
        "            if self.headers.get_all('Origin',[])!=['https://'+self.headers.get('Host')]:return self.send(403)")
    compile(s,str(ADMIN),"exec")
    return s.encode()

def config(token,module):
    need(re.fullmatch(r"[a-zA-Z0-9_-]{32,128}",token) is not None,"PROXY_TOKEN_SHAPE")
    need(re.fullmatch(r"/[A-Za-z0-9_./-]+\.so",str(module)) is not None,"MODULE_PATH")
    return """load_module MODULE;
user www-data;
worker_processes 1;
pid RUN/nginx.pid;
lock_file RUN/nginx.lock;
error_log stderr warn;
events { worker_connections 512; }
stream {
    upstream legacy_tls { server unix:LEGACY; }
    upstream bgp_tls { server unix:BGPSOCK; }
    map $ssl_preread_server_name $destination {
        bgp.geniusapps.store bgp_tls;
        default legacy_tls;
    }
    limit_conn_zone $binary_remote_addr zone=sniip:1m;
    server {
        listen 0.0.0.0:443;
        ssl_preread on;
        preread_timeout 5s;
        proxy_protocol on;
        proxy_connect_timeout 3s;
        proxy_timeout 60s;
        limit_conn sniip 24;
        proxy_pass $destination;
    }
}
http {
    access_log off;
    server_tokens off;
    client_body_temp_path RUN/client_body;
    proxy_temp_path RUN/proxy;
    fastcgi_temp_path RUN/fastcgi;
    uwsgi_temp_path RUN/uwsgi;
    scgi_temp_path RUN/scgi;
    client_max_body_size 4k;
    client_body_timeout 5s;
    client_header_timeout 5s;
    keepalive_timeout 10s;
    limit_conn_zone $binary_remote_addr zone=perip:1m;
    limit_req_zone $binary_remote_addr zone=rate:1m rate=3r/s;
    server {
        listen unix:BGPSOCK ssl proxy_protocol;
        server_name bgp.geniusapps.store;
        set_real_ip_from unix:;
        real_ip_header proxy_protocol;
        if ($ssl_server_name != bgp.geniusapps.store) { return 444; }
        if ($http_host != bgp.geniusapps.store) { return 444; }
        ssl_certificate CERT;
        ssl_certificate_key KEY;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_session_tickets off;
        limit_conn perip 5;
        limit_req zone=rate burst=15 nodelay;
        location / {
            proxy_pass http://127.0.0.1:18645;
            proxy_set_header Host $http_host;
            proxy_set_header X-Genius-Proxy TOKEN;
            proxy_set_header X-Forwarded-For "";
            proxy_connect_timeout 3s;
            proxy_read_timeout 20s;
        }
    }
}
""".replace("MODULE",str(module)).replace("BGPSOCK",BGPSOCK).replace("LEGACY",LEGACY_SOCKET).replace("RUN",RUN).replace("CERT",str(CERT)).replace("KEY",str(KEY)).replace("TOKEN",token)

def acme_args():
    return [CERTBOT,"renew","--cert-name",DOMAIN,"--config-dir",str(ACME),
            "--work-dir","/var/lib/genius-r81-bgp-acme","--logs-dir","/var/log/genius-r81-bgp-acme",
            "--non-interactive","--quiet"]
def cert_check():
    run("openssl","verify","-CAfile","/etc/ssl/certs/ca-certificates.crt","-untrusted",str(CERT),
        "-verify_hostname",DOMAIN,str(CERT))
    run("openssl","x509","-in",str(CERT),"-noout","-checkend","86400")
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(str(CERT),str(KEY))
    return sha(ssl.PEM_cert_to_DER_cert(CERT.read_text().split("-----END CERTIFICATE-----")[0]+"-----END CERTIFICATE-----"))
def request(host,port,path,method="GET",headers=None,connect=None,sni=None):
    ctx=ssl.create_default_context()
    with socket.create_connection((connect or ("127.0.0.1" if port==443 else LOCAL),port),timeout=8) as raw:
        with ctx.wrap_socket(raw,server_hostname=sni or host.split(":")[0]) as s:
            lines=[method+" "+path+" HTTP/1.1","Host: "+host,"Connection: close"]
            for k,v in (headers or {}).items():lines.append(k+": "+v)
            if method=="POST":lines+=["Content-Length: 0","Content-Type: application/x-www-form-urlencoded"]
            s.sendall(("\r\n".join(lines)+"\r\n\r\n").encode())
            r=http.client.HTTPResponse(s);r.begin()
            body=r.read(8*1024*1024+1)
            need(len(body)<=8*1024*1024,"HEALTH_BODY_LIMIT")
            return r.status,r.getheader("Location"),body,sha(s.getpeercert(binary_form=True))
def health(bgp=False):
    c,_,body,_=request(CDN,443,"/collector/history.json")
    need(c==200 and json.loads(body).get("schema_version")==1,"COLLECTOR_HEALTH")
    need(request(PUBLIC,443,"/admin")[:2]==(303,"/login"),"LEGACY_ADMIN_HEALTH")
    need(request(PUBLIC,443,"/api/status")[0]==401,"LEGACY_AUTH_BOUNDARY")
    need(request(PUBLIC+":18644",18644,"/")[:2]==(303,"/login"),"OLD_PANEL_HEALTH")
    if bgp:
        need(request(DOMAIN,443,"/")[:2]==(303,"/login"),"BGP_AUTH_BOUNDARY")
        c,_,body,pin=request(DOMAIN,443,"/login")
        need(c==200 and b"password" in body.lower() and pin==cert_check(),"BGP_LOGIN_CERT")
        need(request(DOMAIN,443,"/login","POST",{"Origin":"https://"+CDN})[0]==403,"BGP_ORIGIN_BOUNDARY")
        # Real network client cannot self-authorize by a forged local proxy header.
        need(request(DOMAIN,443,"/api/live",headers={"X-Genius-Proxy":"invalid"})[:2]==(303,"/login"),"PANEL_AUTH_BOUNDARY")
    return True
def wait_health(bgp=False):
    for _ in range(12):
        try:return health(bgp)
        except (Review,OSError,ValueError,http.client.HTTPException):time.sleep(1)
    return health(bgp)

def module_file():
    candidates=[Path("/opt/genius-auto-vpn-nginx/usr/lib/nginx/modules/ngx_stream_module.so"),
                Path("/usr/lib/nginx/modules/ngx_stream_module.so")]
    for p in candidates:
        if p.exists():
            p=p.resolve(strict=True)
            if root_regular(p):return p
    return None
def module_install():
    # If the stream module was not extracted with nginx, obtain only the
    # distribution package matching its audited build. No package install,
    # upgrade, default nginx activation, or apt service hooks.
    p=module_file()
    if p:return p
    ver="1.24.0-2ubuntu7.21"
    with tempfile.TemporaryDirectory(prefix="r81-nginx-module-",dir="/root") as tmp:
        w=Path(tmp)
        run("apt-get","download","libnginx-mod-stream="+ver,timeout=180,cwd=w)
        pkgs=list(w.glob("libnginx-mod-stream_*.deb"))
        need(len(pkgs)==1,"STREAM_PACKAGE_COUNT")
        d=w/"extract";d.mkdir()
        run("dpkg-deb","-x",str(pkgs[0]),str(d))
        src=d/"usr/lib/nginx/modules/ngx_stream_module.so"
        need(root_regular(src),"STREAM_PACKAGE_SHAPE")
        dest=BASE/"ngx_stream_module.so"
        replace(dest,src.read_bytes(),0o644)
        return dest
def nginx_test(conf,staged=False):
    if staged:
        with tempfile.TemporaryDirectory(prefix="r81-sni-syntax-",dir="/root") as d:
            root=Path(d);(root/"private").mkdir()
            text=conf.read_text().replace(RUN,d).replace("listen 0.0.0.0:443;","listen 127.0.0.1:18443;")
            p=root/"check.conf";replace(p,text)
            run(BIN,"-e","stderr","-p",d+"/","-t","-c",str(p),timeout=30)
    else:run(BIN,"-e","stderr","-p",str(BASE)+"/","-t","-c",str(conf),timeout=30)
def live_canary(conf):
    """Exercise actual live binary/module in a private localhost lab first."""
    with tempfile.TemporaryDirectory(prefix="r81-sni-lab-",dir="/run") as d:
        w=Path(d);gid=pwd.getpwnam("www-data").pw_gid
        os.chown(w,0,gid);os.chmod(w,0o750)
        # mkdir's mode is masked by the caller's umask. A root shell with
        # umask 077 would create 0700 here, denying nginx's worker access.
        private=w/"private"
        private.mkdir(mode=0o750);os.chown(private,0,gid);os.chmod(private,0o750)
        need(stat.S_IMODE(private.stat().st_mode)==0o750 and private.stat().st_gid==gid,
             "CANARY_PRIVATE_DIRECTORY_MODE")
        say("R81_17_CANARY_DIRECTORY_MODE=PASS")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1",0));port=reserve.getsockname()[1]
        legacy=str(w/"legacy.sock")
        body=conf.read_text().replace(RUN,d).replace(LEGACY_SOCKET,legacy).replace(
            "listen 0.0.0.0:443;",f"listen 127.0.0.1:{port};")
        start=body.index("        location / {")
        end=body.index("\n        }",start)+len("\n        }")
        body=body[:start]+r'        location / { return 200 "R81_BGP $remote_addr"; }'+body[end:]
        # Prevent any live backend access from the isolated lab.
        need("18645" not in body,"CANARY_UPSTREAM_SHAPE")
        configpath=w/"lab.conf";replace(configpath,body)
        ns={"time":time,"ipaddress":ipaddress}
        exec(PROXY_PARSER,ns)
        outcomes=[]
        legacy_ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        legacy_ctx.load_cert_chain("/etc/genius-migration-domain-r2/web/domain.pem")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            listener.bind(legacy);os.chmod(legacy,0o666);listener.listen(2)
            listener.settimeout(12)
            def serve():
                try:
                    raw,_=listener.accept()
                    with raw:
                        addr=ns["r81_proxy_address"](raw,port)
                        need(addr[0]=="127.0.0.1","CANARY_REAL_IP")
                        raw.settimeout(5)
                        with legacy_ctx.wrap_socket(raw,server_side=True) as tls:
                            f=tls.makefile("rb")
                            while True:
                                line=f.readline(4097)
                                if line in (b"\r\n",b""):break
                                need(len(line)<=4096,"CANARY_REQUEST")
                            data=b"R81_LEGACY "+addr[0].encode()
                            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(data)).encode()+b"\r\nConnection: close\r\n\r\n"+data)
                        outcomes.append(True)
                except Exception:outcomes.append(False)
            t=threading.Thread(target=serve,daemon=True);t.start()
            errors=w/"nginx-errors"
            fd=os.open(errors,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as err:
                proc=subprocess.Popen([BIN,"-e","stderr","-p",d+"/","-c",str(configpath),"-g","daemon off;"],
                                      stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=err)
            stage="STARTUP"
            try:
                for _ in range(30):
                    need(proc.poll() is None,"CANARY_NGINX_EXIT")
                    if (w/"private/bgp.sock").exists():break
                    time.sleep(.1)
                else:raise Review("CANARY_SOCKET_MISSING")
                stage="BGP_TLS"
                c,_,data,_=request(DOMAIN,port,"/",connect="127.0.0.1")
                need(c==200 and data==b"R81_BGP 127.0.0.1","CANARY_BGP_REAL_IP")
                say("R81_17_CANARY_BGP_TLS=PASS")
                stage="LEGACY_TLS"
                c,_,data,_=request(CDN,port,"/",connect="127.0.0.1")
                need(c==200 and data==b"R81_LEGACY 127.0.0.1","CANARY_LEGACY_TLS")
                t.join(2);need(outcomes==[True],"CANARY_LEGACY_PROXY")
                say("R81_17_CANARY_LEGACY_TLS=PASS")
                stage="CROSS_HOST"
                try:request(CDN,port,"/",connect="127.0.0.1",sni=DOMAIN)
                except (OSError,http.client.HTTPException):pass
                else:raise Review("CANARY_CROSS_HOST_ACCEPTED")
                say("R81_17_LIVE_ISOLATED_SNI_PROXY_AND_REAL_IP=PASS")
            except (Review,OSError,ValueError,http.client.HTTPException):
                # Only classify known diagnostics, never print raw nginx logs
                # which might include configuration contents or other secrets.
                say("R81_17_CANARY_FAILED_STAGE="+stage)
                log=errors.read_bytes()[:65536].lower()
                codes=[label for pattern,label in (
                    (b"permission denied","PERMISSION_DENIED"),
                    (b"no such file or directory","SOCKET_MISSING"),
                    (b"connection refused","CONNECTION_REFUSED"),
                    (b"broken header","PROXY_HEADER"),
                    (b"ssl_do_handshake() failed","TLS_HANDSHAKE"),
                    (b"upstream timed out","UPSTREAM_TIMEOUT"),
                    (b"no resolver defined","UPSTREAM_RESOLVER"),
                    (b"no live upstreams","NO_LIVE_UPSTREAM"),
                    (b"address already in use","LISTENER_CONFLICT"),
                    (b"connect() failed","CONNECT_FAILED"),
                ) if pattern in log]
                say("R81_17_CANARY_NGINX_ERRORS="+json.dumps(codes))
                raise
            finally:
                proc.terminate()
                try:proc.wait(timeout=8)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
                t.join(2)

def nginx_proxy_token(conf, expected):
    """Compare exactly one literal header. Accept nginx quoting/whitespace,
    not variables, includes, escapes, multiple assignments or unknown text."""
    lines=[line for line in conf.splitlines()
           if re.search(r"(?i)\bproxy_set_header[ \t]+X-Genius-Proxy\b",line)]
    need(len(lines)==1,"PROXY_TOKEN_DIRECTIVE_COUNT")
    m=re.fullmatch(r"[ \t]*proxy_set_header[ \t]+X-Genius-Proxy[ \t]+(?:" 
                   r'([A-Za-z0-9_-]{32,128})|"([A-Za-z0-9_-]{32,128})"|'
                   r"'([A-Za-z0-9_-]{32,128})')[ \t]*;[ \t]*",lines[0])
    need(m is not None,"PROXY_TOKEN_DIRECTIVE_SHAPE")
    value=next(x for x in m.groups() if x is not None)
    need(hmac.compare_digest(value,expected),"PROXY_TOKEN_VALUE_MISMATCH")
    return value

def preflight():
    need(os.geteuid()==0,"ROOT_REQUIRED")
    for p,v in ORIG.items():need(root_regular(p) and sha(p.read_bytes())==v,"BASELINE_"+p.name)
    for p in (DROP,UNIT/FRONT,UNIT/RENEW,UNIT/TIMER,BASE):
        need(not os.path.lexists(p),"EXISTING_R81_HTTPS_STATE")
    for u in (LEGACY,BACK,PANEL):need(active(u),"WEB_SERVICE_INACTIVE_"+u)
    need(prop(LEGACY,"User")==prop(LEGACY,"Group")=="geniusvpnweb","LEGACY_UNIT_IDENTITY")
    need(not prop(LEGACY,"RuntimeDirectory"),"LEGACY_RUNTIME_DIRECTORY_CONFLICT")
    af=prop(LEGACY,"RestrictAddressFamilies")
    need(not af or ("AF_UNIX" in af.split() and not af.startswith("~")),"LEGACY_AF_UNIX_REVIEW")
    need(root_regular(TOKEN),"PROXY_TOKEN_FILE")
    token=TOKEN.read_text().strip()
    need(re.fullmatch(r"[a-zA-Z0-9_-]{32,128}",token) is not None,"PROXY_TOKEN_SHAPE")
    nginx_proxy_token(OLD_NGINX.read_text(),token)
    say("R81_17_PROXY_TOKEN_LITERAL_MATCH=PASS")
    need(Path(BIN).is_file() and Path(CERTBOT).exists(),"TOOL_MISSING")
    need({x[4][0] for x in socket.getaddrinfo(DOMAIN,443,socket.AF_INET,socket.SOCK_STREAM)}=={PUBLIC},"DNS_MISMATCH")
    cert_check();health();before=protected()
    patch_web(WEB.read_bytes());patch_admin(ADMIN.read_bytes())
    say("R81_17_EXISTING_HTTPS_AND_AUTH_BASELINE=PASS")
    say("R81_17_STREAM_MODULE="+("FOUND" if module_file() else "EXACT_PACKAGE_DOWNLOAD_REQUIRED"))
    return token,before

def unit_texts():
    return {
        DROP:"[Service]\nRuntimeDirectory=genius-r81-legacy\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=no\n",
        UNIT/FRONT:f"""[Unit]
Description=GENIUS R81 source TLS SNI multiplexer
Wants=network-online.target {LEGACY} {BACK}
After=network-online.target {LEGACY} {BACK}
[Service]
Type=simple
RuntimeDirectory=genius-r81-sni
RuntimeDirectoryMode=0755
ExecStartPre=/usr/bin/install -d -m 0750 -o root -g www-data {RUN}/private
ExecStartPre={BIN} -e stderr -p {BASE}/ -t -c {BASE}/nginx.conf
ExecStart={BIN} -e stderr -p {BASE}/ -c {BASE}/nginx.conf -g 'daemon off;'
ExecReload={BIN} -e stderr -p {BASE}/ -t -c {BASE}/nginx.conf
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2
[Install]
WantedBy=multi-user.target
""",
        UNIT/RENEW:f"""[Unit]
Description=GENIUS R81 independent BGP certificate renewal
After=network-online.target {FRONT}
Wants=network-online.target
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 -B {BASE}/deploy.py --renew
TimeoutStartSec=45min
""",
        UNIT/TIMER:f"""[Unit]
Description=Renew BGP HTTPS certificate automatically
[Timer]
OnCalendar=*-*-* 04,16:00:00
RandomizedDelaySec=30min
Persistent=true
Unit={RENEW}
[Install]
WantedBy=timers.target
"""
    }
def save_backup():
    b=Path(tempfile.mkdtemp(prefix="genius-r81-17-https-backup.",dir="/root"))
    for p in (WEB,ADMIN):shutil.copy2(p,b/p.name)
    say("BACKUP="+str(b))
    replace(BASE/"backup-path",str(b)+"\n")
    return b
def rollback(b,verify=True):
    if verify:
        need(BASE.is_dir() and root_regular(BASE/"backup-path"),"ROLLBACK_STATE")
        for p in (WEB,ADMIN):need(sha((b/p.name).read_bytes())==ORIG[p],"ROLLBACK_BACKUP_HASH")
    for p,body in unit_texts().items():
        if p.exists():need(root_regular(p) and p.read_text()==body,"ROLLBACK_UNIT_DRIFT")
    subprocess.run(["systemctl","disable","--now",TIMER],capture_output=True,timeout=60)
    subprocess.run(["systemctl","stop",RENEW],capture_output=True,timeout=60)
    subprocess.run(["systemctl","disable","--now",FRONT],capture_output=True,timeout=60)
    for p,body in unit_texts().items():
        if p.exists():
            need(p.read_text()==body,"ROLLBACK_UNIT_DRIFT")
            p.unlink()
    for p in (WEB,ADMIN):replace_original(p,(b/p.name).read_bytes())
    run("systemctl","daemon-reload")
    run("systemctl","restart",LEGACY,BACK,timeout=120)
    if not active(PANEL):run("systemctl","start",PANEL)
    wait_health()
    say("RESULT=R81_17_ROLLBACK_PASS")
    # Retain backups and staged material for review; no cert deletion.
def apply():
    token,before=preflight()
    if input("Type YES to permit brief WEB-only restart (VPN unchanged): ").strip()!="YES":raise Review("CANCELLED")
    BASE.mkdir(mode=0o700)
    backup=None;changed=False
    try:
        module=module_install()
        replace(BASE/"nginx.conf",config(token,module))
        nginx_test(BASE/"nginx.conf",True)
        say("R81_17_NGINX_STAGED_CONFIG=PASS")
        live_canary(BASE/"nginx.conf")
        need(not run("ss","-H","-ltn","sport = :80"),"ACME_PORT_80_BUSY")
        run(*acme_args(),"--dry-run",timeout=900)
        cert_check()
        say("R81_17_RENEWAL_DRY_RUN=PASS")
        backup=save_backup()
        replace(BASE/"deploy.py",Path(__file__).read_bytes(),0o700)
        # Re-attest sources immediately before any service change.
        for p,v in ORIG.items():need(sha(p.read_bytes())==v,"BASELINE_DRIFT_"+p.name)
        need(protected()==before,"PROTECTED_PRECHANGE_DRIFT")
        changed=True
        replace_original(WEB,patch_web(WEB.read_bytes()))
        replace_original(ADMIN,patch_admin(ADMIN.read_bytes()))
        for p,body in unit_texts().items():
            need(not os.path.lexists(p),"UNIT_COLLISION")
            replace(p,body,0o644)
        run("systemctl","daemon-reload")
        run("systemctl","restart",LEGACY,BACK,timeout=120)
        if not active(PANEL):run("systemctl","start",PANEL)
        run("systemctl","start",FRONT)
        wait_health(True)
        run("systemctl","enable",FRONT)
        run("systemctl","enable","--now",TIMER)
        need(active(TIMER) and run("systemctl","is-enabled",TIMER)=="enabled","RENEW_TIMER")
        need(protected()==before,"PROTECTED_SERVICE_CHANGED")
        need(sha(OLD_NGINX.read_bytes())==ORIG[OLD_NGINX],"OLD_PANEL_CONFIG_CHANGED")
        say("R81_17_LEGACY_COLLECTOR_AND_BGP_AUTH=PASS")
        say("R81_17_RENEW_TIMER=ACTIVE_ENABLED")
        say("VPN_ROUTING_SERVICE_RESTARTED=NO")
        say("RESULT=R81_17_BGP_HTTPS_AND_AUTO_RENEW_PASS")
    except BaseException:
        if changed and backup is not None:rollback(backup)
        else:
            shutil.rmtree(BASE)
            say("R81_17_NO_WEB_CHANGES")
        raise

def renew():
    need(active(FRONT),"FRONT_INACTIVE")
    run(*acme_args(),timeout=2400)
    new=cert_check()
    try:old=request(DOMAIN,443,"/login")[3]
    except (OSError,Review,http.client.HTTPException):old=None
    if old!=new:
        nginx_test(BASE/"nginx.conf")
        run("systemctl","reload",FRONT)
    for _ in range(10):
        try:
            if request(DOMAIN,443,"/login")[3]==new:break
        except (OSError,http.client.HTTPException):pass
        time.sleep(1)
    else:raise Review("CERTIFICATE_NOT_LOADED")
    say("RESULT=R81_17_BGP_RENEWAL_CHECK_PASS")
def main():
    p=argparse.ArgumentParser()
    g=p.add_mutually_exclusive_group(required=True)
    for x in ("preflight","apply","renew","rollback"):g.add_argument("--"+x,action="store_true")
    a=p.parse_args()
    need(os.geteuid()==0,"ROOT_REQUIRED")
    with open("/run/lock/genius-r81-source-https.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.preflight:preflight();say("RESULT=R81_17_PREFLIGHT_PASS")
        elif a.apply:apply()
        elif a.renew:renew()
        else:
            b=Path((BASE/"backup-path").read_text().strip())
            need(b.parent==Path("/root") and b.name.startswith("genius-r81-17-https-backup."),"BACKUP_PATH")
            for path in (WEB,ADMIN):
                original=(b/path.name).read_bytes()
                expected=patch_web(original) if path==WEB else patch_admin(original)
                need(path.read_bytes() in (original,expected),"ROLLBACK_SOURCE_DRIFT")
            rollback(b)
if __name__=="__main__":
    try:main()
    except (Review,OSError,ValueError,subprocess.TimeoutExpired,http.client.HTTPException) as e:
        say("RESULT=R81_17_REVIEW_"+(str(e) if isinstance(e,Review) else type(e).__name__))
        sys.exit(1)
