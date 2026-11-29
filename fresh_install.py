#!/usr/bin/env python3
"""R81 fresh deployment candidate. Use --plan or --apply-test on a disposable VPS.

No execution on current or migrated workloads. Restore test starts management only.
No unqualified FastTrack. A working all-source policy and trusted TLS are
required before the panel is exposed. GCE provider ingress remains a separate
one-time provisioning prerequisite.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time

import host_preflight as h
import install_gate as gate
import panel_config as panel
import private_config as private
import render_payload as render
import coexist81 as co
import manual_prefix81 as manual

HERE=Path(__file__).resolve().parent
ACCOUNT="geniusautovpn5"
CONF=Path("/etc/genius-r81")
MARK=CONF/"install-state"
WEB=Path("/etc/genius-auto-vpn-r5-admin")
PACKAGES=("wireguard-tools","nftables","ppp","xl2tpd","nginx","certbot",
          "python3-cryptography","curl","ca-certificates","iproute2",
          "iputils-ping","openssl","conntrack")
PERIMETER="genius-r81-perimeter.service"
WG="genius-auto-vpn-r8-v7.service"
BROKER="genius-auto-vpn-r15-broker.service"
RECOVERY="genius-r41-recovery.timer"
GATE="genius-r41-gate.socket"
FEED="genius-auto-vpn-r46-feed.service"
FEED_TIMER="genius-auto-vpn-r46-feed.timer"
MONITOR="genius-auto-vpn-r18-monitor.timer"
V6="genius-r70-l2tp.service"
V6_SOCKET="genius-r70-v6.socket"
V6_BROKER="genius-r70-v6.service"
V6_REFRESH="genius-r70-refresh.timer"
V6_MONITOR="genius-r70-monitor.timer"
V6_ROUTE="genius-r71-route.timer"
V7_ROUTE="genius-auto-vpn-r55.service"
BACK="genius-auto-vpn-r5-backend.service"
HTTPS="genius-auto-vpn-r5-https.service"
TELEMETRY="genius-r73-telemetry.service"
PORT_MONITOR="genius-r81-port-monitor.service"
UNITS=(PERIMETER, WG, BROKER,GATE,RECOVERY,FEED_TIMER,MONITOR,V6,V6_SOCKET,
       V6_REFRESH,V6_MONITOR,V6_ROUTE,V7_ROUTE,BACK,HTTPS,TELEMETRY,PORT_MONITOR)
STATE=Path("/var/lib/genius-l2tp-r70")
POLICY=Path("/var/lib/genius-auto-vpn-r46/policy.json")
REPORT=Path("/var/lib/genius-r79-sources/report/status.json")
FORWARD=Path("/etc/sysctl.d/96-genius-r81-forward.conf")
PPP="/opt/genius-l2tp-r70/cli.py"
STARTED=[]


class Review(RuntimeError): pass


def require(x,reason):
    if not x:raise Review(reason)


def cmd(*args, data=None,timeout=60,stdin=False,cwd=None,env=None):
    # Stdin may contain credentials. Never log arguments or child output.
    inp={"input":data} if data is not None else {"stdin":None if stdin else subprocess.DEVNULL}
    result=subprocess.run(args, **inp, capture_output=True,timeout=timeout,cwd=cwd,env=env)
    if result.returncode:raise Review("COMMAND_FAILED_"+Path(args[0]).name.upper().replace("-","_"))
    return result.stdout


def say(s):print(s,flush=True)


def active(unit):
    return subprocess.run(["systemctl","is-active","--quiet",unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0


def start(unit):
    # Track before starting so a partly activated unit is still closed.
    if unit not in STARTED:STARTED.append(unit)
    cmd("systemctl","start",unit,timeout=240)
    require(active(unit),"UNIT_INACTIVE_"+unit.upper().replace("-","_").replace(".","_"))


def new(path,data,bits=0o600,uid=0,gid=0):
    path=Path(path)
    if isinstance(data,str):data=data.encode()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,bits)
    with os.fdopen(fd,"wb") as f:
        os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),bits)
        f.write(data);f.flush();os.fsync(f.fileno())


def replace_owned(path,data):
    if isinstance(data,str):data=data.encode()
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix=".r81-")
    try:
        with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)


def mkdir(path,mode=0o700,uid=0,gid=0):
    p=Path(path);p.mkdir(mode=mode);os.chown(p,uid,gid);p.chmod(mode)


def private_settings(args):
    if args.config_uri:
        config=private.from_gcs(args.config_uri)
        require(args.config_file is None,"CONFIG_MODE")
    else:
        require(args.config_file is not None,"PRIVATE_CONFIG_REQUIRED")
        config=private.from_file(args.config_file)
    return config


def probe(config, *, plan_only=False, coexist_public=None):
    if coexist_public:
        co.check_namespace(inside=True)
        public=co.public_ipv4(coexist_public)
    else:
        try:public=private.metadata("instance/network-interfaces/0/access-configs/0/external-ip",128).decode().strip()
        except Exception:public=None
    p=h.probe(observed_public=public,plan_only=plan_only)
    if coexist_public:p["coexist"]=True
    if plan_only:
        require(p["endpoint_status"]=="PLAN_DNS_DEFERRED" and not p["production_ready"],"PLAN_MODE_REQUIRED")
        # Render/validate the existing feed URL, but do not require or contact
        # any live feed or production DNS for a recovery-only rehearsal.
        p["collector_url"]=render.collector_url(config["collector_url"],p["public_ipv4"])
        p["collector_mode"]=config.get("collector_mode","https")
        require(p.get("wan_gateway"),"DEFAULT_GATEWAY_REQUIRED")
        return p
    require(p["endpoint_status"]=="PUBLIC_IP_MATCH","PUBLIC_IP_UNVERIFIED")
    # No IPv6 listener is deployed: do not issue a certificate with a stray AAAA.
    import socket
    try:aaaa=socket.getaddrinfo(h.DOMAIN,None,socket.AF_INET6)
    except socket.gaierror as e:
        if e.errno not in (socket.EAI_NONAME,getattr(socket,"EAI_NODATA",socket.EAI_NONAME)):raise
        aaaa=[]
    require(not aaaa,"DOMAIN_AAAA_NOT_SUPPORTED")
    p["collector_url"]=render.collector_url(config["collector_url"],p["public_ipv4"])
    p["collector_mode"]=config.get("collector_mode","https")
    from urllib.parse import urlsplit
    collector_ips={x[4][0] for x in socket.getaddrinfo(urlsplit(p["collector_url"]).hostname,443,socket.AF_INET,socket.SOCK_STREAM)}
    colocated=bool(coexist_public and p["collector_url"]==private.DEFAULT_COLLECTOR_URL and p["collector_mode"]=="https")
    require(bool(collector_ips) and (p["public_ipv4"] not in collector_ips or colocated) and p["local_ipv4"] not in collector_ips
            and all(ipaddress.IPv4Address(x).is_global and not ipaddress.IPv4Address(x).is_multicast and not ipaddress.IPv4Address(x).is_reserved for x in collector_ips),"COLLECTOR_NOT_INDEPENDENT")
    require(p.get("wan_gateway"),"DEFAULT_GATEWAY_REQUIRED")
    return p


def check_clean(p,manifest):
    require(os.geteuid()==0,"ROOT_REQUIRED")
    require(Path("/run/systemd/system").is_dir(),"SYSTEMD_REQUIRED")
    roots={Path("/"+"/".join(x.split("/")[:2])) for x in manifest if x.startswith("opt/")}
    roots.update({CONF,WEB,Path("/etc/genius-auto-vpn-r18"),Path("/etc/genius-l2tp-r70"),FORWARD,
                  Path("/var/lib/genius-auto-vpn-r5-admin"),Path("/var/lib/genius-auto-vpn-r18"),
                  Path("/var/lib/genius-auto-vpn-r41"),Path("/var/lib/genius-auto-vpn-r46"),
                  Path("/var/lib/genius-auto-vpn-r55"),Path("/var/lib/genius-auto-vpn-r56"),
                  STATE,Path("/var/lib/genius-r73-telemetry"),Path("/var/lib/genius-r79-sources"),
                  Path("/var/lib/genius-r81-acme"),Path("/etc/letsencrypt/live")/h.DOMAIN,
                  Path("/opt/genius-r81-recovery"),Path("/opt/genius-r81-github-backup"),co.GUARD_DIR,
                  Path("/root/genius-auto-vpn-dr-ssh"),
                  *(Path("/etc/systemd/system")/u for u in ("genius-r81-activate.timer","genius-r81-activate.service","genius-r81-fastpath.service","genius-r81-github-backup.timer","genius-r81-github-backup.service"))})
    roots.update(Path("/"+x) for x in manifest if x.startswith("etc/systemd/"))
    require(not any(os.path.lexists(x) for x in roots),"EXISTING_INSTALLATION")
    isolated=p.get("coexist",False)
    if isolated:
        co.check_namespace(inside=True)
        require(Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()=="0","COEXIST_NAMESPACE_FORWARDING_ALREADY_ENABLED")
    foreign=() if isolated else ("nginx.service","xl2tpd.service","ufw.service","firewalld.service")
    require(not any(active(x) for x in (*UNITS,*foreign)),"EXISTING_SERVICE")
    if isolated:
        units=Path("/etc/systemd/system")
        names={Path(x).name for x in manifest if x.startswith("etc/systemd/") and x.endswith((".service",".socket",".timer"))}
        names.update((PERIMETER,co.CERT_SERVICE,co.CERT_TIMER,"genius-r81-activate.service",
                      "genius-r81-activate.timer","genius-r81-github-backup.service","genius-r81-github-backup.timer"))
        for name in names:
            for directory in (units,Path("/run/systemd/system"),Path("/usr/lib/systemd/system"),Path("/lib/systemd/system")):
                require(not os.path.lexists(directory/name) and not os.path.lexists(directory/(name+".d")),"COEXIST_UNIT_CONFLICT")
        require(not any(active(n) for n in names),"COEXIST_UNIT_ACTIVE")
    interfaces=json.loads(cmd("ip","-j","link","show"))
    require(not any(x["ifname"].startswith(("ppp","g-auto-","genius-")) for x in interfaces),"EXISTING_VPN_INTERFACE")
    try:pwd.getpwnam(ACCOUNT)
    except KeyError:pass
    else:raise Review("EXISTING_SERVICE_ACCOUNT")
    if not isolated:require(not Path("/usr/sbin/policy-rc.d").exists(),"EXISTING_PACKAGE_POLICY")
    # Never take over a hosting firewall or existing application stack.
    if shutil.which("nft"):
        require(not json.loads(cmd("nft","-j","list","tables"))["nftables"][1:],"EXISTING_FIREWALL")
    require(Path("/dev/ppp").exists() or Path("/lib/modules").exists(),"PPP_NOT_AVAILABLE")


def apt():
    policy=Path("/usr/sbin/policy-rc.d")
    body=b"#!/bin/sh\nexit 101\n"
    new(policy,body,0o755)
    try:
        env={**os.environ,"DEBIAN_FRONTEND":"noninteractive","NEEDRESTART_MODE":"l"}
        cmd("apt-get","update",timeout=600,env=env)
        cmd("apt-get","install","-y","--no-install-recommends",*PACKAGES,timeout=1200,env=env)
    finally:
        if policy.read_bytes()==body:policy.unlink()
    require(not active("nginx.service") and not active("xl2tpd.service"),"PACKAGE_DEFAULT_SERVICE_ACTIVE")
    cmd("systemctl","mask","nginx.service","xl2tpd.service")
    say("R81_PACKAGES=PASS")


def perimeter_text(wan,management_only=False):
    # The fresh VM gate is deliberately restrictive on forwarding and leaves
    # all unrelated input (including the administrator's SSH) untouched. Its
    # public listener rules do not purport to override other base chains.
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",wan),"WAN")
    forwards = "" if management_only else f'''  iifname "g-auto-v7" oifname "{wan}" meta nfproto ipv4 accept
  iifname "{wan}" oifname "g-auto-v7" meta nfproto ipv4 accept
  iifname "ppp*" oifname "{wan}" meta nfproto ipv4 accept
  iifname "{wan}" oifname "ppp*" meta nfproto ipv4 accept
'''
    return f"""table inet genius_r81_perimeter {{
 chain input {{
  type filter hook input priority filter + 10; policy accept;
  iifname != "lo" tcp dport {{ 8728, 8729, 18645 }} drop
  iifname "{wan}" tcp dport {{ 80, 443, 18644 }} accept
  iifname "{wan}" udp dport {{ 1701, 51826 }} accept
 }}
 chain forward {{
  type filter hook forward priority filter + 10; policy drop;
{forwards} }}
}}
"""


def namespace_unit(unit):
    # Exclusive new drop-ins. Existing service configuration is never replaced.
    d=Path("/etc/systemd/system")/(unit+".d")
    if not d.exists():mkdir(d,0o755)
    require(d.is_dir() and not d.is_symlink(),"COEXIST_UNIT_DIRECTORY")
    new(d/"81-coexist.conf",co.unit_suffix(),0o644)

def install_perimeter(p,management_only=False):
    new(CONF/"perimeter.nft",perimeter_text(p["wan"],management_only))
    unit="""[Unit]
Description=GENIUS R81 standalone perimeter
After=network-online.target nftables.service
Wants=network-online.target
Before=genius-auto-vpn-r8-v7.service genius-r70-l2tp.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/sbin/nft -c -f /etc/genius-r81/perimeter.nft
ExecStart=/usr/sbin/nft -f /etc/genius-r81/perimeter.nft
ExecStop=/usr/sbin/nft delete table inet genius_r81_perimeter
[Install]
WantedBy=multi-user.target
"""
    new("/etc/systemd/system/"+PERIMETER,co.guard_execs(unit) if p.get("coexist") else unit,0o644)
    if p.get("coexist"):
        namespace_unit(PERIMETER)
        # Restore only the namespace-specific sysctl after a reboot. Never
        # write a host sysctl.d file in shared mode.
        new("/etc/systemd/system/"+PERIMETER+".d/82-forward.conf",
            co.guard_execs("[Service]\nExecStartPost=/bin/sh -c 'if test -f /etc/genius-r81/namespace-forward-enabled; then /usr/sbin/sysctl -w net.ipv4.ip_forward=1; fi'\n"),0o644)
    for u in (WG,V6,HTTPS):
        d=Path("/etc/systemd/system/"+u+".d")
        if not d.exists():mkdir(d,0o755)
        new(d/"81-perimeter.conf","[Unit]\nRequires="+PERIMETER+"\nAfter="+PERIMETER+"\n",0o644)


def python_at(path,code,*args,data=None,service=False):
    command=[sys.executable,"-B","-c",code,*map(str,args)]
    if service:command=["runuser","-u",ACCOUNT,"--",*command]
    return cmd(*command,data=data,cwd=path,timeout=30)


def copy_runtime(stage,coexist=False):
    # No replacement of an existing destination file.
    private_dirs={"genius-auto-vpn-r8","genius-auto-vpn-r46","genius-l2tp-r70"}
    for src in sorted((stage/"opt").iterdir()):
        dest=Path("/opt")/src.name
        mkdir(dest,0o700 if src.name in private_dirs else 0o755)
        for f in sorted(src.iterdir()):
            require(f.is_file() and not f.is_symlink(),"RUNTIME_SHAPE")
            new(dest/f.name,f.read_bytes(),0o700 if f.name=="runtime.sh" else 0o644)
    if coexist:
        mkdir(co.GUARD_DIR,0o755)
        new(co.GUARD_EXEC,(HERE/"namespace_exec.py").read_bytes(),0o644)
    for src in sorted((stage/"etc/systemd/system").rglob("*")):
        if src.is_file():
            dest=Path("/etc/systemd/system")/src.relative_to(stage/"etc/systemd/system")
            if not dest.parent.exists():mkdir(dest.parent,0o755)
            raw=src.read_bytes()
            service=src.name if src.name.endswith(".service") else src.parent.name.removesuffix(".d")
            if coexist and service in co.MUTATING_SERVICES:raw=co.guard_execs(raw.decode()).encode()
            new(dest,raw,0o644)
    if coexist:
        for src in sorted((stage/"etc/systemd/system").glob("*.service")):
            namespace_unit(src.name)


def seed_state(owner,password):
    cmd("useradd","--system","--user-group","--no-create-home","--shell","/usr/sbin/nologin",ACCOUNT)
    u=pwd.getpwnam(ACCOUNT);uid,gid=u.pw_uid,u.pw_gid
    for d in ("/var/lib/genius-auto-vpn-r5-admin","/var/lib/genius-auto-vpn-r18","/var/lib/genius-auto-vpn-r41"):
        mkdir(d,0o700,uid,gid)
    for d in ("/var/lib/genius-auto-vpn-r46","/var/lib/genius-auto-vpn-r55"):
        mkdir(d)
    for d in ("/var/lib/genius-auto-vpn-r56","/var/lib/genius-r73-telemetry","/var/lib/genius-r79-sources","/var/lib/genius-r79-sources/report"):
        mkdir(d,0o750,0,gid)
    mkdir("/var/lib/genius-r79-sources/config",0o700,uid,gid)
    mkdir(WEB);mkdir("/etc/genius-auto-vpn-r18")
    token=panel.new_proxy_token()
    new(WEB/"proxy-token",token+"\n")
    new("/etc/genius-auto-vpn-r18/monitor.key",secrets.token_bytes(32))
    # Generate unique WireGuard private key on the new server, never publish.
    key=cmd("wg","genkey").strip()
    require(re.fullmatch(rb"[A-Za-z0-9+/]{43}=",key),"WG_KEY")
    new("/opt/genius-auto-vpn-r8/server.key",key+b"\n")
    python_at("/opt/genius-auto-vpn-r8","import os,enrollment;os.umask(0o077);enrollment.Registry('peers.sqlite3')")
    python_at("/opt/genius-auto-vpn-r41","import os;from durable_stage import DurableStage;os.umask(0o077);s=DurableStage('/var/lib/genius-auto-vpn-r41');\nwith s.session() as db: assert db.execute('SELECT count(*) FROM tx').fetchone() == (0,)",service=True)
    # Pass the password only on a private pipe, and let the original R80 store
    # generate its PBKDF2 salt/hash. No plaintext password stored.
    python_at("/opt/genius-auto-vpn-r5-admin","import os,sys;from admin_panel import Store,OWNER;os.umask(0o077);assert OWNER==sys.argv[1];s=Store('/var/lib/genius-auto-vpn-r5-admin/admin.sqlite3');s.init(sys.stdin.read())",owner,data=password.encode(),service=True)
    # Registry initialization under the same service uid used by the backend.
    python_at("/opt/genius-auto-vpn-r5-admin","import os;import source_config as c;os.umask(0o077);d=c.migrate({'schema':1,'revision':'0'*32,'rows':[]});\nwith c.locked(create=True): c.atomic(c.CONFIG,d)",service=True)
    new(CONF/"fresh-lineage","R81_FRESH_EMPTY\n")
    # Original R70 init creates its private fleet and vault plus empty guard.
    cmd(sys.executable,"-B",PPP,"init")
    say("R81_FRESH_STATE=PASS")
    return token


def check_policy_report(registry, report, policy, manual_config=None):
    expected={x["id"]:("OK" if x["enabled"] else "DISABLED") for x in registry["rows"]}
    rows=report["rows"]
    require(expected and any(x=="OK" for x in expected.values()) and
            len(rows)==len(expected) and {x["id"]:x["status"] for x in rows}==expected,
            "CONFIGURED_SOURCES_NOT_READY")
    require(report["revision"]==registry["revision"] and
            report["policy_revision"]==policy["policy_sha256"] and
            report["prefixes"]==policy["prefix_count"],"FEED_POLICY_BINDING")
    require(0<=time.time()-report["updated"]<=120,"FEED_REPORT_STALE")
    if manual_config is not None:
        rows=manual.validate(manual_config)["prefixes"]
        m=report.get("manual",{})
        require(m.get("revision")==manual.revision(rows) and m.get("configured")==rows and
                m.get("included")==rows and m.get("status")==("INCLUDED" if rows else "EMPTY"),
                "MANUAL_PREFIX_RESTORE_NOT_READY")
        require(manual.merged(m["automatic_destinations"]+rows)==policy["destinations"],
                "MANUAL_PREFIX_POLICY_BINDING")


def initial_policy():
    cmd("systemctl","start",FEED,timeout=300)
    registry=json.loads(Path("/var/lib/genius-r79-sources/config/sources.json").read_text())
    d=json.loads(REPORT.read_text())
    policy=json.loads(POLICY.read_text())
    check_policy_report(registry,d,policy,manual.read())
    cmd(sys.executable,"-B","/opt/genius-auto-vpn-r55/policy_snapshot.py",str(POLICY))
    say("R81_CONFIGURED_FEEDS=PASS")


def configure_tls(token,p):
    mkdir("/var/lib/genius-r81-acme",0o755)
    isolated=p.get("coexist",False)
    cert_path=co.CERT if isolated else panel.CERT
    extra=co.certbot_dirs() if isolated else []
    if isolated:mkdir(co.CERTROOT)
    tls_options={"cert_path":cert_path,**({"proxy_gateway":p["wan_gateway"]} if isolated else {})}
    new(WEB/"nginx.conf",panel.nginx_text(cert_path=cert_path))
    start(HTTPS)
    # Do not use fake email or silently accept a self-signed certificate.
    cmd(*panel.certbot_args(staging=True),*extra,timeout=240)
    cmd(*panel.certbot_args(),*extra,timeout=240)
    cert=Path(cert_path)/"fullchain.pem"
    cmd("openssl","x509","-in",str(cert),"-noout","-checkhost",h.DOMAIN)
    cmd("openssl","x509","-in",str(cert),"-noout","-checkend","604800")
    # The domain keeps its public CA certificate. The IP endpoint has its
    # own private key and exact IP SAN; never silently skip verification.
    direct_cert,direct_key,fp=panel.direct_certificate(p["public_ipv4"])
    new(WEB/"direct-ip.key",direct_key)
    new(WEB/"direct-ip.pem",direct_cert)
    del direct_key
    tls_options["direct_ip"]=p["public_ipv4"]
    def install_nginx(text):
        replace_owned(WEB/"nginx.conf",text)
        cmd("/usr/sbin/nginx","-e","stderr","-p",str(WEB)+"/","-t","-c",str(WEB/"nginx.conf"))
        cmd("systemctl","reload",HTTPS)
    if isolated:
        # Test the actual public-IP/SNI route (hairpin required) against a
        # short-lived nonce, not an unrelated login page on the shared IP.
        nonce=secrets.token_hex(32)
        try:
            install_nginx(panel.nginx_text(token,True,probe_token=nonce,**tls_options))
            out=cmd("curl","--noproxy","*","--fail","--silent","--show-error","--max-time","15",
                "--resolve",f"{h.DOMAIN}:443:{p['public_ipv4']}","https://"+h.DOMAIN+"/r81-coexist-probe-"+nonce)
            require(out==nonce.encode(),"COEXIST_PUBLIC_SNI_ROUTE_UNVERIFIED")
        finally:install_nginx(panel.nginx_text(token,True,**tls_options))
        say("R81_COEXIST_PUBLIC_SNI_HAIRPIN=PASS")
    else:install_nginx(panel.nginx_text(token,True,**tls_options))
    direct_url=f"https://{p['public_ipv4']}:18644/login"
    # In coexistence, exercise public hairpin ingress, not just the local
    # listener. On a standalone NAT VPS verify the target's actual listener
    # using the public IP as TLS identity (provider ingress still separate).
    connect=[] if isolated else ["--connect-to",f"{p['public_ipv4']}:18644:{p['local_ipv4']}:18644"]
    out=cmd("curl","--noproxy","*","--fail","--silent","--show-error","--max-time","15",
            "--proto","=https","--cacert",str(WEB/"direct-ip.pem"),*connect,direct_url)
    require(b"password" in out.lower(),"DIRECT_IP_PINNED_LOGIN_UNVERIFIED")
    say("R81_DIRECT_IP_TLS="+("PUBLIC_HAIRPIN_PASS" if isolated else "LOCAL_LISTENER_PASS"))
    say("R81_DIRECT_IP_CERTIFICATE=SELF_SIGNED_VERIFY_FINGERPRINT_BEFORE_LOGIN")
    say("R81_DIRECT_IP_CERT_SHA256="+fp)
    say("R81_DIRECT_IP_URL="+direct_url)
    hooks=(co.CERTROOT if isolated else Path("/etc/letsencrypt"))/"renewal-hooks/deploy"
    hooks.mkdir(mode=0o755,parents=True,exist_ok=True)
    new(hooks/"genius-r81-nginx",panel.renewal_hook(cert_path=cert_path),0o755)
    if isolated:
        units=Path("/etc/systemd/system")
        new(units/co.CERT_SERVICE,"[Unit]\nDescription=GENIUS R81 isolated certificate renewal\n[Service]\nType=oneshot\nExecStart=/usr/bin/certbot renew --quiet "+" ".join(extra)+"\n"+co.unit_suffix(),0o644)
        new(units/co.CERT_TIMER,"[Unit]\nDescription=GENIUS R81 isolated renewal timer\n[Timer]\nOnCalendar=*-*-* 00,12:00:00\nRandomizedDelaySec=1800\nPersistent=true\n[Install]\nWantedBy=timers.target\n",0o644)
        cmd("systemctl","daemon-reload")
        co.verify_service_scope(co.CERT_SERVICE,cmd)
        start(co.CERT_TIMER)
        cmd("systemctl","enable",co.CERT_TIMER)
    else:
        cmd("systemctl","enable","--now","certbot.timer")
        require(active("certbot.timer"),"CERTBOT_TIMER_INACTIVE")
    say("R81_TRUSTED_TLS=PASS")


def broker_count(version):
    # Exactly the same unprivileged local-socket calls as the panel.
    # No names, keys, tunnel addresses or API credentials in output.
    code={
        7:"import broker_client as b;print(len(b.call({'op':'status'})['rows']))",
        6:"import r61_ui as b;print(len(b.snapshot()['rows']))",
    }[version]
    raw=python_at("/opt/genius-auto-vpn-r5-admin",code,service=True)
    require(re.fullmatch(rb"[0-9]{1,3}\n?",raw) is not None,"BROKER_INVALID_READBACK")
    n=int(raw)
    require(0<=n<=150,"BROKER_CAPACITY_READBACK")
    return n


def verify_enrollment_brokers(counts, *, attempts=3, recover_v6=False):
    # A listening socket and an active process alone cannot prove enrollment
    # readiness. The v7 creation path also reads the v6 namespace.
    for version,unit,key in ((7,BROKER,"v7_reservations"),(6,V6_BROKER,"v6_reserved")):
        n=None
        for cycle in range(2 if version==6 and recover_v6 else 1):
            if cycle:
                # Restart only the owner-management broker, not xl2tpd, WG,
                # routing workers, or the socket. No router writes.
                cmd("systemctl","restart",V6_BROKER,timeout=40)
                say("R81_V6_ENROLLMENT_BROKER_RELOADED")
            for attempt in range(attempts):
                try:
                    n=broker_count(version)
                    require(active(unit),"BROKER_PROCESS_NOT_ACTIVE")
                    break
                except (Review,OSError,ValueError,subprocess.TimeoutExpired):
                    n=None
                    if attempt+1<attempts:time.sleep(2)
            if n is not None:break
        require(n is not None,"V"+str(version)+"_ENROLLMENT_BROKER_UNAVAILABLE")
        # A count mismatch is never repaired by generating or deleting peers.
        require(n==counts[key],"V"+str(version)+"_ENROLLMENT_BROKER_COUNT_MISMATCH")
        say("R81_V"+str(version)+"_ENROLLMENT_BROKER=PASS; ROUTERS="+str(n))


def verify_empty(p):
    for unit in (PERIMETER,WG,BROKER,GATE,FEED_TIMER,MONITOR,V6,V6_SOCKET,V6_REFRESH,V6_MONITOR,V6_ROUTE,V7_ROUTE,BACK,HTTPS,TELEMETRY,PORT_MONITOR):
        require(active(unit),"UNIT_HEALTH_"+unit.upper().replace("-","_").replace(".","_"))
    require(cmd("wg","show","g-auto-v7","peers").strip()==b"","FRESH_PEERS_PRESENT")
    require(json.loads((STATE/"fleet.json").read_text())=={"schema":1,"rows":[]},"FRESH_V6_PRESENT")
    deadline=time.monotonic()+120
    while time.monotonic()<deadline:
        try:
            a=json.loads(Path("/var/lib/genius-auto-vpn-r55/status.json").read_text())
            b=json.loads((STATE/"routing71.json").read_text())
            l=json.loads(Path("/var/lib/genius-r73-telemetry/live.json").read_text())
            if a.get("status")=="WAITING" and a.get("enrolled_managed")==0 and b.get("status")=="WAITING" and b.get("enrolled")==0 and isinstance(l,dict):break
        except (OSError,ValueError):pass
        time.sleep(2)
    else:raise Review("EMPTY_FLEET_HEALTH")
    out=cmd("curl","--noproxy","*","--fail","--silent","--show-error","--max-time","10","--resolve",f"{h.DOMAIN}:443:{p['local_ipv4']}","https://"+h.DOMAIN+"/login")
    require(b"password" in out.lower(),"PANEL_LOGIN_PAGE")
    verify_enrollment_brokers({"v7_reservations":0,"v6_reserved":0},recover_v6=True)
    say("R81_EMPTY_FLEET_AND_PANEL=PASS")


def rollback(previous,coexist=False):
    # In coexist mode this executes only inside the isolated network namespace.
    if coexist:co.check_namespace(inside=True)
    # Disable traffic first; never delete unknown live tables,
    # touch foreign services, or undo unrelated package changes.
    try:cmd("sysctl","-w","net.ipv4.ip_forward=0")
    except Exception:pass
    for u in reversed(STARTED):
        try:cmd("systemctl","disable","--now",u,timeout=100)
        except Exception:pass
    try:
        if not coexist and FORWARD.exists() and FORWARD.read_text()=="net.ipv4.ip_forward=1\n":FORWARD.unlink()
        cmd("sysctl","-w","net.ipv4.ip_forward="+previous)
    except Exception:pass
    if MARK.exists():replace_owned(MARK,"REVIEW_DO_NOT_RERUN\n")


RESTORE_UNITS=tuple(x for x in UNITS if x not in (V6_ROUTE,V7_ROUTE,RECOVERY,GATE))


def validate_registry_at(stage):
    # The rendered native/generic source adapter has no fetch side effects
    # when validating an in-memory registry document.
    import importlib.util
    spec=importlib.util.spec_from_file_location("r81_rendered_registry",
        stage/"opt/genius-r79-sources/source_config.py")
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.validate


def verify_restored_management(p,files):
    import recovery_snapshot as snapshot
    expected,counts=snapshot.validate(files)
    snapshot.wg_check(files,expected)
    # The v6 worker independently checks its stored CHAP mapping. Do not
    # restart or write to an active router during this verification.
    cmd(sys.executable,"-B","-c","import fleet as f;f.ready_secrets(f.load());f.attest()",cwd="/opt/genius-l2tp-r70")
    for unit in RESTORE_UNITS:
        require(active(unit),"RESTORE_MANAGEMENT_UNIT")
    require(not any(active(x) for x in (V7_ROUTE,V6_ROUTE,RECOVERY,GATE)),
            "RESTORE_ROUTING_CLOSURE")
    require(Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()=="0","RESTORE_FORWARDING_CLOSURE")
    firewall=json.loads(cmd("nft","-j","list","chain","inet","genius_r81_perimeter","forward"))
    objects=firewall["nftables"]
    chains=[x["chain"] for x in objects if "chain" in x]
    require(len(chains)==1 and chains[0]["policy"]=="drop"
            and not any("rule" in x for x in objects),"RESTORE_PERIMETER_CLOSED")
    check_ip=p["public_ipv4"] if p.get("coexist") else p["local_ipv4"]
    out=cmd("curl","--noproxy","*","--fail","--silent","--show-error","--max-time","10",
        "--resolve",f"{h.DOMAIN}:443:{check_ip}","https://"+h.DOMAIN+"/login")
    require(b"password" in out.lower(),"PANEL_LOGIN_PAGE")
    verify_enrollment_brokers(counts,recover_v6=True)
    if p.get("coexist"):
        co.check_namespace(inside=True)
        for unit in (V6,V6_BROKER,BROKER,BACK,HTTPS,TELEMETRY):
            pid=int(cmd("systemctl","show",unit,"-p","MainPID","--value").strip())
            require(pid>0 and co.identity(Path(f"/proc/{pid}/ns/net"))==co.identity(co.NETNS),
                    "COEXIST_WORKER_NAMESPACE_NOT_ATTESTED")
        say("R81_COEXIST_WORKER_NAMESPACE=PASS")
    say("R81_RESTORED_MANAGEMENT_COUNTS="+json.dumps(counts,sort_keys=True))


def apply(p,stage,owner,password,restore_files=None):
    restoring=restore_files is not None
    isolated=p.get("coexist",False)
    if isolated:
        co.check_namespace(inside=True)
        require(restoring,"COEXIST_RESTORE_REQUIRED")
    if restoring:
        import restore_materialize as materialize
        import restore_state as restore
        validator=validate_registry_at(stage)
        restore.plan(restore_files,validator)
    previous=Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
    require(previous=="0","FORWARDING_ALREADY_ENABLED")
    old_umask=os.umask(0o077)
    mkdir(CONF);new(MARK,materialize.MARK_VALUE if restoring else "INSTALLING_TEST\n")
    try:
        if not isolated:apt()
        else:say("R81_SHARED_HOST_PACKAGES_UNCHANGED")
        require(not json.loads(cmd("nft","-j","list","tables"))["nftables"][1:],"EXISTING_FIREWALL_AFTER_APT")
        copy_runtime(stage,coexist=isolated);install_perimeter(p,management_only=restoring)
        cmd("systemctl","daemon-reload")
        if isolated:
            for service in sorted((stage/"etc/systemd/system").glob("*.service")):
                co.verify_service_scope(service.name,cmd)
            co.verify_service_scope(PERIMETER,cmd)
        start(PERIMETER)
        if not restoring:
            cmd("sysctl","-w","net.ipv4.ip_forward=1")
        token=seed_state(owner,password)
        del password
        if restoring:
            u=pwd.getpwnam(ACCOUNT)
            require(not any(active(x) for x in UNITS if x!=PERIMETER),"RESTORE_WORKER_STARTED")
            result=materialize.materialize(Path("/"),restore_files,u.pw_uid,u.pw_gid,validator)
            replace_owned(CONF/"fresh-lineage","R81_RESTORED_MANAGEMENT_ONLY\n")
            say("R81_RESTORE_MATERIALIZED="+json.dumps(result,sort_keys=True))
        initial_policy()
        if restoring:
            # Intentionally no customer routing, no gate socket, no recovery
            # timer. Qualification and explicit cutover are separate phases.
            for unit in (WG,BROKER,V6,V6_SOCKET,V6_BROKER,V6_REFRESH,V6_MONITOR,FEED_TIMER,MONITOR,TELEMETRY,PORT_MONITOR,BACK):
                start(unit)
            configure_tls(token,p)
            verify_restored_management(p,restore_files)
            cmd("systemctl","enable",*RESTORE_UNITS,timeout=120)
            replace_owned(MARK,"CANDIDATE_RESTORED_MANAGEMENT_TEST_PASS\n")
            say("CUSTOMER_ROUTING=DISABLED")
            say("FASTTRACK=DISABLED")
            say("RESULT=R81_RESTORED_MANAGEMENT_CANDIDATE_PASS")
            return
        start(WG);start(BROKER);start(GATE);start(RECOVERY)
        start(V6);start(V6_SOCKET);start(V6_BROKER);start(V6_REFRESH);start(V6_MONITOR)
        start(FEED_TIMER);start(MONITOR)
        cmd("systemctl","start","genius-auto-vpn-r18-monitor.service")
        cmd("systemctl","start","genius-r71-route.service",timeout=240)
        start(V6_ROUTE);start(V7_ROUTE);start(TELEMETRY);start(PORT_MONITOR);start(BACK)
        configure_tls(token,p)
        verify_empty(p)
        new(FORWARD,"net.ipv4.ip_forward=1\n",0o644)
        cmd("systemctl","enable",*UNITS,timeout=120)
        replace_owned(MARK,"CANDIDATE_EMPTY_FLEET_TEST_PASS\n")
        say("RESULT=R81_FRESH_CANDIDATE_EMPTY_FLEET_PASS")
        say("FASTTRACK=NORMAL_MODE_UNTIL_KERNEL_QUALIFIED")
        say("OLD_REGISTRATIONS=NOT_RESTORED")
    except BaseException:
        rollback(previous,coexist=isolated)
        raise
    finally:os.umask(old_umask)


def main():
    a=argparse.ArgumentParser(description=__doc__)
    mode=a.add_mutually_exclusive_group(required=True);mode.add_argument("--plan",action="store_true");mode.add_argument("--apply-test",action="store_true")
    cfg=a.add_mutually_exclusive_group(required=True);cfg.add_argument("--config-uri");cfg.add_argument("--config-file")
    args=a.parse_args()
    try:
        config=private_settings(args);p=probe(config)
        manifest=render.check_payload(HERE/"payload")
        if args.apply_test:check_clean(p,manifest)
        if args.plan:
            # No actual secrets, source URLs, phone, or passwords in public status.
            print(json.dumps({k:v for k,v in p.items() if k!="collector_url"},indent=2))
            say("RESULT=R81_PLAN_ONLY")
            return
        # The three-field confirmation is mandatory for new test deployments.
        require(sys.stdin.isatty(),"INTERACTIVE_TERMINAL_REQUIRED")
        gate.confirm_identity(config)
        say("R81_IDENTITY_CONFIRMATION=PASS")
        owner,password=panel.credentials()
        p["owner"]=owner
        with tempfile.TemporaryDirectory(prefix="genius-r81-stage-") as tmp:
            stage=Path(tmp)/"root"
            info=render.render(HERE/"payload",stage,p)
            say("R81_RENDER_FILES="+str(info["files"]))
            apply(p,stage,owner,password)
    except (Exception,KeyboardInterrupt) as e:
        # No raw child exceptions or arbitrary configuration values.
        say("RESULT=R81_REVIEW_"+(str(e) if isinstance(e,Review) else type(e).__name__))
        raise SystemExit(1) from None


if __name__=="__main__":main()
