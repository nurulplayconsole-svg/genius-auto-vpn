#!/usr/bin/env python3
"""R81 shared-host candidate. No host firewall, forwarding or proxy changes.

The owner/provider must provision a dedicated, persistent network namespace
and ingress/egress for it. This is deliberately NOT a takeover of a shared
HTTPS frontend. Every routing worker is constrained to that namespace.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

NAME = "genius-r81"
NETNS = Path("/run/netns") / NAME
RESOLVER = Path("/etc/netns") / NAME / "resolv.conf"
CERTROOT = Path("/etc/genius-r81/acme")
CERT = str(CERTROOT / "live/bgp.geniusapps.store")
GUARD_DIR = Path("/opt/genius-r81-isolation")
GUARD_EXEC = str(GUARD_DIR / "namespace_exec.py")
MUTATING_SERVICES = {"genius-r81-perimeter.service","genius-auto-vpn-r8-v7.service",
    "genius-r70-l2tp.service","genius-r70-v6.service","genius-r70-refresh.service",
    "genius-r71-route.service","genius-auto-vpn-r55.service",
    "genius-auto-vpn-r15-broker.service","genius-auto-vpn-r5-https.service"}
NETNS_UNIT = "genius-r81-netns.service"
CERT_TIMER = "genius-r81-certbot.timer"
CERT_SERVICE = "genius-r81-certbot.service"
HOST_NET = Path("/proc/1/ns/net")
SELF_NET = Path("/proc/self/ns/net")
TOOLS = ("ip", "ss", "nft", "wg", "pppd", "xl2tpd", "nginx", "certbot",
         "git", "gh", "curl", "openssl", "conntrack", "systemctl", "ssh-keygen", "ssh", "ping", "sysctl")
ROUTING_PATHS = ("/opt/genius-auto-vpn-r8", "/opt/genius-auto-vpn-r5-admin",
                 "/opt/genius-l2tp-r70", "/opt/genius-r81-recovery",
                 "/etc/genius-r81", "/opt/genius-r81-isolation", "/var/lib/genius-auto-vpn-r18",
                 "/var/lib/genius-l2tp-r70", "/opt/genius-r81-github-backup")
PORTS = {"tcp": {80, 443, 18644, 18645}, "udp": {1701, 51826}}

class Review(RuntimeError):
    pass

def require(ok, reason):
    if not ok:
        raise Review(reason)

def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=15).stdout

def identity(path):
    s = path.stat()
    return s.st_dev, s.st_ino

def resolver_ok(path=RESOLVER):
    parent = path.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid==0 and not parent.st_mode & 0o022
            and list(path.parent.iterdir()) == [path], "COEXIST_RESOLVER_DIRECTORY")
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022
            and s.st_size < 4096, "COEXIST_RESOLVER_UNSAFE")
    addresses = []
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        words = line.split()
        require(len(words) == 2 and words[0] == "nameserver", "COEXIST_RESOLVER_FORMAT")
        ip = ipaddress.IPv4Address(words[1])
        require(not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified),
                "COEXIST_RESOLVER_UNREACHABLE")
        addresses.append(ip)
    require(1 <= len(addresses) <= 3, "COEXIST_RESOLVER_FORMAT")

def public_ipv4(value):
    address = ipaddress.IPv4Address(value)
    require(address.is_global and not address.is_multicast and not address.is_reserved,
            "COEXIST_PUBLIC_IPV4_REQUIRED")
    return str(address)

def check_namespace(*, inside):
    require(os.geteuid() == 0 and Path("/run/systemd/system").is_dir(),
            "COEXIST_ROOT_SYSTEMD_REQUIRED")
    require(NETNS.exists() and not NETNS.is_symlink() and NETNS.stat().st_uid == 0,
            "COEXIST_NAMESPACE_REQUIRED")
    host, own, target = identity(HOST_NET), identity(SELF_NET), identity(NETNS)
    require(target != host and own == (target if inside else host),
            "COEXIST_NAMESPACE_NOT_ISOLATED")
    resolver_ok()
    if inside:
        # ip netns exec must have installed the dedicated resolver, never a
        # host loopback stub. All systemd workers receive the same resolver.
        require(Path("/etc/resolv.conf").read_bytes() == RESOLVER.read_bytes(),
                "COEXIST_RESOLVER_NOT_BOUND")

def unit_suffix():
    return ("\n[Unit]\nRequires=" + NETNS_UNIT + "\nAfter=" + NETNS_UNIT + "\n[Service]\nNetworkNamespacePath=" + str(NETNS) +
            "\nBindReadOnlyPaths=" + str(RESOLVER) + ":/etc/resolv.conf\n")

def guard_execs(text):
    # Supported source templates contain absolute commands only. Retain the
    # original arguments, quoting and systemd specifiers exactly.
    pattern=r"(?m)^(Exec(?:Start(?:Pre|Post)?|Stop(?:Post)?|Reload|Condition))=(.+)$"
    def replace(match):
        require(match[2].startswith("/"),"COEXIST_EXEC_TEMPLATE")
        return match[1]+"=/usr/bin/python3 -B "+GUARD_EXEC+" "+match[2]
    return re.sub(pattern,replace,text)

def verify_service_scope(unit, cmd):
    unit=unit.replace("@.service","@r81-scope-check.service")
    require(cmd("systemctl","show",unit,"-p","NetworkNamespacePath","--value").decode().strip()==str(NETNS),
            "COEXIST_SERVICE_NAMESPACE_NOT_ATTESTED")

def certbot_dirs():
    return ["--config", "/dev/null", "--config-dir", str(CERTROOT), "--work-dir", str(CERTROOT/"work"),
            "--logs-dir", str(CERTROOT/"logs")]

def host_audit():
    """Inventory only, never return full firewall rules or foreign secrets."""
    import host_preflight as h
    ports = h.parse_listeners(run("ss", "-H", "-lntu"))
    interfaces = json.loads(run("ip", "-j", "link", "show"))
    return {
        "existing_routing_installation": any(os.path.lexists(p) for p in ROUTING_PATHS),
        "host_forwarding_enabled": Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1",
        "host_routing_port_collisions": sorted({f"{p}/{n}" for p,n in ports if n in PORTS[p]}),
        "host_ppp_interfaces": sum(x["ifname"].startswith("ppp") for x in interfaces),
        "namespace_present": NETNS.exists(),
        "missing_tools": sorted(t for t in TOOLS if shutil.which(t) is None),
        "host_changes": 0, "production_ready": False,
    }

def host_public():
    # Independent provider metadata or assigned public interface; never
    # infer the destination from the current production domain's DNS.
    import private_config as private
    try:
        return public_ipv4(private.metadata("instance/network-interfaces/0/access-configs/0/external-ip",128).decode().strip())
    except Exception:
        pass
    routes = json.loads(run("ip", "-j", "-4", "route", "show", "default"))
    require(len(routes) == 1 and not routes[0].get("multipath") and "dev" in routes[0],
            "COEXIST_HOST_WAN_REVIEW")
    addresses = json.loads(run("ip", "-j", "-4", "address", "show", "dev", routes[0]["dev"]))
    public = set()
    for link in addresses:
        for a in link.get("addr_info", []):
            if a.get("family") == "inet" and a.get("scope") == "global":
                try:public.add(public_ipv4(a["local"]))
                except (ValueError, Review):pass
    require(len(public) == 1, "COEXIST_HOST_PUBLIC_IPV4_UNVERIFIED")
    return public.pop()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--coexist-plan", action="store_true")
    mode.add_argument("--coexist-apply", action="store_true")
    mode.add_argument("--coexist-auto", action="store_true")
    a = p.parse_args()
    require(os.geteuid() == 0 and identity(SELF_NET) == identity(HOST_NET),
            "COEXIST_HOST_ROOT_REQUIRED")
    audit = host_audit()
    print("R81_21_SHARED_HOST=" + json.dumps(audit, sort_keys=True), flush=True)
    require(not audit["existing_routing_installation"], "EXISTING_ROUTING_INSTALLATION_REFUSED")
    if a.coexist_auto and not NETNS.exists():
        import auto_network81 as auto
        try:auto.prepare(host_public())
        except auto.Review as e:raise Review(str(e)) from None
        audit=host_audit()
        print("R81_AUTO_SHARED_HOST="+json.dumps(audit,sort_keys=True),flush=True)
        require(not audit["existing_routing_installation"],"EXISTING_ROUTING_INSTALLATION_REFUSED")
    require(NETNS.exists(), "COEXIST_NAMESPACE_PROVISIONING_REQUIRED")
    require(not audit["missing_tools"], "COEXIST_DEPENDENCIES_REQUIRED")
    require(not set(audit["host_routing_port_collisions"]) & {"udp/1701","udp/51826","tcp/18644"},
            "COEXIST_HOST_INGRESS_PORT_CONFLICT")
    import cryptography
    check_namespace(inside=False)
    require(run("systemctl","is-active",NETNS_UNIT).strip() == "active"
            and run("systemctl","is-enabled",NETNS_UNIT).strip() == "enabled",
            "COEXIST_PERSISTENT_NAMESPACE_SERVICE_REQUIRED")
    require(not run("ip","netns","pids",NAME).strip(),"COEXIST_NAMESPACE_ALREADY_IN_USE")
    links=json.loads(run("ip","netns","exec",NAME,"ip","-j","-d","link","show"))
    require(len(links)==2 and sum(x.get("ifname")=="lo" for x in links)==1 and
            sum(x.get("linkinfo",{}).get("info_kind")=="veth" for x in links)==1,
            "COEXIST_NAMESPACE_REQUIRES_DEDICATED_VETH")
    public = host_public()
    if a.coexist_apply or a.coexist_auto:
        require(sys.stdin.isatty() and sys.stderr.isatty(), "ROOT_INTERACTIVE_REQUIRED")
        require(input("Dedicated namespace persists on reboot; owner-approved HTTP/ACME, SNI+PROXY v1/v2 TLS and UDP 1701/51826 and raw TCP 18644 ingress and egress already provisioned? Type ISOLATED TEST: ") == "ISOLATED TEST",
                "COEXIST_INGRESS_NOT_CONFIRMED")
    args = ["ip", "netns", "exec", NAME, "/usr/bin/python3", "-B",
            str(Path(__file__).with_name("target_install.py")),
            "--plan" if a.coexist_plan else "--apply", "--coexist-public", public]
    os.execvp(args[0], args)

if __name__ == "__main__":
    try:main()
    except (Review, OSError, ValueError, ImportError, subprocess.SubprocessError, KeyboardInterrupt) as e:
        result = str(e) if isinstance(e, Review) else type(e).__name__
        print("RESULT=R81_21_COEXIST_REVIEW_" + result, flush=True)
        raise SystemExit(1) from None
