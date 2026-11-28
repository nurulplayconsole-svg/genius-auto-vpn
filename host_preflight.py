#!/usr/bin/env python3
"""Read-only preflight for the standalone GENIUS AUTO VPN installer.

This module is deliberately not an installer. It never edits the network, opens
ports, fetches private backups, or executes a package manager. Its successful
result is necessary but insufficient for production activation.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys

DOMAIN = "bgp.geniusapps.store"
POOLS = (ipaddress.IPv4Network("10.253.246.0/24"),
         ipaddress.IPv4Network("10.253.247.0/24"))
REQUIRED_PORTS = {"tcp": {80, 443, 18644, 18645}, "udp": {1701, 51826}}
SUPPORTED_OS = {"24.04"}
BLOCKING_PATHS = (
    "/opt/genius-auto-vpn-r8", "/opt/genius-auto-vpn-r5-admin",
    "/opt/genius-l2tp-r70", "/opt/genius-fast77",
    "/var/lib/genius-auto-vpn-r18", "/var/lib/genius-l2tp-r70",
    "/etc/systemd/system/genius-auto-vpn-r55.service",
)


class PreflightError(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise PreflightError(reason)


def ipv4(value):
    try:
        return ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise PreflightError("INVALID_IPV4") from None


def network(value):
    try:
        return ipaddress.IPv4Network(value, strict=False)
    except (ValueError, TypeError):
        raise PreflightError("INVALID_ROUTE") from None


def host_settings(defaults, addresses, dns_answers, routes, listeners,
                  os_release, occupied_paths=(), observed_public=None, *, plan_only=False):
    """Pure validation. No subprocesses and no side effects.

    observed_public must have been verified through an independent source
    (e.g. authorized provider metadata). DNS alone cannot establish NAT
    ownership and cannot substitute for an external reachability test.
    In plan-only mode derive the target address independently of production
    DNS, and explicitly defer the domain binding check; never infer a NAT
    target from a DNS record that may point to the running source.
    """
    require(os_release.get("ID") == "ubuntu" and
            os_release.get("VERSION_ID") in SUPPORTED_OS, "UNSUPPORTED_OS")
    require(not occupied_paths, "EXISTING_DEPLOYMENT")
    require(isinstance(defaults, list) and len(defaults) == 1,
            "AMBIGUOUS_DEFAULT_ROUTE")
    route = defaults[0]
    require(route.get("dst") == "default" and not route.get("multipath")
            and not route.get("nexthops"), "AMBIGUOUS_DEFAULT_ROUTE")
    wan = route.get("dev", "")
    require(isinstance(wan, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", wan)
            and wan != "lo" and not wan.startswith(("ppp", "g-auto-")),
            "INVALID_WAN")
    candidates = []
    for link in addresses:
        if link.get("ifname") != wan:
            continue
        for addr in link.get("addr_info", []):
            if addr.get("family") != "inet" or addr.get("scope") != "global":
                continue
            ip = ipv4(addr.get("local"))
            require(not any(ip in pool for pool in POOLS), "POOL_COLLISION")
            candidates.append(ip)
    pref = route.get("prefsrc")
    if pref is not None:
        local = ipv4(pref)
        require(local in candidates, "WAN_SOURCE_NOT_ASSIGNED")
    else:
        require(len(set(candidates)) == 1, "AMBIGUOUS_WAN_SOURCE")
        local = candidates[0]
    require(not (local.is_loopback or local.is_link_local or local.is_multicast
                 or local.is_unspecified), "INVALID_WAN_SOURCE")
    if plan_only:
        public = ipv4(observed_public) if observed_public is not None else local
        require(public.is_global and not public.is_multicast,
                "PLAN_PUBLIC_IP_UNVERIFIED")
        endpoint_status = "PLAN_DNS_DEFERRED"
    else:
        answers = {ipv4(ip) for ip in dns_answers}
        require(len(answers) == 1, "DOMAIN_REQUIRES_SINGLE_IPV4")
        public = next(iter(answers))
        require(public.is_global and not public.is_multicast, "DOMAIN_NOT_PUBLIC_IPV4")
        if observed_public is not None:
            require(public == ipv4(observed_public), "DOMAIN_POINTS_ELSEWHERE")
            endpoint_status = "PUBLIC_IP_MATCH"
        elif local.is_global:
            require(public == local, "DOMAIN_POINTS_ELSEWHERE")
            endpoint_status = "PUBLIC_IP_MATCH"
        else:
            endpoint_status = "NAT_PUBLIC_IP_UNVERIFIED"
    for row in routes:
        dst = row.get("dst", "default")
        if dst == "default":
            continue
        net = network(dst)
        require(not any(net.overlaps(pool) for pool in POOLS), "POOL_COLLISION")
    for proto, port in listeners:
        require(port not in REQUIRED_PORTS.get(proto, ()), "REQUIRED_PORT_IN_USE")
    return {
        "domain": DOMAIN, "public_ipv4": str(public), "wan": wan,
        "wan_gateway": route.get("gateway"),
        "local_ipv4": str(local), "endpoint_status": endpoint_status,
        "panel_url": "https://" + DOMAIN,
        "direct_panel_url": f"https://{public}:18644/login",
        "v7": {"pool": str(POOLS[0]), "gateway": "10.253.246.1", "udp": 51826},
        "v6": {"pool": str(POOLS[1]), "gateway": "10.253.247.1", "udp": 1701},
        "router_api_tcp": 8728,
        "required_ingress": {"tcp": [80, 443, 18644], "udp": [1701, 51826]},
        "required_external_checks": [
            "provider_firewall_permissions", "public_tcp_80_443_18644_reachability",
            "public_udp_1701_51826_reachability", "certificate_issue",
            "all_three_feed_sources", "isolated_fastpath_qualification",
        ],
        "mode": "READ_ONLY_RECOVERY_PLAN" if plan_only else "READ_ONLY_PREFLIGHT",
        "production_ready": False,
    }


def parse_listeners(raw):
    """Parse common ss -H -lntu output; fail closed on unknown rows."""
    listeners = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        cols = line.split()
        require(len(cols) >= 6 and cols[0] in ("tcp", "udp"), "LISTENER_PARSE")
        try:
            port = int(cols[4].rsplit(":", 1)[1])
        except (IndexError, ValueError):
            raise PreflightError("LISTENER_PARSE") from None
        require(1 <= port <= 65535, "LISTENER_PARSE")
        listeners.append((cols[0], port))
    return listeners


def os_values(raw):
    result = {}
    for line in raw.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            if key in ("ID", "VERSION_ID"):
                result[key] = value.strip().strip('"').strip("'")
    return result


def cmd(*args):
    try:
        return subprocess.run(args, check=True, capture_output=True, text=True,
                              timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        raise PreflightError("HOST_PROBE_FAILED:" + args[0]) from None


def probe(observed_public=None, *, plan_only=False):
    dns = set()
    if not plan_only:
        try:
            dns = {a[4][0] for a in socket.getaddrinfo(DOMAIN, None, socket.AF_INET)}
        except OSError:
            raise PreflightError("DOMAIN_DNS_FAILED") from None
    return host_settings(
        json.loads(cmd("ip", "-j", "-4", "route", "show", "default")),
        json.loads(cmd("ip", "-j", "-4", "address", "show")),
        dns,
        json.loads(cmd("ip", "-j", "-4", "route", "show", "table", "all")),
        parse_listeners(cmd("ss", "-H", "-lntu")),
        os_values(Path("/etc/os-release").read_text()),
        [p for p in BLOCKING_PATHS if os.path.lexists(p)],
        observed_public=observed_public,
        plan_only=plan_only,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        print(json.dumps(probe(), indent=2))
    except (PreflightError, OSError, ValueError, TypeError, KeyError) as err:
        # Do not print arbitrary process output or secrets.
        print("R81_PREFLIGHT_REVIEW:" + (str(err) if isinstance(err, PreflightError)
                                        else "HOST_PROBE_INVALID"), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
