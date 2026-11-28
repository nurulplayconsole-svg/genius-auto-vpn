#!/usr/bin/env python3
"""Pure R81.22 shared ingress contract. RENDER ONLY; do not apply to a live host.

The actual host inventory and provider/firewall owner must approve the selected
subnet, veth, UDP ownership, existing frontend SNI/PROXY behavior and egress.
No generic firewall, forwarding sysctl or nginx replacement is generated.
"""
import argparse
import ipaddress as ip
import json
import re

DOMAIN="bgp.geniusapps.store"
PRIVATE=[ip.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]
POOLS=[ip.IPv4Network(x) for x in ("10.253.246.0/24","10.253.247.0/24")]

def require(ok,msg):
    if not ok:raise ValueError(msg)

def endpoint(wan,local,subnet,host_veth="r81host",peer_veth="r81wan"):
    for dev in (wan,host_veth,peer_veth):
        require(isinstance(dev,str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",dev) and dev!="lo","INTERFACE")
    require(len({wan,host_veth,peer_veth})==3,"INTERFACE_COLLISION")
    local=ip.IPv4Address(local)
    require(not (local.is_loopback or local.is_multicast or local.is_link_local or local.is_unspecified),"LOCAL_IPV4")
    net=ip.IPv4Network(subnet,strict=True)
    require(net.prefixlen==30 and any(net.subnet_of(x) for x in PRIVATE) and not any(net.overlaps(x) for x in POOLS) and local not in net,"SUBNET_REVIEW")
    gateway,target=map(str,net.hosts())
    return {"wan":wan,"host_local":str(local),"subnet":str(net),"gateway":gateway,"target":target,
            "host_veth":host_veth,"peer_veth":peer_veth}

def ingress_nft(d):
    d=endpoint(d["wan"],d["host_local"],d["subnet"],d["host_veth"],d["peer_veth"])
    w,local,t=d["wan"],d["host_local"],d["target"]
    # NAT only. Foreign filter chains remain authoritative. No accepts or
    # blanket masquerade of other projects. Scope to the exact namespace IP.
    return f"""table ip genius_r81_ingress {{
 chain vpn_in {{
  type nat hook prerouting priority dstnat + 5; policy accept;
  iifname "{w}" ip daddr {local} udp dport {{ 1701, 51826 }} dnat to {t}
  iifname "{w}" ip daddr {local} tcp dport 18644 dnat to {t}
 }}
 chain vpn_out {{
  type nat hook postrouting priority srcnat + 5; policy accept;
  iifname "{d['host_veth']}" oifname "{w}" ip saddr {t}/32 masquerade
 }}
}}
"""

def acme_location(d):
    target=ip.IPv4Address(d["target"])
    return f"""location ^~ /.well-known/acme-challenge/ {{
    proxy_pass http://{target}:80;
    proxy_set_header Host {DOMAIN};
    proxy_connect_timeout 3s;
    proxy_read_timeout 10s;
}}"""

def tls_map_entry(d):
    return f"{DOMAIN} {ip.IPv4Address(d['target'])}:443;"

def plan(d):
    # This plan is not an authorization to run any command and must not be
    # used where the actual interface, IP, subnet or ports are occupied.
    return {"mode":"RENDER_ONLY_NO_HOST_MUTATIONS","network":d,
            "nft_candidate":ingress_nft(d),"http_acme_location":acme_location(d),
            "tls_sni_map_entry":tls_map_entry(d),
            "tls_contract":"SNI raw TLS; send PROXY v1/v2 to BGP only from dedicated gateway; preserve every other domain/default",
            "filter_contract":"existing firewall owner must permit exact UDP 1701/51826 and TCP 18644 forward + return and namespace egress; no generic changes",
            "direct_ip_contract":"raw TCP 18644 DNAT only, no PROXY protocol; public IP hairpin must work for certificate-pinned login check",
            "persistent_namespace":"genius-r81-netns.service; provision/review on actual target; do not run source",
            "host_forwarding":"must already be enabled by host owner; installer never changes it",
            "production_ready":False}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("wan","host-local","subnet"):p.add_argument("--"+name,required=True)
    a=p.parse_args()
    print(json.dumps(plan(endpoint(a.wan,a.host_local,a.subnet)),indent=2,sort_keys=True))
