#!/usr/bin/env python3
"""R81.22 current-source acceptance; read only, never re-install or force traffic.

Checks six actual live router telemetry/readback states, policy binding, shared
BGP TLS and existing directional flowtable ownership. A separate lab script
provides synthetic real-packet tests. No RouterOS mutation or credential output.
"""
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import pwd
import socket
import stat
import subprocess
import sys
import time

import source_https as https
import fresh_install as f
import render_payload as render

HERE=Path(__file__).resolve().parent
V7=Path("/var/lib/genius-auto-vpn-r55/status.json")
V6=Path("/var/lib/genius-l2tp-r70/routing71.json")
LIVE=Path("/var/lib/genius-r73-telemetry/live.json")
REGISTRY=Path("/var/lib/genius-r79-sources/config/sources.json")
UNITS=(f.WG,f.V7_ROUTE,f.V6,f.V6_ROUTE,f.BACK,f.HTTPS,f.TELEMETRY,f.FEED_TIMER,
       f.V6_REFRESH,f.MONITOR,https.FRONT,https.TIMER,"genius-r77-fastpath.service",
       "genius-r81-github-backup.timer")

class Review(RuntimeError):pass
def need(ok,code):
    if not ok:raise Review(code)
def emit(label,value):
    print("R81_22_"+label+"="+json.dumps(value,sort_keys=True,ensure_ascii=True),flush=True)
def read(path):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as file:
        st=os.fstat(file.fileno())
        allowed={0,pwd.getpwnam(f.ACCOUNT).pw_uid} if path==REGISTRY else {0}
        need(stat.S_ISREG(st.st_mode) and st.st_uid in allowed and st.st_size<=4*1024*1024,"STATUS_FILE")
        return json.load(file)
def run(*a,timeout=10):
    p=subprocess.run(a,check=True,capture_output=True,text=True,timeout=timeout)
    return p.stdout
def active(unit):
    return subprocess.run(["systemctl","is-active","--quiet",unit],
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0
def fresh(ts,now,limit):
    return type(ts) is int and 0<=now-ts<=limit

def check_fleet(a,b,t,policy,now):
    n=policy.get("prefix_count");digest=policy.get("policy_sha256")
    need(type(n) is int and n>0 and isinstance(digest,str) and re.fullmatch(r"[a-f0-9]{64}",digest),"POLICY")
    for row,field,count,age in ((a,"enrolled_managed",4,180),(b,"enrolled",2,900)):
        need(fresh(row.get("updated"),now,age),"ROUTING_STATUS_STALE")
        need(row.get(field)==row.get("ready")==row.get("synced")==count
             and row.get("status")=="SYNCED" and row.get("review")==row.get("waiting")==0
             and row.get("prefixes")==n and row.get("revision")==digest,"ROUTING_SYNC_REVIEW")
    need(b.get("lease_until",0)>now+5 and a.get("paused")==a.get("retirement_requested")==a.get("unknown_drain")==0,
         "ROUTING_LEASE_OR_LIFECYCLE_REVIEW")
    need(t.get("schema")==1 and fresh(t.get("updated"),now,10) and t.get("errors")==[],"TELEMETRY_STALE_OR_ERROR")
    rows=t.get("rows");need(isinstance(rows,list) and len(rows)==6,"FLEET_SIZE")
    need(all(isinstance(x,dict) for x in rows),"TELEMETRY_ROW")
    need(len({(x.get("version"),x.get("ip")) for x in rows})==6,"FLEET_DUPLICATE")
    for ver,count,pool in (("7",4,"10.253.246.0/24"),("6",2,"10.253.247.0/24")):
        rs=[x for x in rows if x.get("version")==ver]
        need(len(rs)==count,"FLEET_VERSION_COUNT")
        for x in rs:
            need(ipaddress.IPv4Address(x["ip"]) in ipaddress.IPv4Network(pool),"FLEET_POOL")
            need(x.get("vpn")=="Connected" and x.get("api")=="Verified" and x.get("routing")=="Synced"
                 and x.get("firewall")=="Verified at sync" and x.get("gate")=="Open"
                 and x.get("prefixes")==n,"ROUTER_LIVE_GATE_OR_API_REVIEW")
    # Report aggregate facts only, not names/credentials, raw address lists or
    # personal endpoint information. No forced calls, pings or data transfers.
    return {"v7":4,"v6":2,"connected":6,"api_verified":6,"synced":6,
            "firewall_verified_at_sync":6,"gate_open":6,"prefixes":n,
            "source_telemetry_age_seconds":now-t["updated"]}

def collect_fleet(seconds=120):
    end=time.monotonic()+seconds
    while True:
        try:
            a,b,t,policy=map(read,(V7,V6,LIVE,f.POLICY))
            f.check_policy_report(read(REGISTRY),read(f.REPORT),policy)
            result=check_fleet(a,b,t,policy,int(time.time()))
            return result,t
        except (Review,f.Review,OSError,TypeError,ValueError,KeyError) as e:
            if time.monotonic()>=end:raise
            time.sleep(2)

def tls():
    ips={a[4][0] for a in socket.getaddrinfo(https.DOMAIN,None,socket.AF_INET,socket.SOCK_STREAM)}
    need(ips=={https.PUBLIC},"SOURCE_DNS_CHANGED")
    need(active(https.FRONT) and active(https.TIMER),"SOURCE_HTTPS_UNITS")
    need(run("systemctl","is-enabled",https.TIMER).strip()=="enabled","RENEWAL_NOT_ENABLED")
    pin=https.cert_check()
    c,_,body,observed=https.request(https.DOMAIN,443,"/login")
    need(c==200 and b"password" in body.lower() and pin==observed,"BGP_TLS_LOGIN")
    need(https.request(https.DOMAIN,443,"/")[:2]==(303,"/login"),"BGP_AUTH_BOUNDARY")
    emit("SOURCE_SHARED_HTTPS",{"domain_dns_match":True,"current_trusted_cert":True,"served_cert_match":True,
                               "panel_authenticated_boundary":True,"renew_timer":"active_enabled","cert_renewal_run":False})

def ppp_map(rows):
    expected={x["ip"] for x in rows if x["version"]=="6"}
    a=json.loads(run("ip","-j","-4","address","show"))
    found={}
    for x in a:
        dev=x.get("ifname","")
        if not re.fullmatch(r"ppp[0-9]+",dev):continue
        for z in x.get("addr_info",[]):
            peer=z.get("peer",z.get("address"))
            if z.get("local")=="10.253.247.1" and peer in expected and z.get("prefixlen")==32:
                need(peer not in found and type(x.get("ifindex")) is int,"PPP_IDENTITY")
                found[peer]=(dev,x["ifindex"])
    need(set(found)==expected and len({v[0] for v in found.values()})==2,"PPP_MAPPING")
    return dict(found.values())

def read_fasttrack(t):
    # Use the pinned public implementation of the pure read/normalize/compare
    # functions, not a reload of the installed live service.
    path=HERE/"payload/opt/genius-fast77/fast77.py"
    spec=importlib.util.spec_from_file_location("r8122_fast77_read",path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    need(active("genius-r77-fastpath.service"),"FASTTRACK_SERVICE_INACTIVE")
    v7={"g-auto-v7":int(Path("/sys/class/net/g-auto-v7/ifindex").read_text())}
    mappings={7:v7,6:ppp_map(t["rows"])}
    out={}
    for version,table in mod.TABLES.items():
        ns=json.loads(run("nft","-j","-s","list","table","inet",table))["nftables"]
        _,ext=mod.split(ns)
        d=mod.ownership(version,ext)
        need(d and d["devices"]==mappings[version] and d["handles"],"FASTTRACK_OWNERSHIP_OR_INTERFACE_DRIFT")
        flow=[x["flowtable"] for x in ext if "flowtable" in x]
        need(len(flow)==1 and flow[0].get("name")=="r77_fast","FLOWTABLE_MISSING")
        devs=set()
        for k in ("devices","dev","device"):
            v=flow[0].get(k,[])
            devs.update([v] if isinstance(v,str) else v)
        need(devs==set(mappings[version]),"FASTTRACK_DIRECTIONAL_DEVICES")
        stateful=json.loads(run("nft","-j","list","table","inet",table))["nftables"]
        rules=[x["rule"] for x in stateful if x.get("rule",{}).get("chain")=="r77_late"]
        expected_rule=[x["rule"] for x in ext if x.get("rule",{}).get("chain")=="r77_late"]
        need(len(rules)==len(expected_rule)==1 and mod.normalize({"rule":rules[0]})==mod.normalize({"rule":expected_rule[0]})
             and rules[0].get("handle")==expected_rule[0].get("handle"),"FASTTRACK_LATE_RULE")
        counters=[e["counter"].get("packets") for e in rules[0]["expr"] if isinstance(e.get("counter"),dict)]
        need(len(counters)==1 and type(counters[0]) is int and counters[0]>=0,"FASTTRACK_COUNTER")
        out["v"+str(version)]={"owned_directional_flowtable":True,"explicit_ingress_interfaces":len(devs),
                               "flow_add_rule_packets":counters[0]}
    return out

def main():
    need(os.geteuid()==0,"ROOT_REQUIRED")
    need(Path("/proc/1/ns/net").stat().st_ino==Path("/proc/self/ns/net").stat().st_ino,"HOST_NETWORK_REQUIRED")
    need(Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()=="1","SOURCE_FORWARD_DISABLED")
    render.check_payload(HERE/"payload")
    inactive=[x for x in UNITS if not active(x)]
    if inactive:emit("SOURCE_INACTIVE_EXPECTED_UNITS",inactive)
    need(not inactive,"SOURCE_UNIT_REVIEW")
    tls()
    result,t=collect_fleet()
    emit("SOURCE_LIVE_FLEET",result)
    emit("SOURCE_FASTTRACK_OWNERSHIP",read_fasttrack(t))
    emit("SOURCE_KERNEL",os.uname().release)
    emit("ROUTER_CONFIGURATION_WRITES",0)
    emit("PRODUCTION_FIREWALL_WRITES",0)
    emit("SERVICE_RESTARTS",0)
    print("RESULT=R81_22_SOURCE_LIVE_FLEET_HTTPS_FASTTRACK_READBACK_PASS",flush=True)

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        code=str(e) if isinstance(e,(Review,f.Review,ValueError)) and re.fullmatch(r"[A-Z0-9_]{1,100}",str(e)) else type(e).__name__
        print("RESULT=R81_22_SOURCE_REVIEW_"+code,flush=True)
        raise SystemExit(1) from None
