"""Render the attested R80 source templates for an individual fresh server."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from urllib.parse import urlsplit

from host_preflight import DOMAIN, ipv4
from panel_config import NAME

MARKERS = {
    "__R81_WAN__": "wan",
    "__R81_PUBLIC_IPV4__": "public_ipv4",
    "__R81_LOCAL_IPV4__": "local_ipv4",
    "__R81_WAN_GATEWAY__": "wan_gateway",
    "__R81_COLLECTOR_URL__": "collector_url",
    "__R81_COLLECTOR_MODE__": "collector_mode",
    "__R81_OWNER__": "owner",
    "__R81_COEXIST__": "coexist_marker",
}


def collector_url(value, public):
    if not isinstance(value,str) or len(value)>1500 or not value.isascii() or not re.fullmatch(r"https://[A-Za-z0-9.:-]+/[A-Za-z0-9._~:/%+?=&-]+",value):
        raise ValueError("COLLECTOR_HTTPS_URL_REQUIRED")
    p=urlsplit(value)
    if (not p.hostname or "." not in p.hostname or p.username or p.password
            or p.port not in (None,443) or p.fragment or p.hostname in (DOMAIN, public)
            or p.hostname.endswith((".local",".localhost",".internal",".home.arpa"))):
        raise ValueError("INDEPENDENT_COLLECTOR_REQUIRED")
    # Only credential-free feeds may appear in world-readable application source.
    if p.query:
        raise ValueError("COLLECTOR_QUERY_NOT_SUPPORTED")
    try:addr=ipaddress.ip_address(p.hostname)
    except ValueError:addr=None
    if addr is not None and (addr.version!=4 or not addr.is_global or addr.is_multicast):
        raise ValueError("COLLECTOR_PUBLIC_IPV4_REQUIRED")
    return value


def validate_settings(settings):
    d=dict(settings)
    if not isinstance(d.get("wan"),str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",d["wan"]) or d["wan"]=="lo" or d["wan"].startswith(("ppp","g-auto-")):
        raise ValueError("INVALID_WAN")
    public=ipv4(d["public_ipv4"])
    if not public.is_global or public.is_multicast:
        raise ValueError("INVALID_PUBLIC_IP")
    d["public_ipv4"]=str(public)
    d["local_ipv4"]=str(ipv4(d["local_ipv4"]))
    d["wan_gateway"]=str(ipv4(d["wan_gateway"]))
    if not NAME.fullmatch(d.get("owner","")):
        raise ValueError("ADMIN_USERNAME")
    if type(d.get("coexist",False)) is not bool:raise ValueError("COEXIST_MODE")
    d["coexist_marker"]="YES" if d.get("coexist") else "NO"
    d["collector_url"]=collector_url(d["collector_url"],str(public))
    d["collector_mode"]=d.get("collector_mode","https")
    if d["collector_mode"] not in ("https","gcs-private-relay"):
        raise ValueError("COLLECTOR_MODE")
    if d["collector_mode"]=="gcs-private-relay":
        p=urlsplit(d["collector_url"])
        if p.netloc!="storage.googleapis.com" or not re.fullmatch(r"/[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]/[A-Za-z0-9_./-]{1,240}",p.path) or any(x in ("",".","..") for x in p.path[1:].split("/")):
            raise ValueError("COLLECTOR_GCS_URL")
    return d


def check_payload(root):
    manifest=json.loads((root/"manifest.json").read_text())
    if not isinstance(manifest,dict) or not 100<=len(manifest)<=150:
        raise ValueError("PAYLOAD_MANIFEST")
    actual={str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() or p.is_symlink()}
    if actual!=set(manifest)|{"manifest.json"}:
        raise ValueError("PAYLOAD_EXTRA_OR_MISSING")
    for rel,digest in manifest.items():
        path=PurePosixPath(rel)
        if path.is_absolute() or ".." in path.parts or not (rel.startswith("opt/genius-") or rel.startswith("etc/systemd/system/genius-")):
            raise ValueError("PAYLOAD_PATH")
        p=root/rel
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root.resolve()) or not re.fullmatch(r"[a-f0-9]{64}",digest):
            raise ValueError("PAYLOAD_FILE")
        if hashlib.sha256(p.read_bytes()).hexdigest()!=digest:
            raise ValueError("PAYLOAD_DIGEST")
    return manifest


def render(root, destination, settings):
    settings=validate_settings(settings)
    manifest=check_payload(root)
    destination.mkdir(mode=0o700)
    for rel in manifest:
        s=(root/rel).read_text()
        for marker,key in MARKERS.items():s=s.replace(marker,settings[key])
        if "__R81_" in s:raise ValueError("UNRENDERED_TEMPLATE")
        p=destination/rel;p.parent.mkdir(parents=True,exist_ok=True)
        if p.suffix==".py":compile(s,str(p),"exec")
        p.write_text(s)
    # Generate the guard from audited source, not a live firewall capture.
    path=destination/"opt/genius-auto-vpn-r41"
    r=subprocess.run([sys.executable,"-B","-c",
        "import gate,gate_attest,hashlib,json,sys;print(json.dumps([gate.texts(sys.argv[1])[1],hashlib.sha256(gate_attest.normalize(gate_attest.canonical_table()).encode()).hexdigest()]))",
        settings["wan"]],cwd=path,text=True,capture_output=True,check=True,timeout=10)
    guard,fingerprint=json.loads(r.stdout)
    (destination/"opt/genius-auto-vpn-r8/guard.nft").write_text(guard)
    (path/"gate.sha256").write_text(fingerprint+"\n")
    path=destination/"opt/genius-auto-vpn-r55"
    r=subprocess.run([sys.executable,"-B","-c",
        "import gate_attest,hashlib;print(hashlib.sha256(gate_attest.normalize(gate_attest.canonical_table()).encode()).hexdigest())"],
        cwd=path,text=True,capture_output=True,check=True,timeout=10)
    if r.stdout.strip()!=fingerprint:raise ValueError("GATE_FINGERPRINT_MISMATCH")
    return {"files":len(manifest)+2,"gate_sha256":fingerprint,"fastpath":"NORMAL_MODE_UNTIL_QUALIFIED"}
