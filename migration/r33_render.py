#!/usr/bin/env python3
"""Exact R22 Python source adaptation for a new VPS. No install or router I/O.

Render only pinned runtime files in memory. The caller must separately qualify
all remaining assets, host gates, authority seeds, and service lifecycle.
"""
import hashlib, io, ipaddress, re, zipfile
from urllib.parse import urlsplit
from pathlib import PurePosixPath

SOURCE_SHA='09e11e3db887b384ff7e77d72f708fe8d9d0670b4f958d78eb24ad52dcc4cfc3'
OLD_PUBLIC='34.2.142.71'; OLD_LOCAL='10.148.0.3'; OLD_GATEWAY='10.148.0.1'; OLD_WAN='ens4'
ROOT='opt/genius-auto-vpn-r55/'
ADMIN='opt/genius-auto-vpn-r5-admin/'
FAST='opt/genius-fast77/'
DDOS=ROOT+'r81-ddos/'
MARKER=re.compile(rb'(?<![0-9])(?:34\.2\.142\.71|10\.148\.0\.[13])(?![0-9])|(?<![A-Za-z0-9_])ens4(?![A-Za-z0-9_])')
# File-scoped exact counts, not a global replacement. All input bytes are pinned.
PUBLIC={ADMIN+'admin_panel.py':1,ADMIN+'enrollment.py':1,ADMIN+'manual_prefix_ui81.py':1,ADMIN+'opss_emergency_readiness178.py':1,ROOT+'enrollment.py':1,DDOS+'opss_emergency_authority178.py':1,DDOS+'opss_emergency_live178.py':1,DDOS+'opss_emergency_prepare178.py':1,DDOS+'opss_emergency_readiness178.py':1,FAST+'port_host81.py':1}
WAN={ADMIN+'r73_ui.py':3,ROOT+'gate_attest.py':3,ROOT+'host_plan.py':1,ROOT+'host_review_live.py':1,ROOT+'production_daemon.py':1,ROOT+'production_host.py':1,FAST+'controller77.py':2,FAST+'fast77.py':1,FAST+'port_host81.py':1}
FIXTURE={ROOT+'lab.py',ROOT+'test_executor.py',ROOT+'test_feed_policy.py',ROOT+'test_reconcile.py',ROOT+'test_snapshot.py',DDOS+'opss_emergency_qa_origin178.py'}
LEGACY=ROOT+'production_router.py'
FEED=ROOT+'feed_policy.py'


def need(ok,code):
    if not ok:raise ValueError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def settings(public,local,gateway,wan,collector):
    p,l,g=map(ipaddress.IPv4Address,(public,local,gateway))
    need(p.is_global and not p.is_multicast and str(p)!=OLD_PUBLIC,'NEW_PUBLIC_IPV4_REQUIRED')
    need(not any(a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local for a in (l,g)) and l!=g,'TARGET_LOCAL_GATEWAY')
    need(all(str(a) not in (OLD_LOCAL,OLD_GATEWAY,OLD_PUBLIC) for a in (l,g)),'OLD_HOST_ADDRESS')
    need(re.fullmatch('[A-Za-z0-9_.-]{1,15}',wan) is not None and wan!='lo' and not wan.startswith(('g-auto-','ppp')),'TARGET_WAN')
    u=urlsplit(collector)
    need(re.fullmatch(r'https://[A-Za-z0-9.-]+(?::443)?/[A-Za-z0-9._~/%+-]+',collector) is not None and u.hostname is not None and '.' in u.hostname and not u.query and not u.fragment and not u.username and not u.password,'COLLECTOR_URL')
    need(u.hostname not in (OLD_PUBLIC,str(p),'bgp.geniusapps.store') and not u.hostname.endswith(('.local','.localhost','.internal','.home.arpa')),'INDEPENDENT_COLLECTOR_REQUIRED')
    try:a=ipaddress.ip_address(u.hostname)
    except ValueError:pass
    else:need(a.version==4 and a.is_global and not a.is_multicast,'COLLECTOR_PUBLIC_ADDRESS')
    return str(p),str(l),str(g),wan,collector

def source_files(raw):
    need(sha(raw)==SOURCE_SHA,'SOURCE_ARCHIVE_HASH')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist();need(len(names)==159 and len(set(names))==159,'SOURCE_COUNT')
        m={}
        for line in z.read('SHA256SUMS').decode().splitlines():
            digest,n=line.split('  ',1);p=PurePosixPath(n)
            need(n not in m and n.endswith('.py') and not p.is_absolute() and '..' not in p.parts and n.startswith((ROOT,ADMIN,FAST,'opt/genius-r81-ddos-status/')),'SOURCE_PATH')
            b=z.read(n);need(sha(b)==digest,'SOURCE_FILE_HASH');m[n]=b
        need(len(m)==158 and set(names)==set(m)|{'SHA256SUMS'},'SOURCE_MANIFEST')
        return m

def exact(s,old,new,count):
    need(s.count(old)==count,'RENDER_PREIMAGE_COUNT');return s.replace(old,new)

def render(raw,public,local,gateway,wan,collector='https://cdn.geniusapps.store/collector/history.json'):
    public,local,gateway,wan,collector=settings(public,local,gateway,wan,collector)
    original=source_files(raw);out=dict(original)
    expected=set(PUBLIC)|set(WAN)|FIXTURE|{LEGACY,FEED}
    need({n for n,b in original.items() if MARKER.search(b)}==expected,'UNCLASSIFIED_RUNTIME_MARKER')
    for n in sorted(set(PUBLIC)|set(WAN)|{LEGACY,FEED}):
        s=original[n].decode()
        if n in PUBLIC:s=exact(s,OLD_PUBLIC,public,PUBLIC[n])
        if n in WAN:s=exact(s,OLD_WAN,wan,WAN[n])
        if n==FAST+'controller77.py':
            s=exact(s,OLD_LOCAL,local,2);s=exact(s,OLD_GATEWAY,gateway,1)
        if n==LEGACY:
            # The historical numeric peer migration matcher is not a target endpoint.
            s=exact(s,'=={"'+OLD_PUBLIC+'"}','=={"'+public+'"}',1)
            need(s.count(OLD_PUBLIC)==2 and s.count('old="'+OLD_PUBLIC+'"')==2,'LEGACY_MATCHER_DRIFT')
        if n==FEED:
            s=exact(s,'https://'+OLD_PUBLIC+'/collector/history.json',collector,1)
            s=exact(s,"    if name=='collector': args+=['--connect-to','"+OLD_PUBLIC+":443:"+OLD_LOCAL+":443']\n",'',1)
            s=exact(s,OLD_PUBLIC+'/32',public+'/32',1)
        out[n]=s.encode()
    for n,b in out.items():
        compile(b,n,'exec')
        if n not in FIXTURE and n!=LEGACY:
            # WAN may legitimately have the same name on the new host.
            need(OLD_PUBLIC.encode() not in b and OLD_LOCAL.encode() not in b and OLD_GATEWAY.encode() not in b,'OLD_IP_REMAINS')
            if wan!=OLD_WAN:need(not MARKER.search(b),'OLD_WAN_REMAINS')
    changed=sorted(n for n in out if out[n]!=original[n])
    expected_changed=set(PUBLIC)|{LEGACY,FEED,FAST+'controller77.py'}
    if wan!=OLD_WAN:expected_changed.update(WAN)
    need(set(changed)==expected_changed,'RENDER_CHANGE_SET')
    return out,{'source_files':len(out),'changed_files':changed,'legacy_peer_matcher':LEGACY,'fixture_files':sorted(FIXTURE),'production_installer_ready':False,'requires_regeneration':['target_nft_guard_and_gate_fingerprint','live_dns_tls_owner_authority','fresh_feed_policy','target_fastpath_qualification'],'requires_review':['remaining_R31_assets_and_unit_namespace','restore_state_ownership_and_pending_journals','collector_dns_tls_endpoint','source_fencing_and_router_endpoint_cutover']}

def overlay(assets,raw,**target):
    """R31 decrypted, authenticated assets only. Do not execute or materialize.
    Remaining old markers are returned as blockers, not blindly substituted.
    """
    old=source_files(raw);need(all(assets.get(n)==b for n,b in old.items()),'ASSET_SOURCE_PIN_MISMATCH')
    new,report=render(raw,**target)
    result=dict(assets);result.update(new)
    report['unreviewed_asset_markers']=sorted(n for n,b in assets.items() if n not in old and MARKER.search(b))
    report['asset_files']=len(result)
    return result,report
