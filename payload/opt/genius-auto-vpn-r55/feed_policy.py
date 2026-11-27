#!/usr/bin/env python3
"""Read-only destination policy compiler. No route or firewall changes."""
import argparse, datetime as dt, hashlib, ipaddress, json, os, subprocess, tempfile
from pathlib import Path
URLS={'collector':'__R81_COLLECTOR_URL__', 'AS36131':'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS36131','AS212879':'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS212879'}
# Explicitly protect management, local infrastructure and nonpublic destinations.
PROTECTED=tuple(map(ipaddress.ip_network,['__R81_PUBLIC_IPV4__/32','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','224.0.0.0/4','240.0.0.0/4','0.0.0.0/8','192.0.0.0/24','192.0.2.0/24','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24']))

def net4(s):
    n=ipaddress.ip_network(s,strict=True)
    if n.version!=4 or not n.is_global or n.is_multicast or n.prefixlen<16 or any(n.overlaps(p) for p in PROTECTED):
        raise ValueError('UNSAFE_OR_UNSUPPORTED_PREFIX')
    return n

def utc(s):
    t=dt.datetime.fromisoformat(s.replace('Z','+00:00'))
    return t.replace(tzinfo=dt.timezone.utc) if t.tzinfo is None else t.astimezone(dt.timezone.utc)

def ripe(doc,asn,now):
    d=doc['data']
    if doc['status']!='ok' or str(d['resource']).upper().removeprefix('AS')!=asn.removeprefix('AS'):
        raise ValueError('RIPE_SOURCE_MISMATCH')
    end=utc(d['query_endtime'])
    if not dt.timedelta(0)<=now-end<=dt.timedelta(hours=36): raise ValueError('RIPE_STALE')
    rows=d['prefixes']; out=set(); v6=0
    if not isinstance(rows,list) or len(rows)>4096: raise ValueError('RIPE_ROW_LIMIT')
    for r in rows:
        n=ipaddress.ip_network(r['prefix'],strict=True)
        if n.version==6: v6+=1; continue
        out.add(net4(str(n)))
    # A successful, current, identity-matched response may withdraw every prefix.
    return out,v6

def collector(d,now):
    if d['schema_version']!=1 or d['scope']!='published operator service endpoint observations; not route approval' or d['retention_days'] not in (30,None): raise ValueError('COLLECTOR_SCHEMA_SCOPE')
    if any(k in d for k in ('page','next_page','total_unique_ips')):raise ValueError('COLLECTOR_PARTIAL_FEED')
    rows=d['ips']; out=set(); direct=0; shared=0; v6=0; protected=0; seen=set()
    if not isinstance(rows,list) or len(rows)>10000 or type(d['unique_ips']) is not int or d['unique_ips']!=len(rows): raise ValueError('COLLECTOR_ROW_LIMIT_OR_COUNT')
    for r in rows:
        ip=ipaddress.ip_address(r['ip'])
        if ip in seen: raise ValueError('DUPLICATE_COLLECTOR_IP')
        seen.add(ip)
        # The published API list itself is authoritative; do not re-filter it.
        if ip.version!=4: v6+=1; continue
        if not ip.is_global or ip.is_multicast or any(ip in p for p in PROTECTED): protected+=1; continue
        out.add(net4(str(ip)+'/32'))
    # A schema-valid complete history can have zero eligible targets.
    return out,{'excluded_non_target':direct,'shared_app_attribution':shared,'ipv6_not_supported':v6,'protected_excluded':protected}

def compile_policy(docs,now):
    c,meta=collector(docs['collector'],now); a,av6=ripe(docs['AS36131'],'AS36131',now); b,bv6=ripe(docs['AS212879'],'AS212879',now)
    merged=list(ipaddress.collapse_addresses(c|a|b))
    if len(merged)>4096 or sum(n.num_addresses for n in merged)>65536: raise ValueError('POLICY_SIZE_LIMIT')
    targets=[str(n) for n in merged]
    return {'schema':1,'scope':'desired IPv4 destination policy, not app-exclusive; no live routes','created_utc':now.isoformat(),'source_counts':{'collector':len(c),'AS36131':len(a),'AS212879':len(b)},'source_semantics':'union of all published eligible IPv4 entries; no app, PTR, ownership, age or timeline filtering','collector_review':meta,'asn_ipv6_omitted':av6+bv6,'prefix_count':len(targets),'ipv4_addresses':sum(n.num_addresses for n in merged),'policy_sha256':hashlib.sha256(json.dumps(targets,separators=(',',':')).encode()).hexdigest(),'destinations':targets,'routing_active':False}

def fetch(name):
    args=['curl','--noproxy','*','--fail','--silent','--show-error','--connect-timeout','10','--max-time','45','--max-filesize','10485760','--proto','=https']
    p=subprocess.run(args+[URLS[name]],capture_output=True,check=True,timeout=50)
    if len(p.stdout)>10485760: raise ValueError('FEED_SIZE_LIMIT')
    return json.loads(p.stdout)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--output',required=True);a=ap.parse_args()
    now=dt.datetime.now(dt.timezone.utc); docs={k:fetch(k) for k in URLS}; result=compile_policy(docs,now)
    path=Path(a.output); path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.policy-');
    try:
        with os.fdopen(fd,'w') as f: json.dump(result,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    print(json.dumps({k:v for k,v in result.items() if k!='destinations'},indent=2)); print('RESULT=R45_FEED_POLICY_SNAPSHOT_PASS')
if __name__=='__main__': main()
