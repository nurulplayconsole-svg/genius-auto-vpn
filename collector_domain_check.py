"""Read-only preflight of the existing R80 collector endpoint migration.

No writes, restarts or registry mutation. Run on the existing routing VPS.
"""
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

OLD = "https://34.2.142.71/collector/history.json"
NEW = "https://cdn.geniusapps.store/collector/history.json"
RUNTIME = Path("/opt/genius-r79-sources")
PANEL = Path("/opt/genius-auto-vpn-r5-admin")
FILES = {
    RUNTIME/"source_config.py": "8b38116f82f1130a76460b2f93b51c5ea62879e04148b86d95af73f5873b57ce",
    PANEL/"source_config.py": "8b38116f82f1130a76460b2f93b51c5ea62879e04148b86d95af73f5873b57ce",
    RUNTIME/"base_feed.py": "8d075fd92a6b9d7ddb99822b534eef746693dcc02be42aa44e4f0be6e8648872",
    RUNTIME/"feeds79.py": "aa715aee857f9c1fd178a6d78b8a05461a3854b4f01baf5e8d5300478d920e08",
}
CACHE = Path("/var/lib/genius-auto-vpn-r46/r79-cache.json")
POLICY = Path("/var/lib/genius-auto-vpn-r46/policy.json")

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def check_files():
    for path, expected in FILES.items():
        need(path.is_file() and not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest()==expected,
             "BASELINE_CHANGED:"+str(path))

def fetch(url, old=False):
    args=["runuser","-u","nobody","--","curl","--noproxy","*","--fail","--silent","--show-error",
          "--connect-timeout","10","--max-time","45","--max-filesize","10485760","--proto","=https"]
    if old:
        args+=["--connect-to","34.2.142.71:443:10.148.0.3:443"]
    raw=subprocess.run(args+[url],capture_output=True,check=True,timeout=50).stdout
    need(len(raw)<=10485760,"FEED_SIZE_LIMIT")
    return json.loads(raw)

def result(doc, base):
    rows,meta=base.collector(doc,dt.datetime.now(dt.timezone.utc))
    return sorted(map(str,rows)),meta["ipv6_not_supported"]+meta["protected_excluded"]

def check():
    check_files()
    sys.path.insert(0,str(RUNTIME))
    import source_config as cfg
    import base_feed as base
    registry=cfg.load()
    matching=[r for r in registry["rows"] if r["url"]==OLD and r["enabled"] and not r["selector"]]
    need(len(matching)==1 and not any(r["url"]==NEW for r in registry["rows"]),"COLLECTOR_REGISTRY_CHANGED")
    row=matching[0]
    old=fetch(OLD,True)
    new=fetch(NEW)
    old_rows,old_excluded=result(old,base)
    new_rows,new_excluded=result(new,base)
    need((old_rows,old_excluded)==(new_rows,new_excluded),"DOMAIN_CONTENT_DIFFERS")
    # The old and new native responses must match; the old cache is a separate
    # observation and may change naturally on the next ordinary refresh.
    with cfg.locked():
        need(cfg.load()==registry,"REGISTRY_CHANGED_RETRY")
        c=cfg.read(CACHE,4*1024*1024).get(row["id"],{})
        need(c.get("fingerprint")==cfg.fingerprint(row),"CACHE_FINGERPRINT")
        need(0<=time.time()-c.get("last_success",0)<=35*60,"CACHE_STALE")
        policy=cfg.read(POLICY,1024*1024)
        need(policy.get("prefix_count")==len(policy.get("destinations",[])),"POLICY_SHAPE")
    print("R81_COLLECTOR_NATIVE_PREFIXES="+str(len(new_rows)))
    print("R81_COLLECTOR_EXCLUDED="+str(new_excluded))
    print("R81_COLLECTOR_CACHE_MATCH="+str(sorted(c.get("rows",[]))==new_rows and c.get("excluded")==new_excluded))
    print("R81_POLICY_PREFIXES="+str(policy["prefix_count"]))
    print("RESULT=R81_COLLECTOR_NATIVE_DOMAIN_PREFLIGHT_PASS")

if __name__=="__main__":
    try:
        check()
    except Exception as e:
        print("RESULT=R81_COLLECTOR_DOMAIN_REVIEW",str(e) if isinstance(e,ValueError) else type(e).__name__)
        raise SystemExit(1)
