"""Exact R80 Collector domain migration; preserves the live routing policy."""
import argparse
from contextlib import ExitStack, contextmanager
import copy
import datetime as dt
import fcntl
import os
import stat
import tempfile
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

TIMER="genius-auto-vpn-r46-feed.timer"
FEED="genius-auto-vpn-r46-feed.service"
BACK="genius-auto-vpn-r5-backend.service"
FRONT="genius-auto-vpn-r5-https.service"
PATCHES=(RUNTIME/"source_config.py",PANEL/"source_config.py",RUNTIME/"base_feed.py")
CONNECT_TO="    if name=='collector': args+=['--connect-to','34.2.142.71:443:10.148.0.3:443']\n"
LOCKS=("/run/lock/genius-r56-install.lock","/run/lock/genius-r79-install.lock")

def patch_source(path, raw):
    s=raw.decode()
    need(s.count(OLD)==1,"URL_SOURCE_SHAPE")
    s=s.replace(OLD,NEW)
    if path.name=="base_feed.py":
        need(s.count(CONNECT_TO)==1,"CONNECT_TO_SOURCE_SHAPE")
        s=s.replace(CONNECT_TO,"")
    compile(s,str(path),"exec")
    return s.encode()

def prepare_registry(cfg,reg,cache,expected,now):
    matches=[r for r in reg["rows"] if r["url"]==OLD and r["enabled"] and not r["selector"]]
    need(len(matches)==1 and not any(r["url"]==NEW for r in reg["rows"]),"COLLECTOR_REGISTRY_CHANGED")
    row=matches[0]
    entry=cache.get(row["id"],{})
    need(entry.get("fingerprint")==cfg.fingerprint(row),"CACHE_FINGERPRINT")
    need(0<=now-entry.get("last_success",0)<=35*60,"CACHE_STALE")
    rows,excluded=expected
    need(sorted(entry.get("rows",[]))==rows and entry.get("excluded")==excluded,"CACHE_CHANGED_RETRY")
    updated=cfg.mutate(reg,"edit",{"revision":reg["revision"],"id":row["id"],"name":row["name"],"url":NEW,"selector":""})
    newrow=next(r for r in updated["rows"] if r["id"]==row["id"])
    need(newrow=={**row,"url":NEW},"REGISTRY_IDENTITY_CHANGED")
    newcache=copy.deepcopy(cache)
    newcache[row["id"]]["fingerprint"]=cfg.fingerprint(newrow)
    # Do not extend last_success or alter the previously admitted IP list.
    return updated,newcache

def encoded(d):
    return (json.dumps(d,separators=(",",":"),ensure_ascii=True)+"\n").encode()

def replace(path,raw):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode),"UNSAFE_FILE:"+str(path))
    fd,name=tempfile.mkstemp(dir=path.parent,prefix=".r81-domain-")
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchown(f.fileno(),st.st_uid,st.st_gid)
            os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode))
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name,path)
        fd=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(name):os.unlink(name)

def system(*args):
    subprocess.run(["systemctl",*args],check=True,timeout=270)

def state(unit):
    return subprocess.check_output(["systemctl","show",unit,"-p","ActiveState","--value"],text=True,timeout=10).strip()

def idle():
    until=time.monotonic()+245
    while time.monotonic()<until:
        if state(FEED) in ("inactive","failed"):return
        time.sleep(1)
    raise ValueError("FEED_BUSY")

def panel_health():
    for _ in range(15):
        if state(BACK)==state(FRONT)=="active":
            p=subprocess.run(["curl","--noproxy","*","-sS","--max-time","3","--resolve",
                              "34.2.142.71:18644:10.148.0.3","-o","/dev/null","-w","%{http_code}",
                              "https://34.2.142.71:18644/login"],capture_output=True,timeout=5)
            if p.returncode==0 and p.stdout==b"200":return
        time.sleep(1)
    raise ValueError("PANEL_HEALTH")

@contextmanager
def global_locks():
    with ExitStack() as stack:
        for path in LOCKS:
            fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
            stack.callback(os.close,fd)
            need(stat.S_ISREG(os.fstat(fd).st_mode),"LOCK_SHAPE")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield

def attest_new(reg):
    script='''import source_config as c
import base_feed as b
import sys
r=c.load()
assert r["revision"]==sys.argv[1]
rows=[x for x in r["rows"] if x["url"]==sys.argv[2]]
assert len(rows)==1 and c.native_key(rows[0])=="collector"
assert b.URLS["collector"]==sys.argv[2]
'''
    subprocess.run([sys.executable,"-B","-c",script,reg["revision"],NEW],cwd=RUNTIME,check=True,timeout=10)
    script='''import source_config as c
import sys
r=c.load()
assert r["revision"]==sys.argv[1]
assert any(c.native_key(x)=="collector" and x["url"]==sys.argv[2] for x in r["rows"])
'''
    subprocess.run(["runuser","-u","geniusautovpn5","--",sys.executable,"-B","-c",script,reg["revision"],NEW],
                   cwd=PANEL,check=True,timeout=10)

def backup_files(original):
    root=Path(tempfile.mkdtemp(prefix="genius-r81-collector-backup.",dir="/root"))
    for path,raw in original.items():
        dst=root/str(path).lstrip("/")
        dst.parent.mkdir(parents=True,exist_ok=True)
        dst.write_bytes(raw);dst.chmod(0o600)
        need(dst.read_bytes()==raw,"BACKUP_READBACK")
    print("BACKUP="+str(root),flush=True)
    return root

def apply():
    need(os.geteuid()==0,"ROOT_REQUIRED")
    os.umask(0o077)
    with global_locks():
        check_files()
        sys.path.insert(0,str(RUNTIME))
        import source_config as cfg
        import base_feed as base
        before=cfg.load()
        expected=result(fetch(OLD,True),base)
        need(expected==result(fetch(NEW),base),"DOMAIN_CONTENT_DIFFERS")
        # Prove actual data equality before any service pause.
        prepare_registry(cfg,before,cfg.read(CACHE,4*1024*1024),expected,time.time())
        need(all(state(u)=="active" for u in (TIMER,BACK,FRONT)),"SERVICE_NOT_ACTIVE")
        print("R81_DOMAIN_PREFLIGHT_PASS PREFIXES="+str(len(expected[0])),flush=True)
        stopped_timer=False;stopped_web=False;original={};candidates={};policy=None;changed=False
        try:
            stopped_timer=True
            system("stop",TIMER)
            idle()
            stopped_web=True
            system("stop",FRONT,BACK)
            with cfg.locked():
                check_files()
                need(state(TIMER)=="inactive" and state(FEED) in ("inactive","failed"),"FEED_NOT_QUIESCENT")
                reg=cfg.load()
                need(reg==before,"REGISTRY_CHANGED_RETRY")
                new,cache=prepare_registry(cfg,reg,cfg.read(CACHE,4*1024*1024),expected,time.time())
                originals={p:p.read_bytes() for p in (*PATCHES,cfg.CONFIG,CACHE)}
                candidates={p:patch_source(p,originals[p]) for p in PATCHES}
                candidates.update({cfg.CONFIG:encoded(new),CACHE:encoded(cache)})
                policy=POLICY.read_bytes()
                backup_files(originals)
                original=originals
                changed=True
                for p,raw in candidates.items():replace(p,raw)
                need(all(p.read_bytes()==raw for p,raw in candidates.items()),"MIGRATION_READBACK")
                need(POLICY.read_bytes()==policy,"POLICY_CHANGED")
                attest_new(new)
            system("start",BACK)
            system("start",FRONT)
            panel_health()
        except BaseException:
            if changed:
                # The feed timer has not been committed; do not overwrite a
                # policy or a cache if a refresh nevertheless began.
                rollback_ok=False
                try:
                    system("stop",TIMER)
                    idle()
                    system("stop",FRONT,BACK)
                    with cfg.locked():
                        need(POLICY.read_bytes()==policy,"POLICY_CHANGED_REVIEW")
                        need(all(p.read_bytes() in (raw,candidates[p]) for p,raw in original.items()),"ROLLBACK_EXTERNAL_DRIFT")
                        for p,raw in original.items():replace(p,raw)
                        need(all(p.read_bytes()==raw for p,raw in original.items()),"ROLLBACK_READBACK")
                    rollback_ok=True
                except BaseException as e:
                    print("R81_DOMAIN_ROLLBACK_REVIEW="+type(e).__name__,flush=True)
                if not rollback_ok:
                    print("RESULT=R81_DOMAIN_RECOVERY_REQUIRED",flush=True)
                    raise
                print("R81_DOMAIN_ROLLBACK_PASS",flush=True)
            if stopped_web:
                system("start",BACK);system("start",FRONT);panel_health()
            if stopped_timer:system("start",TIMER)
            raise
        # Commit point: after attempting to resume the timer a real feed
        # refresh could occur. Do not restore old registry/cache afterward.
        try:
            system("start",TIMER)
            need(state(TIMER)=="active","FEED_TIMER_NOT_ACTIVE")
        except Exception:
            print("RESULT=R81_DOMAIN_COMMITTED_TIMER_REVIEW",flush=True)
            raise
        print("R81_NEW_NATIVE_URL="+NEW,flush=True)
        print("R81_POLICY_UNCHANGED_BY_INSTALLER=YES",flush=True)
        print("VPN_ROUTING_FASTTRACK_SERVICES_RESTARTED=NO",flush=True)
        print("RESULT=R81_COLLECTOR_DOMAIN_MIGRATED_WAIT_FOR_REFRESH",flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apply",action="store_true",required=True)
    p.parse_args()
    try:
        apply()
    except Exception as e:
        print("RESULT=R81_DOMAIN_MIGRATION_REVIEW",str(e) if isinstance(e,ValueError) else type(e).__name__,flush=True)
        raise SystemExit(1)
