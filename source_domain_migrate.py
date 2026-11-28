#!/usr/bin/env python3
"""R81.12 source-side v7 domain migration, guarded by the live sync worker.
All API writes use the existing per-router journal/permit and exact readback.
No route, firewall, key, private address, or VPN service change. Canary first.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import time

OLD = '34.2.142.71'
DOMAIN = 'bgp.geniusapps.store'
GATE = Path('/etc/genius-r81-v7-domain-migration.json')
REPORT = Path('/var/lib/genius-auto-vpn-r56/status.json')
JOURNALS = Path('/var/lib/genius-auto-vpn-r18/r55-fleet')
ROOTS = ('genius-auto-vpn-r55','genius-auto-vpn-r41','genius-auto-vpn-r8','genius-auto-vpn-r5-admin')
IPS = ['10.253.246.2','10.253.246.3','10.253.246.4','10.253.246.5']
BASELINES = {'/opt/genius-auto-vpn-r55/enrollment.py': ['7b1580de21a50a760c062fece7f8a677b6c88299f3e2b8397297a701b3f1fe7e', 'aab344138f84a51c7b525942c356809f1b43083722e4ffc44a46621bb50e318b'], '/opt/genius-auto-vpn-r55/ownership.py': ['76d2766f873728e7a41b7227c7dd5f77bf4bec215850c1d31b7e32efa3ced1fb', '6e4091c698ae6c7270a3e541cee46661dd7c80f872c9172d5358c17dbf5c8cbd'], '/opt/genius-auto-vpn-r55/onboard67.py': ['5afefc7d4f48e5f3527459cbae9efb53fca1dc8ec79bdb4791eb29d9e907c23e', 'da934c74bdf6c7c463a72b74121f9f8384aeb9eb5d2910b7ec01113b42961e00'], '/opt/genius-auto-vpn-r55/production_router.py': ['ee54e3eb81e98c1552260138a42eb669dc9d8c69b8d95701c3eeec9c359084f6', '5750f744730876d5bccc645290d9c49e91d7321c6cb19c60933916427e6a6f99'], '/opt/genius-auto-vpn-r41/enrollment.py': ['7b1580de21a50a760c062fece7f8a677b6c88299f3e2b8397297a701b3f1fe7e', 'aab344138f84a51c7b525942c356809f1b43083722e4ffc44a46621bb50e318b'], '/opt/genius-auto-vpn-r41/ownership.py': ['76d2766f873728e7a41b7227c7dd5f77bf4bec215850c1d31b7e32efa3ced1fb', '6e4091c698ae6c7270a3e541cee46661dd7c80f872c9172d5358c17dbf5c8cbd'], '/opt/genius-auto-vpn-r8/enrollment.py': ['7b1580de21a50a760c062fece7f8a677b6c88299f3e2b8397297a701b3f1fe7e', 'aab344138f84a51c7b525942c356809f1b43083722e4ffc44a46621bb50e318b'], '/opt/genius-auto-vpn-r5-admin/enrollment.py': ['7b1580de21a50a760c062fece7f8a677b6c88299f3e2b8397297a701b3f1fe7e', 'aab344138f84a51c7b525942c356809f1b43083722e4ffc44a46621bb50e318b']}

class Review(RuntimeError):pass
def need(ok,reason):
    if not ok:raise Review(reason)
def replace(s,a,b):
    need(s.count(a)==1,'PATCH_MATCH')
    return s.replace(a,b,1)
def digest(b):return hashlib.sha256(b).hexdigest()
def dns_ok():
    try:return {x[4][0] for x in socket.getaddrinfo(DOMAIN,None,socket.AF_INET,socket.SOCK_STREAM)}=={OLD}
    except OSError:return False

GATE_HELPER = '''
def domain_migration_allowed(ip):
    # Read a root-authorized, time-bounded migration permit. No API scope
    # expansion: only this exact journaled peer and public DNS name.
    import json, os, stat, socket
    from pathlib import Path
    p=Path("/etc/genius-r81-v7-domain-migration.json")
    try:
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,"r") as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_size>4096:return False
            d=json.load(f)
        if set(d)!={"schema","expires","ips"} or d["schema"]!=1 or not time.time()<d["expires"]<=time.time()+1800 or ip not in d["ips"]:return False
        return {x[4][0] for x in socket.getaddrinfo("bgp.geniusapps.store",None,socket.AF_INET,socket.SOCK_STREAM)}=={"34.2.142.71"}
    except (OSError,ValueError,TypeError,KeyError):return False
'''

METHOD = '''
    def finish_domain_migration(self,d,r):
        # Recover only the exact intended endpoint-only edit. Preserve both
        # current and original peer rows so later retire restores correctly.
        field="endpoint-address";domain="bgp.geniusapps.store";old="34.2.142.71"
        before=d["before"];original=d["original"]
        need(self.j["peer"]==before and self.j["original_peer"]==original
             and before[field]==original[field]==old
             and identifier(before)==identifier(original),"DOMAIN_JOURNAL_DRIFT")
        after=dict(before,**{field:domain})
        need(r==before or r==after,"DOMAIN_PEER_DRIFT")
        if r==after:
            self.j["peer"]=r
            self.j["original_peer"]=dict(original,**{field:domain})
    def migrate_domain(self):
        field="endpoint-address";old="34.2.142.71";domain="bgp.geniusapps.store"
        before=self.j["peer"];original=self.j["original_peer"]
        if before.get(field)==domain:
            need(original.get(field)==domain,"DOMAIN_JOURNAL_DRIFT")
            return
        if not domain_migration_allowed(self.ip):return
        need(before.get(field)==original.get(field)==old and identifier(before)==identifier(original),"DOMAIN_JOURNAL_DRIFT")
        need(self.current("PEER",identifier(before))==before,"DOMAIN_PEER_DRIFT")
        detail={"before":before,"original":original}
        def check():
            r=self.current("PEER",identifier(before))
            need(r==dict(before,**{field:domain}),"DOMAIN_READBACK")
            return r
        self.mutate(words("PEER","set",{".id":identifier(before),field:domain}),
                    "ENDPOINT_DOMAIN",detail,check,lambda r:self.finish_domain_migration(detail,r))
'''

def patch(path,s):
    name=Path(path).name
    if name=='enrollment.py':
        return replace(s,"ENDPOINT='34.2.142.71'; PORT=51826", "ENDPOINT='bgp.geniusapps.store'; PUBLIC_IPV4='34.2.142.71'; PORT=51826")
    if name=='ownership.py':
        s=replace(s,'GATEWAY,ENDPOINT,PORT','GATEWAY,ENDPOINT,PUBLIC_IPV4,PORT')
        return replace(s,'all(c[0].get(k)==v for k,v in expected[kind].items())',
            'all((c[0].get(k) in (ENDPOINT,PUBLIC_IPV4) if kind=="PEER" and k=="endpoint-address" else c[0].get(k)==v) for k,v in expected[kind].items())')
    if name=='onboard67.py':
        s=replace(s,'from enrollment import POOL,ENDPOINT','from enrollment import POOL,ENDPOINT,PUBLIC_IPV4')
        return replace(s,'ipaddress.IPv4Address(ENDPOINT)','ipaddress.IPv4Address(PUBLIC_IPV4)')
    if name=='production_router.py':
        s=replace(s,'class Router:',GATE_HELPER+'\nclass Router:')
        s=replace(s,'    def resolve_pending(self):',METHOD+'\n    def resolve_pending(self):')
        s=replace(s,"        elif k=='FASTTRACK_UNSET':",
            '''        elif k=='ENDPOINT_DOMAIN':
            need(set(d)=={'before','original'},'DOMAIN_INTENT_SHAPE')
            need(i['words']==words('PEER','set',{'.id':identifier(d['before']),'endpoint-address':'bgp.geniusapps.store'}),'DOMAIN_INTENT_WORDS')
            self.finish_domain_migration(d,self.current('PEER',identifier(d['before'])))
        elif k=='FASTTRACK_UNSET':''')
        return replace(s,'        now=self.recover_or_attest(desired)\n        for a in now[\'ADDR\']:',
            '''        now=self.recover_or_attest(desired)
        if desired and domain_migration_allowed(self.ip):
            self.migrate_domain()
            now=self.attest(desired)
        for a in now['ADDR']:''')
    raise Review('UNEXPECTED_PATCH_FILE')

def check_file(p):
    s=p.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'UNSAFE_FILE')
    return s

def atomic(p,raw,mode,uid=0,gid=0):
    fd,n=tempfile.mkstemp(prefix='.r81-domain-',dir=p.parent)
    try:
        os.fchmod(fd,mode);os.fchown(fd,uid,gid)
        with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(n,p)
        dd=os.open(p.parent,os.O_DIRECTORY)
        try:os.fsync(dd)
        finally:os.close(dd)
    finally:
        if os.path.exists(n):os.unlink(n)

def run(*a,timeout=30):
    p=subprocess.run(a,capture_output=True,timeout=timeout)
    need(p.returncode==0,'COMMAND_FAILED_'+Path(a[0]).name.upper().replace('-','_'))
    return p.stdout

def health():
    run('systemctl','is-active','--quiet','genius-auto-vpn-r55.service')
    run('systemctl','is-active','--quiet','genius-auto-vpn-r8-v7.service')
    run('systemctl','is-active','--quiet','genius-auto-vpn-r15-broker.service')
    run('systemctl','is-active','--quiet','genius-auto-vpn-r5-backend.service')
    run('systemctl','is-active','--quiet','genius-r77-fastpath.service')

def get_report():
    d=json.loads(REPORT.read_text())
    need(d.get('schema')==1 and 0<=time.time()-d['summary']['updated']<=180,'REPORT_STALE')
    return d

def journal(p):
    bid=p['binding']
    need(len(bid)==64 and all(c in '0123456789abcdef' for c in bid),'BINDING')
    f=JOURNALS/bid/'r49-stage.json'
    need(f.is_file() and not f.is_symlink(),'JOURNAL_FILE')
    j=json.loads(f.read_text())
    need(j['binding']==bid and j['ip']==p['ip'] and j['state']=='OWNED','JOURNAL_BINDING')
    return j

def states():
    d=get_report()
    rows=d['peers']
    need(sorted(x['ip'] for x in rows)==sorted(IPS),'FLEET_CHANGED')
    ret={}
    for p in rows:
        j=journal(p)
        v=j['peer'].get('endpoint-address');o=j['original_peer'].get('endpoint-address')
        need(v in (OLD,DOMAIN) and v==o,'ENDPOINT_UNEXPECTED')
        ret[p['ip']]={'domain':v==DOMAIN,'pending':bool(j.get('pending')),'status':p['status'],'updated':d['summary']['updated']}
    return ret

def wait_quiescent(ip=None,seconds=360,require_domain=False):
    # Ordinary routing cycles briefly journal list/route refreshes. Wait for
    # a complete clean cycle instead of treating such a moment as a fault.
    # Never override an actually pending operation or a REVIEW report.
    end=time.monotonic()+seconds
    last=None
    while time.monotonic()<end:
        try:
            cur=states()
            selected=cur if ip is None else {ip:cur[ip]}
            last=selected
            if all(x['status']=='SYNCED' and not x['pending'] and
                   (not require_domain or x['domain']) for x in selected.values()):
                return cur
        except (OSError,ValueError,Review,KeyError):pass
        time.sleep(2)
    if last is not None:
        print('R81_V7_WAIT_STATE='+json.dumps(last,sort_keys=True),flush=True)
    raise Review('PEER_NOT_QUIESCENT_TIMEOUT')

def diagnostics():
    # Existing review reasons only; never echo arbitrary journal contents.
    p=subprocess.run(['journalctl','-u','genius-auto-vpn-r55.service','--since','10 minutes ago','--no-pager','-o','cat'],capture_output=True,text=True,timeout=15)
    reasons=[]
    for line in p.stdout.splitlines():
        if line.startswith('PEER_SYNC_REVIEW='):
            code=line.partition('=')[2]
            if code and len(code)<=80 and all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_' for c in code):
                reasons.append(code)
    print('R81_V7_RECENT_REVIEW_CODES='+json.dumps(reasons[-20:]),flush=True)

def permit(ips):
    need(dns_ok(),'DNS_MISMATCH')
    atomic(GATE,json.dumps({'schema':1,'expires':time.time()+1200,'ips':ips}).encode(),0o644)

def clear_gate():
    # An empty, already-expired permit leaves installed mixed compatibility
    # available to resolve an interrupted journal. No router rollback by guess.
    atomic(GATE,b'{"schema":1,"expires":0,"ips":[]}',0o644)

def wait_for(ip,after,seconds=300):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            cur=states()
            row=cur[ip]
            if row['domain'] and not row['pending'] and row['status']=='SYNCED' and row['updated']>after:
                print('R81_V7_DOMAIN_VERIFIED='+ip,flush=True);return
        except (OSError,ValueError,Review,KeyError):pass
        time.sleep(5)
    raise Review('DOMAIN_READBACK_TIMEOUT')

def install():
    files=[]
    # Verify every baseline before any changes, including staged variants
    # for safe resumption after interruption. Ship exact after digests.
    for name,hashes in BASELINES.items():
        p=Path(name);st=check_file(p);b=p.read_bytes()
        if digest(b)==hashes[0]:
            new=patch(name,b.decode()).encode()
            need(digest(new)==hashes[1],'PATCH_HASH')
        elif digest(b)==hashes[1]:new=b
        else:
            print('R81_SOURCE_DRIFT='+name+' '+digest(b),flush=True)
            raise Review('BASELINE_DRIFT')
        compile(new,name,'exec')
        files.append((p,st,b,new))
    return files

def main():
    a=argparse.ArgumentParser()
    modes=a.add_mutually_exclusive_group()
    modes.add_argument('--apply',action='store_true')
    modes.add_argument('--resume',action='store_true');args=a.parse_args()
    need(os.geteuid()==0,'ROOT_REQUIRED')
    lockfd=os.open('/run/lock/genius-r81-v7-domain.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(lockfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    need(dns_ok(),'DNS_MISMATCH');health()
    files=install()
    if args.resume:
        need(all(b==new for p,st,b,new in files),'RESUME_REQUIRES_INSTALLED_PATCHES')
        need(not GATE.is_symlink(),'GATE_SYMLINK')
        if GATE.exists():check_file(GATE)
        clear_gate()
        try:
            for ip in IPS:
                old=wait_quiescent(ip)[ip]
                if old['domain']:
                    print('R81_V7_ALREADY_VERIFIED='+ip,flush=True);continue
                print('R81_V7_DOMAIN_CANARY='+ip,flush=True)
                after=max(old['updated'],int(time.time()))
                permit([ip])
                wait_for(ip,after)
                clear_gate()
            wait_quiescent(require_domain=True)
            print('R81_V7_DOMAIN_MIGRATED=4')
            print('SERVICE_RESTARTS=0')
            print('RESULT=R81_V7_DOMAIN_MIGRATION_PASS')
        except Review:
            diagnostics()
            raise
        finally:clear_gate()
        return
    cur=wait_quiescent()
    print('R81_V7_SOURCE_STATE='+json.dumps(cur,sort_keys=True),flush=True)
    if not args.apply:print('RESULT=R81_V7_DOMAIN_PREFLIGHT_PASS');return
    need(not GATE.is_symlink(),'GATE_SYMLINK')
    # Mark the operation closed before installing compatible code.
    if GATE.exists():check_file(GATE)
    need(input('Migrate four owned v7 endpoints to bgp.geniusapps.store, one at a time? Type YES: ')=='YES','CANCELLED')
    backup=Path(tempfile.mkdtemp(prefix='genius-r81-domain-backup.',dir='/root'))
    print('BACKUP='+str(backup),flush=True)
    for p,st,b,new in files:
        if b!=new:
            out=backup/str(p).lstrip('/');out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(b);out.chmod(0o600)
    clear_gate()
    # No permit is live while mixed-compatible source files are installed.
    # Existing workers continue as before until their next invocation.
    try:
        for p,st,b,new in files:
            need(p.read_bytes()==b,'SOURCE_CHANGED')
            if b!=new:atomic(p,new,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
        for p,st,b,new in files:need(p.read_bytes()==new,'SOURCE_READBACK')
        # Reload only enrollment/panel processes, not the WG, routing or
        # FastTrack services. The brief broker restart is between sync cycles.
        run('systemctl','restart','genius-auto-vpn-r15-broker.service','genius-auto-vpn-r5-backend.service',timeout=60)
        health()
        for ip in IPS:
            old=wait_quiescent(ip)[ip]
            if old['domain']:continue
            print('R81_V7_DOMAIN_CANARY='+ip,flush=True)
            after=max(old['updated'],int(time.time()))
            permit([ip])
            wait_for(ip,after)
            clear_gate()
        wait_quiescent(require_domain=True)
        print('R81_V7_DOMAIN_MIGRATED=4')
        print('VPN_ROUTING_FASTTRACK_SERVICES_RESTARTED=NO')
        print('RESULT=R81_V7_DOMAIN_MIGRATION_PASS')
    finally:
        clear_gate()

if __name__=='__main__':
    try:main()
    except (Review,OSError,ValueError,KeyError,subprocess.TimeoutExpired) as e:
        print('RESULT=R81_V7_DOMAIN_REVIEW_'+(str(e) if isinstance(e,Review) else type(e).__name__),flush=True)
        raise SystemExit(2)
