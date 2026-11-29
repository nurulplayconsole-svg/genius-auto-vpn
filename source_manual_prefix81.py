#!/usr/bin/env python3
"""R81.25N owner manual IPv4 feed union; no routing or transport restarts."""
import argparse,hashlib,http.client,json,os,stat,sys,time
from pathlib import Path
import source_port_activate81 as routing
import source_port_monitor81 as panel
import render_payload
import manual_prefix81 as manual

HERE=Path(__file__).resolve().parent
PAY=HERE/'payload'
BACKUP=Path('/root/GENIUS_R8125N_MANUAL_PREFIX')
FEED=Path('/opt/genius-r79-sources/feeds79.py')
REPORT=Path('/var/lib/genius-r79-sources/report/status.json')
REGISTRY=Path('/var/lib/genius-r79-sources/config/sources.json')
POLICY=Path('/var/lib/genius-auto-vpn-r46/policy.json')
PUBLISHER=Path('/opt/genius-r81-github-backup/recovery_snapshot.py')
OLD_PUBLISHER_SHA='b75c5f7e82a68e7312e9f9718fb7409711d303eadd6c4c735e31dfa7ad407f03'
FEEDS='genius-auto-vpn-r46-feed.service'
FEEDT='genius-auto-vpn-r46-feed.timer'
PUB='genius-r81-github-backup.service'
PUBT='genius-r81-github-backup.timer'
NEW={
    Path('/opt/genius-r79-sources/manual_prefix81.py'):HERE/'manual_prefix81.py',
    panel.BASE/'manual_prefix81.py':HERE/'manual_prefix81.py',
    panel.BASE/'manual_prefix_ui81.py':PAY/'opt/genius-auto-vpn-r5-admin/manual_prefix_ui81.py',
    PUBLISHER.with_name('manual_prefix81.py'):HERE/'manual_prefix81.py',
}
def say(k,v):print('R81_25N_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def need(ok,msg):
    if not ok:raise routing.Review(msg)
def change(s,old,new):
    need(s.count(old)==1,'SOURCE_PATCH_ANCHOR_REVIEW')
    return s.replace(old,new)
def patch_feed(s):
    need('manual_prefix81' not in s,'FEED_ALREADY_PATCHED')
    s=change(s,'import source_config as cfg\n','import source_config as cfg\nimport manual_prefix81 as manual\n')
    a='        d,cache,report=compile_all(registry,cache,results,now)\n'
    # Must publish while the existing registry lock is held for both data files.
    need(s.index('with cfg.locked():')<s.index(a)<s.index('cfg.atomic(Path(a.output),d)'),'FEED_LOCK_SCOPE')
    s=change(s,a,a+'        d,report=manual.policy_union(d,report,manual.read_for_feed(),base.net4)\n')
    return s
def patch_panel(s):
    need('manual_prefix_ui81' not in s and '/manual-prefix' not in s,'PANEL_ALREADY_PATCHED')
    ref=(PAY/'opt/genius-auto-vpn-r5-admin/admin_panel.py').read_text()
    s=change(s,'import port_monitor_ui81\n','import port_monitor_ui81\nimport manual_prefix_ui81\n')
    n="            if self.path.startswith('/routing?manual_page='):\n"
    a="            policy_views={'/routing':r56_ui.source_page"
    s=change(s,a,ref[ref.index(n):ref.index(a)]+a)
    a="            if self.path.startswith('/api/policy') and self.path[11:] in policy_views:\n"
    n="            if self.path=='/api/policy/routing':\n"
    s=change(s,a,ref[ref.index(n):ref.index(a)]+a)
    a="                if self.path=='/routing':b+=r79_ui.controls(s)"
    n="                if self.path=='/routing':b=manual_prefix_ui81.controls(s)"
    line=next(x for x in ref.splitlines() if x.startswith(n))
    s=change(s,a,line)
    a="            if self.path=='/api-source':\n"
    n="            if self.path=='/manual-prefix':\n"
    s=change(s,a,ref[ref.index(n):ref.index(a)]+a)
    need(s.index("if not s:return self.send(303,location='/login')")<s.index("if self.path=='/api/policy/routing':"),'AUTH_BOUNDARY')
    need(s.index("if not s or not hmac.compare_digest(d.get('csrf','').encode(),s[1].encode()):")<s.index("if self.path=='/manual-prefix':"),'CSRF_BOUNDARY')
    return s
def wait_idle(unit,timeout):
    until=time.monotonic()+timeout
    while panel.show(unit,'ActiveState') not in ('inactive','failed'):
        need(time.monotonic()<until,'BUSY:'+unit);time.sleep(2)
def http_check():
    token=panel.reg(panel.TOKEN,4096)[0].decode().strip()
    headers={'Host':'bgp.geniusapps.store','X-Genius-Proxy':token}
    for method,path,data,expected in (('GET','/routing',None,303),('GET','/api/policy/routing',None,303),
            ('POST','/manual-prefix','csrf=invalid&action=add&prefixes=8.8.8.8&confirm=yes',403)):
        h=dict(headers)
        if method=='POST':h.update({'Origin':'https://bgp.geniusapps.store','Content-Type':'application/x-www-form-urlencoded'})
        c=http.client.HTTPConnection('127.0.0.1',18645,timeout=4)
        try:
            c.request(method,path,body=data,headers=h);r=c.getresponse();r.read(1024*1024)
            need(r.status==expected,'AUTH_BOUNDARY_HTTP')
            if expected==303:need(r.getheader('Location')=='/login','AUTH_REDIRECT')
        finally:c.close()
def healthy(ds,revision=None,after=0):
    now=time.time()
    for v,d in ds.items():
        n=d.get('ready')
        if (type(n) is not int or n<1 or d.get('status')!='SYNCED' or d.get('synced')!=n or
            d.get('review')!=0 or d.get('port_synced')!=n or d.get('port_review')!=0 or d.get('port_policy_enabled') is not True or
            type(d.get('updated')) is not int or not max(after,now-(180 if v==7 else 900))<=d['updated']<=now+5 or
            (revision is not None and d.get('revision')!=revision)):
            return False
    return True
def fleet_readback(after=0,timeout=300):
    limit=time.monotonic()+timeout
    while True:
        ds=routing.status()
        # The existing periodic feed remains free to refresh. Require a common,
        # current revision across v6/v7, not a stale status from before install.
        rev=ds[7].get('revision')
        if rev and healthy(ds,rev,after):
            try:
                hs={v:routing.installed_host(v) for v in (6,7)}
                if all(h['present'] and h['fast_attached'] and h['ready']==ds[v]['ready'] for v,h in hs.items()):
                    return {str(v):{'ready':ds[v]['ready'],'synced':ds[v]['synced'],'ports_synced':ds[v]['port_synced'],'fast_attached':hs[v]['fast_attached']} for v in (6,7)}
            except (OSError,ValueError,routing.Review):pass
        need(time.monotonic()<limit,'FLEET_READBACK_TIMEOUT')
        time.sleep(5)
def feed_readback(start):
    until=time.monotonic()+150
    while True:
        try:
            r=manual.read_report(REPORT,json.loads(REGISTRY.read_text())['revision'])
            p=json.loads(panel.reg(POLICY,1024*1024)[0])
            if r['updated']>=start and r['manual']['status']=='EMPTY' and r['manual']['configured']==[] and r['manual']['automatic_destinations']==p['destinations'] and r['policy_revision']==p['policy_sha256'] and len(p['destinations'])>0:
                return {'automatic_prefixes':len(p['destinations']),'manual_prefixes':0,'policy_revision':p['policy_sha256']}
        except (OSError,ValueError,KeyError,TypeError,routing.Review,panel.Review):pass
        need(time.monotonic()<until,'FEED_READBACK_TIMEOUT')
        time.sleep(2)
def install():
    need(os.geteuid()==0 and not os.path.lexists(BACKUP) and not os.path.lexists(manual.PATH),'ROOT_OR_EXISTING_UPGRADE_REVIEW')
    render_payload.check_payload(PAY)
    for u,p in ((FEEDS,FEED),(PUB,PUBLISHER.with_name('github_backup.py')),(panel.BACK,panel.PANEL)):
        need(str(p) in panel.show(u,'ExecStart'),'UNIT_BINDING_REVIEW')
    for u in (FEEDT,PUBT,panel.BACK,panel.UNIT,routing.V7,routing.TIMER,routing.FAST):
        need(routing.active(u),'UNIT_NOT_ACTIVE:'+u)
    say('PREVIOUS_FLEET',fleet_readback(timeout=120))
    panel.check_http()
    old={p:panel.reg(p) for p in (FEED,panel.PANEL,PUBLISHER)}
    need(hashlib.sha256(old[PUBLISHER][0]).hexdigest()==OLD_PUBLISHER_SHA,'BACKUP_BASELINE_DRIFT')
    candidate={FEED:patch_feed(old[FEED][0].decode()).encode(),panel.PANEL:patch_panel(old[panel.PANEL][0].decode()).encode(),PUBLISHER:(HERE/'recovery_snapshot.py').read_bytes()}
    for p,src in NEW.items():
        panel.safe_dir(p.parent);need(not os.path.lexists(p),'NEW_PATH_COLLISION')
        candidate[p]=src.read_text().replace('__R81_PUBLIC_IPV4__','34.2.142.71').encode()
    for p,b in candidate.items():compile(b,str(p),'exec')
    BACKUP.mkdir(mode=0o700)
    meta={}
    for p,(b,st) in old.items():
        name=str(p).strip('/').replace('/','__')
        panel.atomic(BACKUP/name,b,0o600)
        meta[str(p)]={'backup':name,'sha256':hashlib.sha256(b).hexdigest(),'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid}
    panel.atomic(BACKUP/'manifest.json',json.dumps(meta,sort_keys=True).encode(),0o600)
    say('CODE_BACKUP',str(BACKUP))
    changed=[]
    try:
        # Stop config writers and both one-shot publishers; never stop routing.
        routing.unit('stop',panel.BACK)
        for timer,service in ((FEEDT,FEEDS),(PUBT,PUB)):
            routing.unit('stop',timer);wait_idle(service,650)
        need(not os.path.lexists(manual.PATH),'MANUAL_CONFIG_APPEARED')
        for p in [*NEW,*old]:
            if p in old:
                b,st=old[p];need(panel.reg(p)[0]==b,'SOURCE_CHANGED')
                panel.atomic(p,candidate[p],stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
            else:panel.atomic(p,candidate[p],0o600 if p.parent==PUBLISHER.parent else 0o644)
            changed.append(p)
        # Check the installed compiler and actual v6/v7 policy validator using
        # synthetic data, never publishing the test networks into production.
        program="""import sys;sys.path.insert(0,'/opt/genius-r79-sources');import manual_prefix81 as m,base_feed as b;from datetime import datetime,timezone;auto=['8.8.8.0/24'];d={'destinations':auto,'prefix_count':1,'ipv4_addresses':256,'policy_sha256':m.revision(auto)};x,r=m.policy_union(d,{}, {'schema':1,'prefixes':['9.9.9.9/32']},b.net4);assert x['destinations']==['8.8.8.0/24','9.9.9.9/32'] and r['manual']['status']=='INCLUDED';assert m.policy_union(d,{},None,b.net4)[0]==d;sys.path.insert(0,'/opt/genius-auto-vpn-r55');from policy_snapshot import validate;x.update(schema=1,routing_active=False,scope='desired IPv4 destination policy, not app-exclusive; no live routes',created_utc=datetime.now(timezone.utc).isoformat());assert tuple(x['destinations'])==validate(x)"""
        panel.cmd(sys.executable,'-B','-c',program)
        # Normal feed cycle with zero manual entries; no test routes.
        start=int(time.time());routing.unit('start',FEEDT);routing.cmd('systemctl','start','--no-block',FEEDS)
        say('FEED_READBACK',feed_readback(start))
        say('FLEET_READY',fleet_readback(after=start,timeout=420))
        # Ensure the service account sees actual root-owned report and form.
        program="""import sys;sys.path.insert(0,'/opt/genius-auto-vpn-r5-admin');import manual_prefix_ui81 as u,manual_prefix81 as m;assert u.report()['manual']['status']=='EMPTY';assert 'Add IP / Subnet' in u.controls(('owner','csrf',1));assert 'Add IP / Subnet' not in u.controls(('viewer','csrf',0));assert m.change({'schema':1,'prefixes':['8.8.8.8/32']},'add','8.8.8.8',u.ENDPOINT,None)=={'schema':1,'prefixes':['8.8.8.8/32']}"""
        panel.cmd('runuser','-u','geniusautovpn5','--',sys.executable,'-B','-c',program)
        panel.cmd(sys.executable,'-B','-c',"import sys;sys.path.insert(0,'/opt/genius-r81-github-backup');import recovery_snapshot as s;assert s.permitted(s.S+'manual-prefixes.json')")
        routing.unit('start',PUBT);routing.unit('start',panel.BACK)
        deadline=time.monotonic()+20
        while True:
            try:http_check();break
            except Exception:
                if time.monotonic()>deadline:raise
                time.sleep(.4)
        say('AUTH_AND_BACKUP','PASS')
        print('ROUTER_CONFIGURATION_TEST_WRITES=0\nVPN_ROUTING_SERVICE_RESTARTS=0\nRESULT=R81_25N_MANUAL_PREFIX_UI_DEPLOYMENT_READBACK_PASS\nNEW_MANUAL_PREFIX_TRAFFIC_ACCEPTANCE=PENDING_FIRST_PANEL_ADDITION',flush=True)
    except BaseException:
        try:routing.unit('stop',panel.BACK)
        except Exception:pass
        if os.path.lexists(manual.PATH):
            print('RESULT=R81_25N_NEW_POLICY_PRESERVED_REVIEW',flush=True);raise
        try:
            for timer,service in ((FEEDT,FEEDS),(PUBT,PUB)):
                routing.unit('stop',timer);wait_idle(service,650)
            for p in reversed(changed):
                if p in old:
                    b,st=old[p];panel.atomic(p,b,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
                else:p.unlink()
            for u in (FEEDT,PUBT,panel.BACK):routing.unit('start',u)
            print('RESULT=R81_25N_FAILED_ROLLED_BACK',flush=True)
        except Exception as e:say('ROLLBACK_REVIEW',type(e).__name__)
        raise
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--apply',action='store_true',required=True);a.parse_args()
    os.umask(0o077)
    try:install()
    except Exception as e:
        say('REVIEW',str(e) if isinstance(e,routing.Review) else type(e).__name__)
        raise SystemExit(1) from None
