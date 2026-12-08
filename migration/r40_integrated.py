#!/usr/bin/env python3
"""Integrate R39 layout with R37 authenticated recovery and real panel auth probe.
Private tmpfs staging only; no live installation, router I/O or activation.
"""
import hashlib, json, os, re, resource, secrets, subprocess, sys, tempfile
from pathlib import Path
import r37_stage as stage
import r39_layout as layout
import r36_prepare as prep

# Actual backend, actual password store, actual loopback HTTP; synthetic credentials.
# Only /login and /admins are exercised. No router or routing handlers are invoked.
PROBE = r'''
import sys, os, json, re, secrets, threading, http.client, urllib.parse, tempfile
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import admin_panel as a
from http.server import HTTPServer
host=sys.argv[2]
assert a.OWNER=='nurul'
password=secrets.token_urlsafe(24);token=secrets.token_hex(32)
with tempfile.TemporaryDirectory(dir=sys.argv[3]) as d:
    os.umask(0o077)
    db=Path(d)/'admin.sqlite3';s=a.Store(str(db));s.init(password)
    assert s.admins()==[(a.OWNER,1)] and s.verify(a.OWNER,password)
    with HTTPServer(('127.0.0.1',0),a.handler(s,host,token)) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        def request(method,path,h,*,cookie=None,body=None,origin=None,proxy=token):
            c=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
            try:
                headers={'Host':h,'X-Genius-Proxy':proxy}
                if cookie:headers['Cookie']=cookie
                if origin:headers['Origin']=origin
                if body is not None:headers['Content-Type']='application/x-www-form-urlencoded'
                c.request(method,path,body=body,headers=headers)
                r=c.getresponse();b=r.read();return r.status,dict(r.getheaders()),b
            finally:c.close()
        try:
            for h in (host,'bgp.geniusapps.store'):
                code,head,b=request('GET','/login',h);assert code==200
                cookie=head['Set-Cookie'].split(';',1)[0];csrf=re.search(rb'name="csrf" value="([^"]+)"',b).group(1).decode()
                body=urllib.parse.urlencode({'csrf':csrf,'username':a.OWNER,'password':password})
                assert request('POST','/login',h,cookie=cookie,body=body,origin='https://invalid.example')[0]==403
                code,head,_=request('POST','/login',h,cookie=cookie,body=body,origin='https://'+h)
                assert code==303 and head['Location']=='/'
                sess=head['Set-Cookie'].split(';',1)[0]
                assert request('GET','/admins',h,cookie=sess)[0]==200
            assert request('GET','/login','invalid.example')[0]==403
            assert request('GET','/login',host,proxy='wrong')[0]==403
        finally:server.shutdown();thread.join(5)
    assert s.admins()==[(a.OWNER,1)]
print(json.dumps({'domain_login':True,'direct_ip_login':True,'wrong_origin_rejected':True,'foreign_host_rejected':True,'wrong_proxy_rejected':True,'synthetic_admin_only':True}))
'''

def need(ok,code):
    if not ok:raise RuntimeError(code)

def probe_panel(runtime,work,target):
    path=runtime/'opt/genius-auto-vpn-r5-admin'
    env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':str(work),'PYTHONDONTWRITEBYTECODE':'1'}
    p=subprocess.run([sys.executable,'-I','-B','-c',PROBE,str(path),target['public_ipv4']+':18644',str(work)],cwd=work,env=env,capture_output=True,timeout=35)
    need(p.returncode==0,'PANEL_HTTP_AUTH_PROBE_FAILED')
    result=json.loads(p.stdout)
    expected={'domain_login':True,'direct_ip_login':True,'wrong_origin_rejected':True,'foreign_host_rejected':True,'wrong_proxy_rejected':True,'synthetic_admin_only':True}
    need(result==expected,'PANEL_HTTP_AUTH_PROBE_RESULT')
    return result

def prepare_tree(work,assets,base,entries,supp,target,permitted,uid,gid,probe=True):
    need(work.is_absolute() and work.resolve()==work and work!=Path('/') and work.is_dir() and not list(work.iterdir()),'INTEGRATED_STAGE_ROOT')
    # Guard generator receives only its known modules and original baseline.
    gen=work/'generator';gen.mkdir(mode=0o700)
    for prefix in stage.BASES:
        for name in ('gate.py','gate_attest.py','guard.original.nft'):
            n=prefix+name;stage.put(gen,n,assets[n])
    guarded=stage.guards(gen,target['wan'])
    need(not set(guarded)&set(assets),'GENERATED_GUARD_COLLISION')
    runtime,roles,quarantine=layout.classify({**assets,**guarded},base,entries,supp,permitted)
    dest=work/'layout';dest.mkdir(mode=0o700)
    result=layout.write_layout(dest,runtime,roles,quarantine,uid,gid)
    # No restored admin, authority or unit enable; probe uses fresh synthetic DB.
    need(layout.OLD_ADMIN not in runtime and not any(layout.archived_authority(n) for n in runtime),'ACTIVE_ARCHIVE_AUTHORITY')
    if probe:result['panel_http_auth']=probe_panel(dest/'runtime',work,target)
    result['generated_guard_files']=len(guarded)
    result['production_ready']=False
    result['activation_blockers']=['LIVE_TARGET_NETWORK_AND_TLS','SYSTEMD_EXTERNAL_CONFIG_AND_PACKAGES','OPSS_OWNERSHIP_RECONCILIATION','PERSISTENT_OWNER_ONLY_OFF_INTEGRATION','SOURCE_FENCING_AND_FRESH_BACKUP','LIVE_ROUTER_AND_TRAFFIC_ACCEPTANCE']
    return result

def callback(assets,metadata,source_raw,review_raw,base,supp,d,target,templates,public_pem,counts):
    import fresh_install as f
    import restore_state
    import recovery_snapshot as snap
    new,report=prep.overlay(assets,source_raw,review_raw,target)
    need(not report['remaining_marker_review'],'REMAINING_HOST_MARKERS')
    state=prep.state_plan(base,supp,d)
    new=stage.generated_assets(new,assets,templates,target,public_pem)
    need(subprocess.check_output(['findmnt','-n','-o','FSTYPE','--target','/run'],text=True,timeout=5).strip()=='tmpfs','TMPFS_REQUIRED')
    need(len(Path('/proc/swaps').read_text().splitlines())==1,'ACTIVE_SWAP_REVIEW')
    with tempfile.TemporaryDirectory(prefix='genius-r40-',dir='/run') as tmp:
        root=Path(tmp);p=root/'registry';p.mkdir(mode=0o700)
        for n in ('source_config.py','manual_prefix81.py'):
            name='opt/genius-r79-sources/'+n;stage.put(p,name,new[name])
        plan=restore_state.plan(base,f.validate_registry_at(p));need(plan['counts']==counts,'RESTORE_COUNTS')
        work=root/'integrated';work.mkdir(mode=0o700)
        # Synthetic numeric IDs, never provision a real account in qualification.
        result=prepare_tree(work,new,base,plan['entries'],supp,target,snap.permitted,65532,65532)
        stage.prior.emit('R40_INTEGRATED_LAYOUT',result);stage.prior.emit('R40_STATE_CLASSIFICATION',state)
    print('RESULT=R40_INTEGRATED_TARGET_REHEARSAL; NO_INSTALL; PRODUCTION_READY=NO',flush=True)

def main():
    # R37 performs the pinned owner handoff once; replace its stage callback only.
    stage.stage_callback=callback
    stage.main()
if __name__=='__main__':
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
