#!/usr/bin/env python3
"""R81.25P: update only the manual destination UI; preserve all saved IPs and routing."""
import hashlib,http.client,os,re,stat,sys,time
from pathlib import Path
import source_port_monitor81 as panel
import source_manual_prefix81 as previous
HERE=Path(__file__).resolve().parent
BASE=Path('/opt/genius-auto-vpn-r5-admin')
PANEL=BASE/'admin_panel.py'
UI=BASE/'manual_prefix_ui81.py'
BACKUP=Path('/root/GENIUS_R8125P_MANUAL_UI')
CONF=Path('/var/lib/genius-r79-sources/config/manual-prefixes.json')
OLD_UI='e4a0e96600f05a7774d56b591c8a4d1f6f2229750f327e21a35441546d2c2cff'
def need(ok,why):
    if not ok:raise ValueError(why)
def patch_panel(s):
    ref=(HERE/'payload'/PANEL.relative_to('/')).read_text()
    n="            if self.path.startswith('/routing?manual_page='):\n"
    a="            policy_views={'/routing':r56_ui.source_page"
    need(n not in s and s.count(a)==1 and ref.count(n)==1,'PAGE_ROUTE_ANCHOR')
    s=s.replace(a,ref[ref.index(n):ref.index(a)]+a)
    old="                try:notice=manual_prefix_ui81.change(s,d);code=200"
    new="                page=1\n                try:page=manual_prefix_ui81.page_number(d.get('page','1'));notice=manual_prefix_ui81.change(s,d);code=200"
    need(s.count(old)==1,'POST_ANCHOR');s=s.replace(old,new)
    old='b=manual_prefix_ui81.controls(s,notice)+r73_ui.live_note()'
    need(s.count(old)==1,'POST_RENDER_ANCHOR');s=s.replace(old,'b=manual_prefix_ui81.controls(s,notice,page=page)+r73_ui.live_note()')
    need(s.index("if not s:return self.send(303,location='/login')")<s.index(n),'AUTH_ORDER')
    need(s.index("if not s or not hmac.compare_digest(d.get('csrf','').encode(),s[1].encode()):")<s.index("if self.path=='/manual-prefix':"),'CSRF_ORDER')
    return s
def verify_http():
    previous.http_check()
    token=panel.reg(panel.TOKEN,4096)[0].decode().strip()
    c=http.client.HTTPConnection('127.0.0.1',18645,timeout=5)
    try:
        c.request('GET','/routing?manual_page=2',headers={'Host':'bgp.geniusapps.store','X-Genius-Proxy':token})
        r=c.getresponse();r.read();need(r.status==303 and r.getheader('Location')=='/login','PAGINATION_AUTH')
    finally:c.close()
def install():
    need(os.geteuid()==0 and not BACKUP.exists(),'ROOT_OR_EXISTING_BACKUP')
    need(panel.show(panel.BACK,'ActiveState')=='active','PANEL_INACTIVE')
    old={p:panel.reg(p) for p in (PANEL,UI)}
    need(hashlib.sha256(old[UI][0]).hexdigest()==OLD_UI,'MANUAL_UI_SOURCE_DRIFT')
    candidate={PANEL:patch_panel(old[PANEL][0].decode()).encode(),UI:(HERE/'payload'/UI.relative_to('/')).read_text().replace('__R81_PUBLIC_IPV4__','34.2.142.71').encode()}
    for p,b in candidate.items():compile(b,str(p),'exec')
    verify_http_old=previous.http_check;verify_http_old()
    before=CONF.read_bytes() if CONF.exists() else None
    BACKUP.mkdir(mode=0o700)
    for p,(b,st) in old.items():panel.atomic(BACKUP/p.name,b,0o600)
    changed=[]
    try:
        # Atomic code-only replacement; no routing, feed, tunnel or firewall service restart.
        panel.cmd('systemctl','stop',panel.BACK)
        for p,b in candidate.items():
            orig,st=old[p];need(panel.reg(p)[0]==orig,'SOURCE_CHANGED')
            panel.atomic(p,b,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid);changed.append(p)
        program="""import sys,re;sys.path.insert(0,'/opt/genius-auto-vpn-r5-admin');import manual_prefix_ui81 as u,admin_panel;d=u.config();assert d is not None;h=u.controls(('fixture','test',True),page=1);assert h.count('class="manual-remove"')==min(len(d['prefixes']),5);assert 'Page 1 /' in h;print('MANUAL_PAGINATION_RENDER_PASS; SAVED='+str(len(d['prefixes'])))"""
        print(panel.cmd('runuser','-u','geniusautovpn5','--',sys.executable,'-B','-c',program).decode().strip(),flush=True)
        need((CONF.read_bytes() if CONF.exists() else None)==before,'MANUAL_CONFIG_CHANGED')
        panel.cmd('systemctl','start',panel.BACK)
        end=time.monotonic()+20
        while True:
            try:verify_http();break
            except Exception:
                if time.monotonic()>=end:raise
                time.sleep(.4)
        print('R81_25P_PANEL_AUTH_BOUNDARY=PASS\nMANUAL_IP_CONFIG_CHANGED=NO\nVPN_ROUTING_SERVICE_RESTARTS=0\nRESULT=R81_25P_COMPACT_MANUAL_PAGINATION_PASS',flush=True)
    except BaseException:
        try:panel.cmd('systemctl','stop',panel.BACK)
        except Exception:pass
        for p in reversed(changed):
            b,st=old[p];panel.atomic(p,b,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
        panel.cmd('systemctl','start',panel.BACK);raise
if __name__=='__main__':
    try:
        need(sys.argv[1:]==['--apply'],'MODE');install()
    except Exception as e:
        msg=str(e);print('RESULT=R81_25P_UI_REVIEW_'+(msg if re.fullmatch('[A-Z0-9_]{1,100}',msg) else type(e).__name__),flush=True);sys.exit(1)
