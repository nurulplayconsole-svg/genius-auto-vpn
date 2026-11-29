#!/usr/bin/env python3
"""R81.25R: dual RouterOS report, code-only authenticated panel update."""
import hashlib,json,os,re,stat,sys,time
from pathlib import Path
import source_port_monitor81 as panel
import source_manual_ui81 as auth
import render_payload
HERE=Path(__file__).resolve().parent
UI=Path('/opt/genius-auto-vpn-r5-admin/r56_ui.py')
BACKUP=Path('/root/GENIUS_R8125R_DUAL_ROUTING_UI')
def need(ok,why):
    if not ok:raise ValueError(why)
OLD="""def overview(d):
    if not d:return unknown()
    s=d['summary'];b=(unknown() if not fresh(d) else '')+'<section><h3>Automatic routing policy</h3><p>Last v7 readback: '+e(stamp(s.get('updated')))+' · '+e(s.get('status','Unknown'))+'</p><div class="tiles">'
    for k,label in [('prefixes','Union prefixes'),('synced','v7 synced'),('review','v7 review'),('unknown_drain','Unknown drain')]:b+=tile(label,s.get(k))
    return b+tile('IPv4 addresses',d.get('ipv4_addresses'))+'</div><p>Shared API union, IPv4 TCP/UDP. See Dashboard for both versions.</p></section>'
"""
def patch(s,ref):
    need(s.count(OLD)==1 and 'def overview_versions(' not in s,'SOURCE_OVERVIEW_DRIFT')
    need(s.count('import r79_ui\n')==1,'SOURCE_IMPORT_DRIFT')
    if 'import r73_ui\n' not in s:s=s.replace('import r79_ui\n','import r79_ui\nimport r73_ui\n',1)
    a=ref.index('def count_value(v):');z=ref.index('def source_page(d):',a)
    return s.replace(OLD,ref[a:z],1)
def render_readback():
    program="""import sys,json
sys.path.insert(0,'/opt/genius-auto-vpn-r5-admin')
import r56_ui as u, r73_ui
d=u.load_report();live=r73_ui.load()
v=u.overview_versions(d,live);h=u.source_page(d)
assert '<td><b>v7</b></td>' in h and '<td><b>v6</b></td>' in h and 'Total live synced' in h and 'See Dashboard for both versions' not in h
print(json.dumps({'versions':v,'telemetry_available':bool(live.get('updated'))},sort_keys=True))
"""
    return json.loads(panel.cmd('runuser','-u','geniusautovpn5','--',sys.executable,'-B','-c',program,timeout=20).decode())
def install():
    need(os.geteuid()==0 and not BACKUP.exists(),'ROOT_OR_EXISTING_BACKUP')
    render_payload.check_payload(HERE/'payload')
    need(panel.show(panel.BACK,'ActiveState')=='active','PANEL_INACTIVE')
    raw,st=panel.reg(UI)
    ref=(HERE/'payload'/UI.relative_to('/')).read_text()
    updated=patch(raw.decode(),ref).encode()
    compile(updated,str(UI),'exec')
    auth.verify_http()
    BACKUP.mkdir(mode=0o700)
    panel.atomic(BACKUP/UI.name,raw,0o600)
    panel.atomic(BACKUP/'manifest.json',json.dumps({'sha256':hashlib.sha256(raw).hexdigest(),'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid}).encode(),0o600)
    need(panel.reg(UI)[0]==raw,'SOURCE_CHANGED')
    changed=False;restarted=False
    try:
        panel.atomic(UI,updated,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid);changed=True
        live=render_readback()
        # Paint both version rows even during transient policy convergence.
        print('R81_25R_DUAL_ROUTING_RENDER='+json.dumps(live,sort_keys=True),flush=True)
        restarted=True;panel.cmd('systemctl','restart',panel.BACK)
        deadline=time.monotonic()+20
        while True:
            try:auth.verify_http();break
            except Exception:
                if time.monotonic()>=deadline:raise
                time.sleep(.4)
        print('R81_25R_PANEL_AUTH_BOUNDARY=PASS\nROUTER_CONFIGURATION_WRITES=0\nPRODUCTION_FIREWALL_WRITES=0\nVPN_ROUTING_SERVICE_RESTARTS=0\nRESULT=R81_25R_DUAL_VERSION_ROUTING_UI_PASS',flush=True)
    except BaseException:
        if changed:panel.atomic(UI,raw,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
        if restarted:panel.cmd('systemctl','restart',panel.BACK)
        raise
if __name__=='__main__':
    try:
        need(sys.argv[1:]==['--apply'],'MODE');install()
    except Exception as e:
        msg=str(e);print('RESULT=R81_25R_REVIEW_'+(msg if re.fullmatch('[A-Z0-9_]{1,100}',msg) else type(e).__name__),flush=True);sys.exit(1)
