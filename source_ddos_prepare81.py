#!/usr/bin/env python3
"""Install the authenticated DDoS preparation page and isolated catalog timer.

This is a preparation release only. It never installs or starts WARP,
writes RouterOS, or edits routing/firewall/DNS configuration.
"""
import hashlib,json,os,re,stat,subprocess,sys,time
from pathlib import Path
import source_port_monitor81 as panel
import source_manual_ui81 as previous

HERE=Path(__file__).resolve().parent
MODULE=panel.BASE/'ddos_protection81.py'
ROOT=Path('/var/lib/genius-r81-ddos-discovery')
REPORT=ROOT/'catalog.json'
BACKUP=Path('/root/GENIUS_R81_DDOS_PREPARE')
UNIT='genius-r81-ddos-discovery.service'
TIMER='genius-r81-ddos-discovery.timer'
UNITS=Path('/etc/systemd/system')
SERVICE=b'''[Unit]
Description=GENIUS DDoS candidate catalog (no routing authority)
After=network-online.target
[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/bin/python3 -B /opt/genius-auto-vpn-r5-admin/ddos_protection81.py --discover
StateDirectory=genius-r81-ddos-discovery
StateDirectoryMode=0755
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
TimeoutStartSec=90s
MemoryMax=96M
UMask=0077
'''
TIMER_BODY=b'''[Unit]
Description=Refresh GENIUS DDoS candidate catalog
[Timer]
OnBootSec=30s
OnUnitActiveSec=15min
Unit=genius-r81-ddos-discovery.service
[Install]
WantedBy=timers.target
'''

def need(ok,why):
    if not ok:raise ValueError(why)

def patch(s):
    changes=[
        ('import manual_prefix_ui81\n','import manual_prefix_ui81\nimport ddos_protection81\n'),
        ("'/port-monitoring':'Port Monitoring'","'/port-monitoring':'Port Monitoring','/ddos-protection':'DDoS Protection'"),
        (" '/port-monitoring':'<rect",''' '/ddos-protection':'<path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z"/><path d="m9 12 2 2 4-4"/>',
 '/port-monitoring':'<rect'''),
        ("'/port-monitoring','/monitor','/health'","'/port-monitoring','/ddos-protection','/monitor','/health'"),
        ("            if self.path=='/port-monitoring':",'''            if self.path=='/ddos-protection':
                try:b=ddos_protection81.page(store,s,r73_ui.load(),ddos_protection81.read_report())
                except (ValueError,sqlite3.Error,OSError):return self.send(503,layout('DDoS Protection','<section>Preparation data unavailable. No routing changes.</section>',s))
                return self.send(200,layout(PAGES[self.path],b,s))
            if self.path=='/port-monitoring':'''),
        ("            if self.path=='/port-add':",'''            if self.path=='/ddos-protection':
                if not s[2]:return self.send(403)
                try:ddos_protection81.change(store,s,d,r73_ui.load())
                except (ValueError,TypeError,KeyError,PermissionError,sqlite3.Error,OSError):return self.send(400,layout('DDoS Protection','<section>Request rejected. Check router connection and current selection. No routing changes.</section>',s))
                return self.send(303,location='/ddos-protection')
            if self.path=='/port-add':''')]
    need('ddos_protection81' not in s,'EXISTING_DDOS_REVIEW')
    for a,b in changes:
        need(s.count(a)==1,'PANEL_ANCHOR_DRIFT')
        s=s.replace(a,b,1)
    get=s.index("if self.path=='/ddos-protection':")
    post=s.index("if self.path=='/ddos-protection':",get+1)
    need(s.index("if not s:return self.send(303,location='/login')")<get<s.index('def do_POST'), 'GET_AUTH')
    need(s.index("if not s or not hmac.compare_digest(d.get('csrf','').encode(),s[1].encode()):")<post,'POST_AUTH')
    compile(s,str(panel.PANEL),'exec')
    return s

def check_auth():
    previous.verify_http()
    import http.client
    token=panel.reg(panel.TOKEN,4096)[0].decode().strip()
    for method in ('GET','POST'):
        c=http.client.HTTPConnection('127.0.0.1',18645,timeout=5)
        try:
            hdr={'Host':'bgp.geniusapps.store','X-Genius-Proxy':token}
            body=None
            if method=='POST':
                hdr.update({'Origin':'https://bgp.geniusapps.store','Content-Type':'application/x-www-form-urlencoded'})
                body='csrf=invalid&action=add&ip=10.253.246.2&confirm=yes'
            c.request(method,'/ddos-protection',body,headers=hdr)
            r=c.getresponse();r.read(1024*1024)
            need((method=='GET' and r.status==303 and r.getheader('Location')=='/login') or (method=='POST' and r.status==403),'HTTP_AUTH')
        finally:c.close()

def status():
    from shutil import which
    def probe(*a):
        p=subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,text=True)
        return p.stdout.strip() if p.returncode==0 else ''
    os_release=Path('/etc/os-release').read_text()
    spec={k:v.strip('"') for k,v in (l.split('=',1) for l in os_release.splitlines() if '=' in l)}
    mem=next((int(l.split()[1]) for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:')),0)
    return {'distribution':spec.get('ID'),'version':spec.get('VERSION_ID'),'arch':os.uname().machine,'cpu_count':os.cpu_count(),'available_ram_kib':mem,'warp_cli_present':bool(which('warp-cli')),'warp_service':probe('systemctl','show','warp-svc.service','-p','ActiveState','--value'),'backend_netns':panel.show(panel.BACK,'NetworkNamespacePath'),'warp_registration_performed':False}

def install():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(panel.show(panel.BACK,'ActiveState')=='active' and str(panel.PANEL) in panel.show(panel.BACK,'ExecStart'),'BACKEND')
    panel.safe_dir(panel.BASE)
    for p in (MODULE,ROOT,BACKUP,UNITS/UNIT,UNITS/TIMER):need(not os.path.lexists(p),'EXISTING_DEPLOYMENT_REVIEW')
    for n in (UNIT,TIMER):need(panel.show(n,'LoadState')=='not-found','UNIT_COLLISION')
    raw,meta=panel.reg(panel.PANEL)
    updated=patch(raw.decode()).encode()
    candidate=(HERE/MODULE.name).read_bytes()
    compile(candidate,str(MODULE),'exec')
    previous.verify_http()
    print('R81_DDOS_WARP_PREFLIGHT='+json.dumps(status(),sort_keys=True),flush=True)
    BACKUP.mkdir(mode=0o700)
    panel.atomic(BACKUP/'admin_panel.py',raw,0o600)
    panel.atomic(BACKUP/'manifest.json',json.dumps({'sha256':hashlib.sha256(raw).hexdigest(),'mode':stat.S_IMODE(meta.st_mode),'uid':meta.st_uid,'gid':meta.st_gid}).encode(),0o600)
    created=[];changed=False;restarted=False
    try:
        for p,data in ((MODULE,candidate),(UNITS/UNIT,SERVICE),(UNITS/TIMER,TIMER_BODY)):
            need(not os.path.lexists(p),'PATH_COLLISION')
            panel.atomic(p,data);created.append(p)
        panel.cmd('systemctl','daemon-reload')
        panel.cmd('systemctl','start',UNIT,timeout=100)
        data=json.loads(panel.reg(REPORT)[0])
        need(data['schema']==1 and data['activation']=='NOT_ACTIVE' and data['route_writes']==0 and 0<=time.time()-data['updated']<=120,'CATALOG_READBACK')
        print('R81_DDOS_DISCOVERY='+json.dumps({'total':len(data['rows']),'sources':data['sources'],'activation':data['activation']},sort_keys=True),flush=True)
        need(panel.reg(panel.PANEL)[0]==raw,'PANEL_DRIFT')
        panel.atomic(panel.PANEL,updated,stat.S_IMODE(meta.st_mode),meta.st_uid,meta.st_gid);changed=True
        # Temporary SQLite database, not actual admin/session/router records.
        program="""import sys,tempfile
sys.path.insert(0,'/opt/genius-auto-vpn-r5-admin')
import admin_panel as a,ddos_protection81 as d,r73_ui
with tempfile.TemporaryDirectory() as tmp:
    s=a.Store(tmp+'/test.sqlite3');live=r73_ui.load();r=d.read_report();assert r
    h=a.layout('DDoS Protection',d.page(s,('test','test',1),live,r),('test','test',1))
    assert b'/ddos-protection' in h and b'Not active' in h and b'Automatic discovery catalog' in h
    print('R81_DDOS_RENDER=PASS')
"""
        print(panel.cmd('runuser','-u','geniusautovpn5','--',sys.executable,'-B','-c',program).decode().strip(),flush=True)
        restarted=True;panel.cmd('systemctl','restart',panel.BACK)
        deadline=time.monotonic()+20
        while True:
            try:check_auth();break
            except Exception:
                if time.monotonic()>deadline:raise
                time.sleep(.5)
        panel.cmd('systemctl','enable','--now',TIMER)
        need(panel.show(TIMER,'ActiveState')=='active' and panel.show(panel.BACK,'ActiveState')=='active','SERVICE_READBACK')
        print('R81_DDOS_PANEL_AUTH=PASS\nR81_DDOS_AUTOMATIC_CATALOG_TIMER=ACTIVE\nROUTER_WRITES=0; VPN_SERVICE_RESTARTS=0; FIREWALL_WRITES=0; WARP_ACTIVATION=NO\nRESULT=R81_DDOS_PREPARATION_PANEL_PASS',flush=True)
    except BaseException:
        if changed:
            panel.atomic(panel.PANEL,raw,stat.S_IMODE(meta.st_mode),meta.st_uid,meta.st_gid)
        if restarted:panel.cmd('systemctl','restart',panel.BACK)
        try:panel.cmd('systemctl','disable','--now',TIMER)
        except Exception:pass
        try:panel.cmd('systemctl','stop',UNIT)
        except Exception:pass
        for p in reversed(created):p.unlink(missing_ok=True)
        if REPORT.exists():REPORT.unlink()
        try:ROOT.rmdir()
        except OSError:pass
        panel.cmd('systemctl','daemon-reload');raise

if __name__=='__main__':
    try:
        need(sys.argv[1:]==['--apply'],'MODE')
        install()
    except Exception as ex:
        msg=str(ex)
        print('RESULT=R81_DDOS_PREPARATION_REVIEW_'+(msg if re.fullmatch('[A-Z0-9_]{1,100}',msg) else type(ex).__name__),flush=True)
        sys.exit(1)
