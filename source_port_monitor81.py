#!/usr/bin/env python3
"""Install only the read-only Port Monitoring page and its local sampler."""
import argparse, grp, http.client, json, os, re, shutil, stat, subprocess, sys, tempfile, time
from pathlib import Path

HERE=Path(__file__).resolve().parent
PAY=HERE/'payload'
BASE=Path('/opt/genius-auto-vpn-r5-admin')
PANEL=BASE/'admin_panel.py'
UI=BASE/'port_monitor_ui81.py'
DIR=Path('/opt/genius-r81-port-monitor')
SCRIPT=DIR/'port_monitor81.py'
UNIT='genius-r81-port-monitor.service'
UNIT_PATH=Path('/etc/systemd/system')/UNIT
BACK='genius-auto-vpn-r5-backend.service'
REPORT=Path('/var/lib/genius-r73-telemetry/ports81.json')
BACKUP=Path('/root/GENIUS_R8125K_PORT_MONITOR')
TOKEN=Path('/etc/genius-auto-vpn-r5-admin/proxy-token')
class Review(RuntimeError):pass
def need(ok,why):
    if not ok:raise Review(why)
def say(k,v):print('R81_25K_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def cmd(*a,timeout=35):
    p=subprocess.run(a,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    need(p.returncode==0,'COMMAND_'+Path(a[0]).name.upper())
    return p.stdout
def show(unit,key):return cmd('systemctl','show',unit,'-p',key,'--value').decode().strip()
def reg(path,maxsize=2*1024*1024):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and s.st_size<=maxsize,'UNSAFE_FILE')
        return f.read(maxsize+1),s
def safe_dir(p):
    s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'UNSAFE_DIRECTORY')
def atomic(path,data,bits=0o644,uid=0,gid=0):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.r8125k-')
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),bits);os.fchown(f.fileno(),uid,gid);f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)
def patch_panel(s):
    changes=[
        ('import r79_ui\n','import r79_ui\nimport port_monitor_ui81\n'),
        ("'/routing-history':'Routing History','/monitor':'Live Monitoring'","'/routing-history':'Routing History','/port-monitoring':'Port Monitoring','/monitor':'Live Monitoring'"),
        (" '/monitor':'<path",''' '/port-monitoring':'<rect x="3" y="4" width="18" height="16" rx="3"/><path d="M7 8h10M7 12h4m3 0h3M7 16h10"/>',
 '/monitor':'<path'''),
        ("('/routing','/intelligence','/routing-history','/monitor','/health')","('/routing','/intelligence','/routing-history','/port-monitoring','/monitor','/health')"),
        ("            if self.path=='/api/live':",'''            if self.path=='/api/ports':
                return self.send(200,port_monitor_ui81.page(port_monitor_ui81.load()).encode())
            if self.path=='/port-monitoring':
                b=r73_ui.live_note()+'<div id="live-policy" data-endpoint="/api/ports">'+port_monitor_ui81.page(port_monitor_ui81.load())+'</div>'
                return self.send(200,layout(PAGES[self.path],b,s))
            if self.path=='/api/live':''')]
    need('port_monitor_ui81' not in s and '/port-monitoring' not in s,'ALREADY_PATCHED')
    for old,new in changes:
        need(s.count(old)==1,'PANEL_ANCHOR_REVIEW')
        s=s.replace(old,new)
    # Routes must remain after the existing authenticated session guard.
    need(s.index("if not s:return self.send(303,location='/login')")<s.index("if self.path=='/api/ports':"),'AUTH_BOUNDARY')
    compile(s,str(PANEL),'exec')
    return s
def check_http():
    token=reg(TOKEN,4096)[0].decode().strip()
    for path,status in (('/login',200),('/port-monitoring',303),('/api/ports',303)):
        c=http.client.HTTPConnection('127.0.0.1',18645,timeout=4)
        try:
            c.request('GET',path,headers={'Host':'bgp.geniusapps.store','X-Genius-Proxy':token})
            r=c.getresponse();body=r.read(1024*1024)
            need(r.status==status and (status!=303 or r.getheader('Location')=='/login') and (status!=200 or b'password' in body.lower()),'BACKEND_HTTP_BOUNDARY')
        finally:c.close()
def check_sample(d):
    need(d.get('enabled') is True and len(d.get('ports',[]))==71 and set(d.get('versions',{}))=={'6','7'},'PORT_POLICY_NOT_READY')
    result={}
    for v,x in d['versions'].items():
        need(type(x.get('ready')) is int and isinstance(x.get('flows'),dict) and isinstance(x.get('counters'),dict),'PORT_READBACK_V'+v)
        result[v]={'ready':x['ready'],'tracked_connections':sum(sum(row.values()) for row in x['flows'].values()),'counters_present':True}
    return result
def preflight():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    for p in (BASE,REPORT.parent):safe_dir(p)
    for p in (UI,DIR,UNIT_PATH,BACKUP,REPORT):need(not os.path.lexists(p),'EXISTING_PORT_MONITOR_REVIEW')
    need(show(UNIT,'LoadState')=='not-found','UNIT_COLLISION')
    need(all(shutil.which(x) for x in ('conntrack','nft','runuser')),'TOOLS_REQUIRED')
    need(str(PANEL) in show(BACK,'ExecStart') and show(BACK,'ActiveState')=='active','BACKEND_BINDING')
    # Source is the current host or one exact known namespace; never sample
    # a foreign namespace or restart a foreign project.
    ns=show(BACK,'NetworkNamespacePath')
    need(ns in ('','/run/netns/genius-r81'),'NETWORK_NAMESPACE_REVIEW')
    need(show('genius-r73-telemetry.service','NetworkNamespacePath')==ns,'TELEMETRY_NAMESPACE_REVIEW')
    pid=int(show(BACK,'MainPID'))
    need(pid>1 and os.stat('/proc/self/ns/net').st_ino==os.stat(f'/proc/{pid}/ns/net').st_ino,'RUN_IN_PANEL_NAMESPACE')
    old,meta=reg(PANEL)
    updated=patch_panel(old.decode()).encode()
    import render_payload
    render_payload.check_payload(PAY)
    files={UI:(PAY/UI.relative_to('/')).read_bytes(),SCRIPT:(PAY/SCRIPT.relative_to('/')).read_bytes(),UNIT_PATH:(PAY/UNIT_PATH.relative_to('/')).read_bytes()}
    if ns:files[UNIT_PATH]+=b'\n[Service]\nNetworkNamespacePath=/run/netns/genius-r81\n'
    compile(files[UI],str(UI),'exec');compile(files[SCRIPT],str(SCRIPT),'exec')
    # Test the exact sampling code on the real kernel before writing anything.
    candidate=PAY/SCRIPT.relative_to('/')
    sample=json.loads(cmd(sys.executable,'-B',str(candidate),'--sample',timeout=30))
    say('PREFLIGHT',check_sample(sample));check_http()
    return old,meta,updated,files
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--apply',action='store_true',required=True);p.parse_args()
    old,meta,updated,files=preflight()
    BACKUP.mkdir(mode=0o700)
    atomic(BACKUP/'admin_panel.py',old,0o600)
    created=[];changed=False;started=False
    try:
        DIR.mkdir(mode=0o755)
        for path,data in files.items():
            need(not os.path.lexists(path),'INSTALL_PATH_COLLISION')
            atomic(path,data);created.append(path)
        cmd('systemctl','daemon-reload')
        cmd('systemctl','enable','--now',UNIT);started=True
        # Await a complete actual sample through the new constrained unit.
        deadline=time.monotonic()+45
        while True:
            try:
                raw,st=reg(REPORT,65536);d=json.loads(raw)
                need(0<=time.time()-d['updated']<=40,'REPORT_STALE')
                report=check_sample(d);break
            except (OSError,ValueError,Review,KeyError):
                if time.monotonic()>deadline:raise Review('SAMPLER_READBACK')
                time.sleep(1)
        say('SAMPLER_READBACK',report)
        need(reg(PANEL)[0]==old,'PANEL_CHANGED_SINCE_PREFLIGHT')
        atomic(PANEL,updated,stat.S_IMODE(meta.st_mode),meta.st_uid,meta.st_gid);changed=True
        # No real admin session or DB mutations: render under the service uid.
        program="import sys;sys.path.insert(0,'/opt/genius-auto-vpn-r5-admin');import port_monitor_ui81 as m,admin_panel as a;d=m.load();assert d['enabled'] is True;h=a.layout('Port Monitoring',m.page(d),('test','test',0));assert b'/port-monitoring' in h and b'63339' in h and b'71' in h"
        cmd('runuser','-u','geniusautovpn5','--',sys.executable,'-B','-c',program)
        cmd('systemctl','restart',BACK)
        deadline=time.monotonic()+15
        while True:
            try:check_http();break
            except (OSError,Review,http.client.HTTPException):
                if time.monotonic()>deadline:raise
                time.sleep(.5)
        need(show(BACK,'ActiveState')=='active' and show(UNIT,'ActiveState')=='active','SERVICE_READBACK')
        say('PANEL_AUTH_BOUNDARY','PASS')
        say('BACKUP',str(BACKUP))
        print('ROUTER_CONFIGURATION_WRITES=0\nPRODUCTION_FIREWALL_WRITES=0\nVPN_ROUTING_SERVICE_RESTARTS=0\nRESULT=R81_25K_PORT_MONITOR_PANEL_PASS')
    except BaseException:
        if changed:
            atomic(PANEL,old,stat.S_IMODE(meta.st_mode),meta.st_uid,meta.st_gid)
            try:cmd('systemctl','restart',BACK)
            except Exception:pass
        if started or UNIT_PATH in created:
            try:cmd('systemctl','disable','--now',UNIT)
            except Exception:pass
        for path in reversed(created):path.unlink(missing_ok=True)
        try:DIR.rmdir()
        except OSError:pass
        REPORT.unlink(missing_ok=True)
        try:cmd('systemctl','daemon-reload')
        except Exception:pass
        say('ROLLBACK','ATTEMPTED');raise

if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        code=str(e) if isinstance(e,Review) and re.fullmatch('[A-Z0-9_]+',str(e)) else type(e).__name__
        print('RESULT=R81_25K_REVIEW_'+code,flush=True)
        sys.exit(1)
