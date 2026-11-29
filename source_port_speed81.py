#!/usr/bin/env python3
"""R81.25L upgrade of the accepted K port monitor; routing remains untouched."""
import argparse,hashlib,http.client,json,os,re,stat,sys,time
from pathlib import Path
import source_port_monitor81 as k
import render_payload
BACKUP=Path('/root/GENIUS_R8125L_PORT_SPEED')
ASSET=k.BASE/'port_speed81.js'
BASELINES={
    k.UI:'841154033aa67fa4f7f77a9d1ee567f43dcb4248bcb738cc271a4444fa492bd2',
    k.SCRIPT:'a8585fcdb8b17e47c6b5cbcd5b7536085f02098a4c554a0206e352e943b67307',
}
def say(key,v):print('R81_25L_'+key+'='+json.dumps(v,sort_keys=True),flush=True)
def patch_panel(s):
    changes=[
        ("            if self.path=='/api/ports':","""            if self.path=='/api/ports-speed':
                return self.send(200,json.dumps(port_monitor_ui81.speed_snapshot(port_monitor_ui81.load()),separators=(',',':')).encode(),content_type='application/json; charset=utf-8')
            if self.path=='/assets/port_speed81.js':
                return self.send(200,Path(port_monitor_ui81.__file__).with_name('port_speed81.js').read_bytes(),content_type='application/javascript; charset=utf-8')
            if self.path=='/api/ports':"""),
        ("""                return self.send(200,layout(PAGES[self.path],b,s))
            if self.path=='/api/live':""","""                return self.send(200,layout(PAGES[self.path],b+'<script src="/assets/port_speed81.js" defer></script>',s))
            if self.path=='/api/live':""")]
    k.need('/api/ports-speed' not in s and 'port_speed81.js' not in s,'ALREADY_PATCHED')
    for old,new in changes:
        k.need(s.count(old)==1,'PANEL_ANCHOR_REVIEW')
        s=s.replace(old,new)
    k.need(s.index("if not s:return self.send(303,location='/login')")<s.index("if self.path=='/api/ports-speed':"),'AUTH_BOUNDARY')
    compile(s,str(k.PANEL),'exec')
    return s
def restore(path,b,st):
    k.atomic(path,b,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
def snapshot():
    raw,_=k.reg(k.REPORT,65536)
    return json.loads(raw)
def fresh(d):
    k.need(type(d.get('updated')) is int and 0<=time.time()-d['updated']<=4,'STALE')
    for x in d['versions'].values():
        k.need(type(x.get('counter_updated')) is int and 0<=time.time()-x['counter_updated']<=4,'STALE_COUNTER')
        k.need(all(type(x.get(p)) is int and x[p]>=0 for p in ('out_bps','back_bps')),'RATE_NOT_READY')
    return k.check_sample(d)
def wait_live():
    deadline=time.monotonic()+50
    first=None
    while time.monotonic()<deadline:
        try:
            d=snapshot();v=fresh(d)
            # Two successive distinct recent publications demonstrate live
            # one-second updates; do not mistake an old snapshot for success.
            if first is not None and 1<=d['updated']-first<=2:
                return {'versions':v,'sample_interval_seconds':d['updated']-first,'rates_available':True}
            if first is None or d['updated']>first+2:first=d['updated']
        except (OSError,ValueError,TypeError,KeyError,k.Review):first=None
        time.sleep(.2)
    raise k.Review('ONE_SECOND_READBACK')
def http_boundary():
    k.check_http()
    token=k.reg(k.TOKEN,4096)[0].decode().strip()
    for path in ('/api/ports-speed','/assets/port_speed81.js'):
        c=http.client.HTTPConnection('127.0.0.1',18645,timeout=4)
        try:
            c.request('GET',path,headers={'Host':'bgp.geniusapps.store','X-Genius-Proxy':token})
            r=c.getresponse();r.read(65536)
            k.need(r.status==303 and r.getheader('Location')=='/login','LIVE_AUTH_BOUNDARY')
        finally:c.close()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--apply',action='store_true',required=True);p.parse_args()
    k.need(os.geteuid()==0,'ROOT_REQUIRED')
    for path in (k.BASE,k.DIR,k.REPORT.parent):k.safe_dir(path)
    k.need(not os.path.lexists(BACKUP) and not os.path.lexists(ASSET),'EXISTING_UPGRADE_REVIEW')
    for unit,path in ((k.BACK,k.PANEL),(k.UNIT,k.SCRIPT)):
        k.need(k.show(unit,'ActiveState')=='active' and str(path) in k.show(unit,'ExecStart'),'UNIT_BINDING_REVIEW')
        pid=int(k.show(unit,'MainPID'))
        k.need(pid>1 and os.stat('/proc/self/ns/net').st_ino==os.stat(f'/proc/{pid}/ns/net').st_ino,'NAMESPACE_REVIEW')
    render_payload.check_payload(k.PAY)
    old={p:k.reg(p) for p in (k.PANEL,k.UI,k.SCRIPT)}
    for p,h in BASELINES.items():
        k.need(hashlib.sha256(old[p][0]).hexdigest()==h,'SOURCE_CODE_DRIFT')
    new={p:(k.PAY/p.relative_to('/')).read_bytes() for p in (k.UI,k.SCRIPT,ASSET)}
    new[k.PANEL]=patch_panel(old[k.PANEL][0].decode()).encode()
    for p in (k.UI,k.SCRIPT):compile(new[p],str(p),'exec')
    k.check_sample(snapshot());k.check_http()
    BACKUP.mkdir(mode=0o700)
    for p,(data,st) in old.items():k.atomic(BACKUP/p.name,data,0o600)
    changed=[];asset=False
    try:
        k.need(k.reg(k.SCRIPT)[0]==old[k.SCRIPT][0],'SOURCE_CHANGED')
        restore(k.SCRIPT,new[k.SCRIPT],old[k.SCRIPT][1]);changed.append(k.SCRIPT)
        k.cmd('systemctl','restart',k.UNIT)
        say('REALTIME_KERNEL_READBACK',wait_live())
        for p in (k.UI,k.PANEL):
            k.need(k.reg(p)[0]==old[p][0],'SOURCE_CHANGED')
            restore(p,new[p],old[p][1]);changed.append(p)
        k.need(not os.path.lexists(ASSET),'ASSET_COLLISION')
        k.atomic(ASSET,new[ASSET]);asset=True
        program="import sys;sys.path.insert(0,'/opt/genius-auto-vpn-r5-admin');import port_monitor_ui81 as u,admin_panel as a;d=u.load();assert d['enabled'] is True;h=a.layout('Port Monitoring',u.page(d),('test','test',0));assert b'1-second sampling' in h and b'port-speed-live' in h;assert u.speed_snapshot(d)['live'] is True"
        k.cmd('runuser','-u','geniusautovpn5','--',sys.executable,'-B','-c',program)
        k.cmd('systemctl','restart',k.BACK)
        deadline=time.monotonic()+15
        while True:
            try:http_boundary();break
            except (OSError,k.Review,http.client.HTTPException):
                if time.monotonic()>deadline:raise
                time.sleep(.5)
        say('FINAL_LIVE_READBACK',wait_live())
        k.need(all(k.show(unit,'ActiveState')=='active' for unit in (k.UNIT,k.BACK)),'SERVICE_READBACK')
        say('PANEL_AUTH_BOUNDARY','PASS');say('BACKUP',str(BACKUP))
        print('ROUTER_CONFIGURATION_WRITES=0\nPRODUCTION_FIREWALL_WRITES=0\nVPN_ROUTING_SERVICE_RESTARTS=0\nRESULT=R81_25L_REALTIME_PORT_SPEED_PASS')
    except BaseException:
        for p in reversed(changed):restore(p,*old[p])
        if asset:ASSET.unlink(missing_ok=True)
        for unit,p in ((k.UNIT,k.SCRIPT),(k.BACK,k.PANEL)):
            if p in changed:
                try:k.cmd('systemctl','restart',unit)
                except Exception:pass
        say('ROLLBACK','ATTEMPTED')
        raise
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        code=str(e) if isinstance(e,k.Review) and re.fullmatch('[A-Z0-9_]+',str(e)) else type(e).__name__
        print('RESULT=R81_25L_REVIEW_'+code,flush=True);sys.exit(1)
