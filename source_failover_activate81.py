#!/usr/bin/env python3
"""Opt-in R81 strict heartbeat failover production controller integration.

Installs exact-anchor patches plus immutable runtime modules, preserves
existing VPN and unrelated services, and waits for the actual normal router
workers to reconcile. Each eligible router stages the new rules disabled,
proves local VPN-UP with its own heartbeat receiver temporarily muted,
then enables guards before fallback. No forced tunnel outage.
"""
import argparse,hashlib,json,os,re,stat,sys,time
from pathlib import Path
import source_port_activate81 as old
HERE=Path(__file__).resolve().parent
FAST=Path('/opt/genius-fast77')
V7=Path('/opt/genius-auto-vpn-r55')
V6=Path('/opt/genius-l2tp-r70')
BACK=Path('/root/GENIUS_R81_STRICT_FAILOVER')
MARK=FAST/'failover-enabled'
MODULES=('failover_lease_guard81.py','failover_production_plan81.py','failover_strict81.py','failover_runtime81.py')
def need(x,msg):
    if not x:raise ValueError(msg)
def edit(s,a,b):
    need(s.count(a)==1,'FAILOVER_PATCH_ANCHOR')
    return s.replace(a,b,1)
def patch7(s):
    s=edit(s,'import port_runtime81 as port\n','import port_runtime81 as port\nimport failover_runtime81 as fo\nfrom port_config81 import current_ports as _fo_ports\n')
    a="        r=resources(bid,ip,());self.tag,self.slot=r['tag'],r['list']"
    s=edit(s,a,a+'''
        self._fo=None
        self._fo_read=self.read
        def projected(keys):
            z=self._fo_read(keys)
            return {k:self._fo.project(k,rows) for k,rows in z.items()} if self._fo else z
        self.read=projected''')
    a="        self.port_engine().resolve()\n        if not port_enabled:self.withdraw_ports()"
    s=edit(s,a,'''        self._fo=fo.Runtime(self.j,self.save,self.call,self.guard)
        self._fo.verify()
        self.port_engine().resolve()
        if not (port_enabled and desired and fo.enabled()):
            self._fo.withdraw()
        else:
            self._fo.before_prefix(desired)
        if not port_enabled:self.withdraw_ports()''')
    a="                self.port_engine().sync(7,draft)"
    s=edit(s,a,'''                if fo.enabled():self._fo.before_ports(7,self.bid+':'+self.gen,self.ip,self.routes(),draft)
'''+a)
    a="        return result\n\n    def retire(self,p,server):"
    s=edit(s,a,'''        if port_enabled and desired and result.get('port_ready') and fo.enabled():
            try:
                self._fo.sync(7,self.bid+':'+self.gen,self.ip,desired,_fo_ports())
                self._fo.report('ACTIVE')
            except Exception as exc:
                reason=str(exc)
                self._fo.report('REVIEW',reason if re.fullmatch('[A-Z0-9_]{1,100}',reason) else type(exc).__name__)
        return result

    def retire(self,p,server):''')
    a="or port.permit(j,w)),'NONJOURNALED_PRODUCTION_WRITE')"
    s=edit(s,a,"or port.permit(j,w) or fo.permit(j,w) or fo.is_read(j,w)),'NONJOURNALED_PRODUCTION_WRITE')")
    return s
def patch_transport(s):
    a='''        def call(w):
            permit(w,gen)
            return exchange(s,w,time.monotonic()+15)
        yield peer,server,read,call,lists,connections,gen'''
    return edit(s,a,'''        def call(w):
            permit(w,gen)
            if w and w[0].endswith('/print'):
                import failover_runtime81 as fo
                return fo.wide_exchange(s,w,time.monotonic()+30,api)
            return exchange(s,w,time.monotonic()+15)
        yield peer,server,read,call,lists,connections,gen''')
def patch6(s):
    s=edit(s,'import port_runtime81 as port\n','import port_runtime81 as port\nimport failover_runtime81 as fo\nfrom port_config81 import current_ports as _fo_ports\n')
    a='    def __init__(self,r,c,path,guard):self.r=r;self.c=c;self.path=path;self.guard=guard'
    s=edit(s,a,'''    def __init__(self,r,c,path,guard):
        self.r=r;self.c=c;self.path=path;self.guard=guard;self._fo=None
        self._fo_raw=c.read
        def projected(path,fields=None,q=()):
            k={'/ip/firewall/filter/':'FILTER','/ip/firewall/mangle/':'MANGLE'}.get(path)
            if not self._fo or not self._fo.p or k is None:return self._fo_raw(path,fields,q)
            extra=bool(fields and '.id' not in fields.split(','))
            rows=self._fo_raw(path,fields+',.id' if extra else fields,q)
            rows=self._fo.project(k,rows)
            return [{a:b for a,b in x.items() if a!='.id'} for x in rows] if extra else rows
        c.read=projected
    def _fo_call(self,w):
        self.guard()
        need(fo.is_read(self.j,w) or fo.permit(self.j,w),'FAILOVER_NONJOURNALED_WRITE')
        return bounded(self.c.s,w)''')
    a="        if self.j['pending']:self.recover_pending()"
    s=edit(s,a,'''        self._fo=fo.Runtime(self.j,self.save,self._fo_call,self.guard)
        self._fo.verify()
'''+a)
    a='        if not port_enabled:engine.withdraw()'
    s=edit(s,a,'''        if not (port_enabled and targets and fo.enabled()):self._fo.withdraw()
        else:self._fo.before_prefix(targets)
'''+a)
    a='                self.port_ready=engine.sync(6,draft)'
    s=edit(s,a,'''                identity=hashlib.sha256(json.dumps(self.j['binding'],sort_keys=True).encode()).hexdigest()
                if fo.enabled():self._fo.before_ports(6,identity,f.peer(self.r['slot']),targets,draft)
'''+a)
    a='        return len(rr)'
    s=edit(s,a,'''        if port_enabled and targets and self.port_ready and fo.enabled():
            try:
                identity=hashlib.sha256(json.dumps(self.j['binding'],sort_keys=True).encode()).hexdigest()
                self._fo.sync(6,identity,f.peer(self.r['slot']),targets,_fo_ports())
                self._fo.report('ACTIVE')
            except Exception as exc:
                reason=str(exc)
                self._fo.report('REVIEW',reason if re.fullmatch('[A-Z0-9_]{1,100}',reason) else type(exc).__name__)
'''+a)
    return s
PATCHES={V7/'production_router.py':patch7,V7/'fleet_transport.py':patch_transport,V6/'route71.py':patch6}
def emit(k,d):print('R81_STRICT_'+k+'='+json.dumps(d,sort_keys=True),flush=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def status():
    paths={7:sorted(old.DIRS[7].glob('*/r49-stage.json')),6:sorted(old.DIRS[6].glob('route71-*.json'))}
    result={}
    for v,items in paths.items():
        rs=[]
        for p in items:
            j=old.getjson(p,root=False);port=j.get('port81') or {}
            if port.get('phase')!='ACTIVE' and not j.get('failover81'):continue
            r=j.get('failover81_report') or {};f=j.get('failover81') or {}
            rs.append({'version':v,'peer':j.get('ip') if v==7 else '10.253.247.'+str(j['binding'][0]),
              'status':r.get('status','PENDING'),'reason':r.get('reason',''),
              'phase':f.get('phase','NONE'),'pending':bool(f.get('pending')),
              'local_heartbeat_absence':f.get('local_heartbeat_absence','PENDING'),
              'updated':r.get('updated',0),'resources':sum(bool(a.get('id')) for a in f.get('items',[]))})
        result[v]=rs
    return result
def apply():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(old.active('genius-r81-health.service'),'HEARTBEAT_SERVICE_NOT_ACTIVE')
    need(old.active(old.V7) and old.active(old.TIMER),'ROUTING_SERVICE_NOT_ACTIVE')
    before=old.status()
    need(all(d.get('status')=='SYNCED' and d.get('port_policy_enabled') and d.get('port_review')==0 for d in before.values()),'ORIGINAL_ROUTING_NOT_SYNCED')
    # Detect exact uninterrupted prior deployment. Never overwrite unknown
    # files, or roll back controller code after live rules have been created.
    need(not BACK.exists() and not MARK.exists(),'FAILOVER_INSTALL_ALREADY_STARTED_USE_STATUS')
    originals={};new={}
    for path,patch in PATCHES.items():
        b,st=old.read(path);c=patch(b.decode()).encode();compile(c,str(path),'exec')
        originals[path]=(b,st);new[path]=c
    for name in MODULES:
        path=FAST/name;need(not path.exists(),'FAILOVER_MODULE_COLLISION')
        b=(HERE/name).read_bytes();compile(b,str(path),'exec');new[path]=b
    BACK.mkdir(mode=0o700)
    meta={}
    for path,(b,st) in originals.items():
        name=str(path).strip('/').replace('/','__')
        old.atomic(BACK/name,b)
        meta[str(path)]={'backup':name,'sha256':sha(b),'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid}
    old.atomic(BACK/'manifest.json',json.dumps(meta,sort_keys=True).encode())
    emit('CODE_BACKUP',str(BACK))
    changed=[]
    try:
        for path in [*(FAST/n for n in MODULES),V7/'fleet_transport.py',V7/'production_router.py',V6/'route71.py']:
            if path in originals:
                b,st=originals[path];need(old.read(path)[0]==b,'SOURCE_CHANGED_DURING_INSTALL')
                old.atomic(path,new[path],stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
            else:old.atomic(path,new[path],0o644)
            changed.append(path)
            need(old.read(path)[0]==new[path],'FILE_READBACK')
        # Check the exact opt-in location is accessible under the existing
        # unprivileged worker UID; never loosen /etc/genius-r81 permissions.
        old.cmd('runuser','-u','geniusautovpn5','--',sys.executable,'-B','-c',
                "import sys;sys.path.insert(0,'/opt/genius-fast77');import failover_runtime81")
        old.atomic(MARK,b'R81_STRICT_FAILOVER_V1\n',0o644)
    except BaseException:
        if not MARK.exists():
            for path in reversed(changed):
                if path in originals:
                    b,st=originals[path];old.atomic(path,b,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
                else:path.unlink(missing_ok=True)
            emit('CODE_ROLLBACK','PASS_BEFORE_ACTIVATION')
        raise
    # Existing fresh worker processes load the new modules on their next
    # scheduled cycle; do not interrupt WireGuard, PPP, FastTrack or panel.
    start=int(time.time());deadline=time.monotonic()+950;last=None
    while time.monotonic()<deadline:
        d=status();flat=[r for rs in d.values() for r in rs]
        summary={str(v):{'active':sum(r['status']=='ACTIVE' and r['phase']=='ACTIVE' and not r['pending'] for r in rs),
          'review':sum(r['status']=='REVIEW' for r in rs),'waiting':sum(r['updated']<start for r in rs),'total':len(rs)} for v,rs in d.items()}
        if summary!=last:emit('PROGRESS',summary);last=summary
        expected=sum(x.get('ready',0) for x in before.values())
        if len(flat)>=expected and all(r['updated']>=start for r in flat):
            emit('ROUTERS',flat);emit('ORIGINAL_ROUTING',old.safe_summary(old.status()))
            active=sum(r['status']=='ACTIVE' and r['phase']=='ACTIVE' and not r['pending'] and r['local_heartbeat_absence']=='PASS' for r in flat)
            emit('ACTIVE_COUNT',active)
            print('RESULT=R81_STRICT_FAILOVER_'+('FLEET_ACTIVE_READBACK_PASS' if active==len(flat)==expected else 'PARTIAL_REVIEW'),flush=True)
            return
        time.sleep(5)
    emit('ROUTERS',[r for rs in status().values() for r in rs])
    print('RESULT=R81_STRICT_FAILOVER_CONVERGENCE_PENDING',flush=True)
def main():
    a=argparse.ArgumentParser();a.add_argument('--apply',action='store_true');a.add_argument('--status',action='store_true')
    x=a.parse_args();need(x.apply!=x.status,'MODE')
    if x.apply:apply()
    else:emit('ROUTERS',status())
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except Exception as e:
        z=str(e);emit('REVIEW',z if re.fullmatch('[A-Z0-9_]{1,100}',z) else type(e).__name__)
        print('RESULT=R81_STRICT_FAILOVER_REVIEW',flush=True);sys.exit(1)
