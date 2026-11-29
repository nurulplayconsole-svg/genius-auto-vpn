#!/usr/bin/env python3
"""Install the permanent, source-bound R81 reverse tunnel heartbeat service.

This is the production VPS health-signal component, not the router routing
overlay. It sends the identical previously qualified marked ICMP payload
only after an independent positive ordinary echo round trip, to verified
managed WireGuard/PPP peers. No router API, credentials writes, nft changes,
customer routes, or service restarts outside this new service.
"""
import concurrent.futures,hashlib,json,os,re,stat,subprocess,sys,tempfile,time
from pathlib import Path
import source_failover_probe81 as topology

BASE=Path('/opt/genius-r81-health')
RUN=Path('/run/genius-r81-health')
UNIT='genius-r81-health.service'
UNITPATH=Path('/etc/systemd/system')/UNIT
MARKER='G81HEALTHPROBE'
PERIOD=3.0
STATUS=RUN/'status.json'
MAX_PEERS=300
MAX_WORKERS=64
UNIT_TEXT='''[Unit]
Description=GENIUS R81 verified VPN reverse heartbeat
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 -B /opt/genius-r81-health/source_failover_health_service81.py --worker
User=root
Group=root
UMask=0077
RuntimeDirectory=genius-r81-health
RuntimeDirectoryMode=0700
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
Restart=always
RestartSec=2s
TimeoutStopSec=8s

[Install]
WantedBy=multi-user.target
'''

def need(ok,reason):
    if not ok:raise ValueError(reason)

def label(e):
    s=str(e)
    return s if re.fullmatch('[A-Z][A-Z0-9_]{0,100}',s) else type(e).__name__

def emit(k,v):
    print('R81_HEALTH_SERVICE_'+k+'='+json.dumps(v,sort_keys=True),flush=True)

def cmd(*a,timeout=20,check=True):
    p=subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if check:need(p.returncode==0,'COMMAND_'+Path(a[0]).name.upper().replace('-','_'))
    return p

def atomic(p,b,mode=0o600):
    p=Path(p)
    fd,n=tempfile.mkstemp(prefix='.r81-health-',dir=p.parent)
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
        os.replace(n,p)
        d=os.open(p.parent,os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(n):os.unlink(n)

def checked_read(p,limit=1024*1024):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as h:
        st=os.fstat(h.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=limit,'UNTRUSTED_HEALTH_FILE')
        return h.read()

def marked_ping(peer,dev,source,size):
    need(size in (56,112),'PROBE_SIZE')
    args=['ping','-4','-n','-I',dev,'-I',source,'-c','2','-i','0.25','-W','1','-s',str(size)]
    if size==112:args+=['-p',MARKER.encode().hex()]
    p=cmd(*args,peer,timeout=5,check=False)
    m=re.search(r'2 packets transmitted, ([0-2]) received',p.stdout)
    return int(m.group(1)) if m else None

def validate_roster(rows):
    need(len(rows)<=MAX_PEERS,'ROSTER_LIMIT')
    keys=set()
    for v,name,peer,dev,age in rows:
        need(v in (6,7) and isinstance(name,str) and name and isinstance(peer,str),'PEER_ROW')
        need((v,peer) not in keys,'DUPLICATE_PEER')
        keys.add((v,peer))
        if dev:topology.valid_peer(v,peer,dev)

def probe(row,ping=marked_ping,route=topology.route_ok):
    v,name,peer,dev,age=row
    out={'version':v,'name':name,'connected':bool(dev),'confirmed':False,'initial_replies':0,'confirmation_replies':0}
    try:
        if not dev:return dict(out,reason='TUNNEL_OFFLINE')
        source=topology.valid_peer(v,peer,dev)
        if not route(v,peer,dev):return dict(out,reason='TUNNEL_ROUTE_DRIFT')
        first=ping(peer,dev,source,56)
        out['initial_replies']=first or 0
        if first!=2:return dict(out,reason='ORDINARY_PROBE_FAILED')
        if not route(v,peer,dev):return dict(out,reason='TUNNEL_ROUTE_DRIFT')
        second=ping(peer,dev,source,112)
        out['confirmation_replies']=second or 0
        if second!=2 or not route(v,peer,dev):return dict(out,reason='MARKED_PROBE_FAILED')
        return dict(out,confirmed=True,reason='')
    except Exception as e:return dict(out,reason=label(e))

def cycle():
    # A failing roster source must never stop the other protocol's health.
    errors=[];rows=[]
    for v,read in ((7,topology.v7),(6,topology.v6)):
        try:
            got=read()
            validate_roster(got)
            need(all(row[0]==v for row in got),'ROSTER_VERSION')
            rows.extend(got)
        except Exception as e:errors.append({'version':v,'reason':label(e)})
    validate_roster(rows)
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        results=list(pool.map(probe,rows))
    return results,errors

def worker():
    need(os.geteuid()==0 and RUN.is_dir(),'WORKER_ROOT')
    t=0;previous=None;consecutive=0
    while True:
        start=time.monotonic()
        try:
            rows,errors=cycle()
            count={str(v):{'enrolled':sum(r['version']==v for r in rows),'connected':sum(r['version']==v and r['connected'] for r in rows),'confirmed':sum(r['version']==v and r['confirmed'] for r in rows)} for v in (6,7)}
            healthy=not errors and bool(rows) and all(r['confirmed'] for r in rows if r['connected'])
            roster=tuple(sorted((r['version'],r['name']) for r in rows if r['connected']))
            consecutive=consecutive+1 if healthy and roster==previous else int(healthy)
            previous=roster
            elapsed=round(time.monotonic()-start,3)
            t+=1
            status={'schema':1,'updated':int(time.time()),'cycle':t,'consecutive_confirmed':consecutive,'target_period_seconds':PERIOD,'cycle_seconds':elapsed,
                    'over_budget':elapsed>=9,'versions':count,'errors':errors,'peers':rows}
            atomic(STATUS,(json.dumps(status,sort_keys=True)+'\n').encode())
            if t==1 or t%20==0 or errors:emit('CYCLE',{'cycle':t,'versions':count,'errors':errors,'cycle_seconds':elapsed})
        except Exception as e:
            consecutive=0;previous=None
            atomic(STATUS,(json.dumps({'schema':1,'updated':int(time.time()),'cycle':t,'consecutive_confirmed':0,'errors':[{'reason':label(e)}]})+'\n').encode())
            emit('CYCLE_REVIEW',label(e))
        time.sleep(max(.05,PERIOD-(time.monotonic()-start)))

def ready_status(timeout=75):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            d=json.loads(checked_read(STATUS))
            versions=d.get('versions',{})
            if (time.time()-d.get('updated',0)<12 and d.get('consecutive_confirmed',0)>=3 and
                not d.get('errors') and not d.get('over_budget') and set(versions)=={'6','7'} and
                all(v['confirmed']==v['connected'] for v in versions.values()) and sum(v['confirmed'] for v in versions.values())>0):
                return d
        except (OSError,ValueError,KeyError,TypeError):pass
        time.sleep(1)
    try:d=json.loads(checked_read(STATUS))
    except (OSError,ValueError):d={}
    emit('READBACK_REVIEW',{k:d[k] for k in ('cycle','versions','errors','cycle_seconds','over_budget','consecutive_confirmed') if k in d})
    raise ValueError('CONTINUOUS_HEARTBEAT_NOT_PROVEN')

def install():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    here=Path(__file__).resolve().parent
    files={BASE/'source_failover_health_service81.py':(here/'source_failover_health_service81.py').read_bytes(),
           BASE/'source_failover_probe81.py':(here/'source_failover_probe81.py').read_bytes(),
           UNITPATH:UNIT_TEXT.encode()}
    for p,b in files.items():
        if p.suffix=='.py':compile(b,str(p),'exec')
    # No blind overwrite of a pre-existing service or files.
    if BASE.exists():
        st=BASE.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'HEALTH_DIRECTORY_CONFLICT')
    for p,b in files.items():
        if os.path.lexists(p):need(checked_read(p)==b,'HEALTH_FILE_CONFLICT')
    need(not any(os.path.lexists(Path(k)/UNIT) for k in ('/usr/lib/systemd/system','/lib/systemd/system','/run/systemd/system')),'HEALTH_UNIT_CONFLICT')
    BASE.mkdir(mode=0o755,exist_ok=True)
    for p,b in files.items():
        if not p.exists():atomic(p,b,0o644)
    cmd('systemd-analyze','verify',str(UNITPATH),timeout=30)
    cmd('systemctl','daemon-reload')
    cmd('systemctl','enable','--now',UNIT)
    need(cmd('systemctl','is-active','--quiet',UNIT,check=False).returncode==0,'SERVICE_NOT_ACTIVE')
    need(cmd('systemctl','is-enabled','--quiet',UNIT,check=False).returncode==0,'SERVICE_NOT_ENABLED')
    d=ready_status()
    summary={k:d[k] for k in ('cycle','versions','cycle_seconds','consecutive_confirmed')}
    emit('PERSISTENT_READBACK',summary)
    print('ROUTER_CONFIGURATION_WRITES=0; PRODUCTION_FIREWALL_WRITES=0; EXISTING_SERVICE_RESTARTS=0; PRODUCTION_FAILOVER_ACTIVATION=NO',flush=True)
    print('RESULT=R81_PERSISTENT_TUNNEL_HEARTBEAT_PASS',flush=True)

def main():
    if sys.argv[1:]==['--worker']:worker()
    elif sys.argv[1:]==['--install']:install()
    else:raise ValueError('MODE')

if __name__=='__main__':
    try:main()
    except Exception as e:emit('REVIEW',label(e));sys.exit(1)
