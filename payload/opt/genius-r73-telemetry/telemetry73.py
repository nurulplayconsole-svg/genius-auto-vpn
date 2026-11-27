#!/usr/bin/env python3
"""Read-only local network telemetry. Only writes its own ledger and public report."""
from contextlib import closing
import collections, grp, hashlib, ipaddress, json, os, re, shutil, sqlite3, stat, subprocess, tempfile, time
from pathlib import Path
BASE=Path('/var/lib/genius-r73-telemetry')
PUBLIC=BASE/'live.json'
LEDGER=BASE/'ledger.json'
WGDB=Path('/opt/genius-auto-vpn-r8/peers.sqlite3')
MANAGED=Path('/var/lib/genius-auto-vpn-r18/managed.sqlite3')
V7REPORT=Path('/var/lib/genius-auto-vpn-r56/status.json')
V6BASE=Path('/var/lib/genius-l2tp-r70')
LINKS=Path('/run/genius-r70-links')
SYS=Path('/sys/class/net')
UNITS=('genius-auto-vpn-r5-backend.service','genius-auto-vpn-r5-https.service','genius-auto-vpn-r8-v7.service','genius-auto-vpn-r55.service','genius-auto-vpn-r46-feed.timer','genius-auto-vpn-r18-monitor.timer','genius-r70-l2tp.service','genius-r70-v6.socket','genius-r70-refresh.timer','genius-r70-monitor.timer','genius-r71-route.timer','genius-r73-telemetry.service')
MAX_BYTES=4*1024*1024
SAMPLE_INTERVAL=1.0
SERVICE_INTERVAL=5.0
def cmd(*a):
    return subprocess.run(a,check=True,capture_output=True,text=True,timeout=3).stdout
def safe(fn,default=None):
    try:return fn()
    except (OSError,ValueError,TypeError,KeyError,IndexError,sqlite3.Error,subprocess.SubprocessError):return default
def jsonfile(p):
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'r') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>MAX_BYTES:raise ValueError('file')
        return json.load(f)
def atomic(p,obj,mode,group=0):
    fd,tmp=tempfile.mkstemp(dir=p.parent,prefix='.r73-')
    try:
        os.fchmod(fd,mode);os.fchown(fd,0,group)
        with os.fdopen(fd,'w') as f:json.dump(obj,f,separators=(',',':'),allow_nan=False);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
        fd=os.open(p.parent,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def sql(p,q):
    with closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=1)) as c:
        c.row_factory=sqlite3.Row
        rows=c.execute(q+' LIMIT 151').fetchall()
        if len(rows)>150:raise ValueError('capacity')
        return [dict(r) for r in rows]
def nonneg(x):return type(x) is int and x>=0
def age(ts,now):return now-ts if type(ts) in (int,float) and 0<=now-ts else float('inf')
def api(a,now):
    if not a:return 'Not added'
    if a.get('state')=='API verified':return 'Verified' if age(a.get('checked'),now)<=180 else 'Stale'
    return 'Unavailable'
def stats(dev):
    p=SYS/dev
    return tuple(int((p/'statistics'/k).read_text()) for k in ('rx_bytes','tx_bytes'))
def pair_map(raw,integer=False):
    out={}
    for line in raw.splitlines():
        parts=line.split()
        if len(parts)<2 or parts[0] in out:raise ValueError('duplicate')
        out[parts[0]]=tuple(map(int,parts[1:])) if integer else parts[1:]
    return out
def ipnet(v):
    if isinstance(v,str):return [ipaddress.IPv4Network(v)]
    if isinstance(v,dict) and 'prefix' in v:return [ipaddress.IPv4Network((v['prefix']['addr'],v['prefix']['len']))]
    if isinstance(v,dict) and 'range' in v:return list(ipaddress.summarize_address_range(*map(ipaddress.IPv4Address,v['range'])))
    raise ValueError('nft value')
def elements(table,name,timed=True,*,snapshot=None):
    data=json.loads(cmd('nft','-j','list','set','inet',table,name))['nftables'] if snapshot is None else snapshot
    sets=[x['set'] for x in data if x.get('set',{}).get('name')==name and x['set'].get('table')==table]
    if len(sets)!=1 or sets[0].get('family','inet')!='inet':raise ValueError('set')
    es=list(sets[0].get('elem',[]))
    for x in data:
        if 'element' in x:
            e=x['element']
            if e.get('table')!=table or e.get('name')!=name:
                if snapshot is None:raise ValueError('element')
                continue
            if e.get('family','inet')!='inet':raise ValueError('element family')
            es.extend(e.get('elem',[]))
    out=[]
    for v in es:
        if isinstance(v,dict) and 'elem' in v:
            e=v['elem']
            # nft omits an element's timeout when it inherits the set default.
            # Explicit element timeouts still take precedence; never admit expired
            # or unverifiable elements.
            timeout=e.get('timeout',sets[0].get('timeout'))
            if timed and not (nonneg(e.get('expires')) and e['expires']>0 and nonneg(timeout) and e['expires']<=timeout):continue
            v=e['val']
        elif timed:raise ValueError('untimed')
        out.append(v)
    return out
def table_sets(table, requests):
    """One live table snapshot per sample, no persistent cache or data guessing.
    Fall back to independent set reads on CLI/shape errors, preserving visibility.
    """
    snapshot=safe(lambda:json.loads(cmd('nft','-j','list','table','inet',table))['nftables'])
    result={}
    for name,timed in requests:
        value=safe(lambda:elements(table,name,timed,snapshot=snapshot)) if isinstance(snapshot,list) else None
        if value is None:value=safe(lambda:elements(table,name,timed))
        result[name]=value
    return result
def coverage(vals):
    return tuple(map(str,ipaddress.collapse_addresses(n for v in vals for n in ipnet(v))))
def in_set(ip,vals):
    return any(ipaddress.IPv4Address(ip) in n for v in vals for n in ipnet(v))
def concat(vals):
    out=set()
    for v in vals:
        d,ip=v['concat']
        if not re.fullmatch(r'ppp[0-9]+',d) or str(ipaddress.IPv4Address(ip))!=ip:raise ValueError('concat')
        out.add((d,ip))
    return out
def ppp_links(rows):
    active={'10.253.247.'+str(r['slot']):'genius-r70-'+str(r['slot']) for r in rows}
    addresses=json.loads(cmd('ip','-j','-4','address','show'))
    routes=json.loads(cmd('ip','-j','-4','route','show','table','main'))
    out={};duplicate=set()
    for x in addresses:
        dev=x['ifname']
        if not re.fullmatch(r'ppp[0-9]+',dev) or not {'UP','POINTOPOINT'}<=set(x.get('flags',[])):continue
        a=[z for z in x.get('addr_info',[]) if z.get('family')=='inet']
        if len(a)!=1:continue
        z=a[0];ip=z.get('peer',z.get('address'))
        if z.get('local')!='10.253.247.1' or ip not in active or z.get('prefixlen')!=32:continue
        if 'peer' in z and 'address' in z and z['peer']!=z['address']:continue
        def verify():
            if int((SYS/dev/'type').read_text())!=512 or int((SYS/dev/'ifindex').read_text())!=x['ifindex']:return None
            rec=jsonfile(LINKS/dev)
            if rec!={'ifindex':x['ifindex'],'user':active[ip],'ip':ip}:return None
            rr=[r for r in routes if r.get('dst') in (ip,ip+'/32')]
            if len(rr)!=1 or rr[0].get('dev')!=dev:return None
            return (dev,x['ifindex'],(LINKS/dev).stat().st_ino)
        v=safe(verify)
        if v:
            if ip in out:duplicate.add(ip)
            out[ip]=v
    return {k:v for k,v in out.items() if k not in duplicate}
def fresh7(d,now):
    return bool(d and d.get('schema')==1 and not d.get('error') and age(d.get('summary',{}).get('updated'),now)<=180)
def fresh6(d,now):
    return bool(d and age(d.get('updated'),now)<=900 and d.get('lease_until',0)>now)
def report_status(row,valid,connected,admission,api_state):
    # Never assert router firewall current from traffic alone. Report readback + live gate separately.
    state=(row or {}).get('status')
    if connected is None:return 'Unknown','Unknown'
    if not connected:return 'Waiting for VPN','Not verified'
    if api_state=='Not added':return 'Waiting for API','Not verified'
    if not valid:return 'Report stale','Unknown'
    if not row:return 'Waiting for sync','Not verified'
    if state=='SYNCED':
        if admission is True:return 'Synced','Verified at sync'
        return 'Gate closed' if admission is False else 'Gate unknown','Unknown'
    return {'REVIEW':'Review','PAUSED':'Paused','DRAINING':'Draining','RETIRE_READY':'Removal ready','RETIRE_DRAINING':'Removing','WAITING':'Waiting for sync','PAUSE_PENDING_OFFLINE':'Pause pending'}.get(state,'Unknown'),'Not verified'
def public_row(n,ip,ver,a,now,vpn,row,valid,gate,traffic):
    connected=None if vpn=='Unknown' else vpn=='Connected'
    api_state=api(a,now)
    routing,firewall=report_status(row,valid,connected,gate,api_state)
    return dict(name=n,ip=ip,version=ver,vpn=vpn,api=api_state,routing=routing,firewall=firewall,gate='Open' if gate is True else 'Closed' if gate is False else 'Unknown',prefixes=(row or {}).get('prefixes',(row or {}).get('admitted')) if valid else None,reason=(row or {}).get('reason','') if valid and routing=='Review' else '',traffic=traffic)
class Ledger:
    def __init__(self,data=None):
        self.data=data if data is not None else {'schema':1,'entries':{}}
        if self.data.get('schema')!=1 or not isinstance(self.data.get('entries'),dict):raise ValueError('ledger')
    def sample(self,key,epoch,raw,mono,boot):
        old=self.data['entries'].get(key)
        if raw is None:return dict(rx_bps=None,tx_bps=None,rx_bytes=old['total'][0] if old else None,tx_bytes=old['total'][1] if old else None)
        if len(raw)!=2 or not all(nonneg(v) for v in raw):raise ValueError('counter')
        total=list(raw);rates=[None,None]
        if old:
            same=old['epoch']==epoch and old['boot']==boot
            dt=mono-old['mono']
            for i,v in enumerate(raw):
                continuous=same and v>=old['raw'][i]
                delta=v-old['raw'][i] if continuous else v
                total[i]=old['total'][i]+delta
                if continuous and .5<=dt<=20:rates[i]=round(delta*8/dt)
        self.data['entries'][key]={'epoch':epoch,'boot':boot,'raw':list(raw),'total':total,'mono':mono}
        return dict(rx_bps=rates[0],tx_bps=rates[1],rx_bytes=total[0],tx_bytes=total[1])
def collect(ledger,now,mono,boot):
    errors=[]
    def attempt(label,fn,default=None):
        val=safe(fn)
        if val is None:errors.append(label);return default
        return val
    wan=attempt('WAN counters',lambda:stats('__R81_WAN__'))
    epoch=attempt('WAN interface',lambda:'__R81_WAN__:'+str(int((SYS/'__R81_WAN__'/'ifindex').read_text())))
    network=ledger.sample('wan',epoch,wan if epoch else None,mono,boot)
    network['current_rx_bytes']=wan[0] if wan else None;network['current_tx_bytes']=wan[1] if wan else None
    v7=attempt('v7 registry',lambda:sql(WGDB,'SELECT name,ip,public_key FROM reservations'),[])
    managed=attempt('v7 API status',lambda:sql(MANAGED,'SELECT name,ip,peer,state,checked FROM managed'),None)
    allowed=attempt('WireGuard allowed IPs',lambda:pair_map(cmd('wg','show','g-auto-v7','allowed-ips')))
    hands=attempt('WireGuard handshakes',lambda:pair_map(cmd('wg','show','g-auto-v7','latest-handshakes'),True))
    transfers=attempt('WireGuard counters',lambda:pair_map(cmd('wg','show','g-auto-v7','transfer'),True))
    r7=attempt('v7 route report',lambda:jsonfile(V7REPORT),{})
    rows7={x['binding']:x for x in r7.get('peers',[])}
    sets7=table_sets('genius_auto_vpn_r8',(('r55_sources',True),('r36_armed',False),('r55_destinations',True)))
    src7=attempt('v7 admission',lambda:sets7['r55_sources'])
    arm7=attempt('v7 armed set',lambda:sets7['r36_armed'])
    t7=attempt('v7 destinations',lambda:coverage(sets7['r55_destinations']) if sets7['r55_destinations'] is not None else None)
    expected7=safe(lambda:coverage(r7['destinations']))
    v6=attempt('v6 registry',lambda:[x for x in jsonfile(V6BASE/'fleet.json')['rows'] if x['control']=='active'],[])
    if len(v6)>150:errors.append('v6 registry capacity');v6=[]
    links=attempt('PPP bindings',lambda:ppp_links(v6))
    r6=attempt('v6 route report',lambda:jsonfile(V6BASE/'routing71.json'),{})
    rows6={x['slot']:x for x in r6.get('rows',[])}
    sets6=table_sets('genius_l2tp_r70',(('bound',True),('ready',True),('targets',True)))
    bound=attempt('v6 management gate',lambda:concat(sets6['bound']) if sets6['bound'] is not None else None)
    ready=attempt('v6 admission',lambda:concat(sets6['ready']) if sets6['ready'] is not None else None)
    t6=attempt('v6 destinations',lambda:coverage(sets6['targets']) if sets6['targets'] is not None else None)
    peer_rows=[]
    wg_epoch=attempt('WireGuard interface',lambda:str(int((SYS/'g-auto-v7'/'ifindex').read_text())))
    for p in v7:
        n,ip,k=p['name'],p['ip'],p['public_key'];bid=hashlib.sha256((ip+'\n'+k).encode()).hexdigest()
        match=allowed is not None and allowed.get(k)==[ip+'/32']
        h=hands.get(k,(0,))[0] if hands is not None else 0
        vpn='Unknown' if allowed is None or hands is None else 'Connected' if match and h>0 and age(h,now)<=180 else 'Waiting for VPN'
        a=next((x for x in managed or [] if x['name']==n and x['ip']==ip and x['peer']==k),None)
        gate=safe(lambda:in_set(ip,src7) and in_set(ip,arm7) and bool(t7) and t7==expected7) if src7 is not None and arm7 is not None and t7 is not None and expected7 is not None else None
        tr=ledger.sample('wg:'+bid,'wg:'+str(wg_epoch),transfers.get(k) if match and transfers is not None and wg_epoch is not None else None,mono,boot)
        pr=public_row(n,ip,'7',a,now,vpn,rows7.get(bid),fresh7(r7,now),gate,tr)
        if managed is None:pr['api']='Unknown';pr['routing']='Unknown';pr['firewall']='Unknown'
        peer_rows.append(pr)
    same_revision=r6.get('revision')==r7.get('summary',{}).get('revision')
    # Compare the two workers only when their revisions coincide. During feed changes,
    # the v6 host can legitimately have a different revision; show gate unknown pending sync.
    for p in v6:
        ip='10.253.247.'+str(p['slot']);link=(links or {}).get(ip);dev=link[0] if link else None
        b=(dev,ip) in bound if bound is not None and dev else False
        vpn='Unknown' if links is None or bound is None else 'Connected' if link and b else 'Waiting for VPN'
        a=p.get('api');row=rows6.get(p['slot'])
        if row and (not a or row.get('gen')!=a.get('gen') or row.get('ip')!=ip):row=None
        gate=(bool(link and b and (dev,ip) in ready and t6 and t6==expected7)) if ready is not None and bound is not None and t6 is not None and same_revision and expected7 is not None else None
        # Slot is monotonic/quarantined; use name+slot hash without exposing credentials.
        bid=hashlib.sha256((str(p['slot'])+'\n'+p['name']).encode()).hexdigest()
        tr=ledger.sample('ppp:'+bid,':'.join(map(str,link)) if link else '',safe(lambda:stats(dev)) if link else None,mono,boot)
        peer_rows.append(public_row(p['name'],ip,'6',a,now,vpn,row,fresh6(r6,now),gate,tr))
    return {'schema':1,'updated':int(now),'network':network,'rows':sorted(peer_rows,key=lambda x:x['name'].casefold()),'errors':errors,'routing':{'v7':{k:r7.get('summary',{}).get(k) for k in ('prefixes','status','updated','review','waiting','unknown_drain')},'v6':{k:r6.get(k) for k in ('prefixes','status','updated','review','waiting')}},'feed':{'prefixes':r7.get('summary',{}).get('prefixes'),'created':r7.get('feed_created_utc'),'sources':r7.get('source_counts',{})}}
def health(previous):
    def mem():
        m={k:int(v.split()[0])*1024 for k,v in (l.split(':',1) for l in Path('/proc/meminfo').read_text().splitlines()) if k in ('MemTotal','MemAvailable')}
        return {'total':m['MemTotal'],'used':m['MemTotal']-m['MemAvailable']}
    ticks=safe(lambda:list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9])))
    cpu=None
    if ticks and previous:
        dt=sum(ticks)-sum(previous);idle=ticks[3]+ticks[4]-previous[3]-previous[4]
        if dt>0 and 0<=idle<=dt:cpu=round(100*(dt-idle)/dt,1)
    disk=safe(lambda:shutil.disk_usage('/'))
    return {'cpu_percent':cpu,'cpus':os.cpu_count(),'memory':safe(mem),'disk':{'total':disk.total,'used':disk.used} if disk else None,'uptime_seconds':safe(lambda:int(float(Path('/proc/uptime').read_text().split()[0]))),'forwarding':safe(lambda:Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()=='1')},ticks
def units():
    # A single subprocess; no live restart or enable operation.
    raw=cmd('systemctl','show','--no-pager','-p','Id','-p','ActiveState',*UNITS)
    result={}
    for block in raw.strip().split('\n\n'):
        d=dict(l.split('=',1) for l in block.splitlines() if '=' in l)
        if d.get('Id') in UNITS:result[d['Id']]=d.get('ActiveState','unknown')
    return {u:result.get(u,'unknown') for u in UNITS}
def main():
    if os.geteuid()!=0:raise SystemExit('root required')
    gid=grp.getgrnam('geniusautovpn5').gr_gid
    st=BASE.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_gid!=gid or stat.S_IMODE(st.st_mode)!=0o750:raise SystemExit('state directory')
    try:ledger=Ledger(jsonfile(LEDGER))
    except FileNotFoundError:ledger=Ledger()
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    last_cpu=None;last_health={};last_units={};unit_at=0;unit_wall=None;last_error=None
    while True:
        start=time.monotonic()
        try:
            d=collect(ledger,time.time(),start,boot);last_health,last_cpu=health(last_cpu)
            if start-unit_at>=SERVICE_INTERVAL:
                last_units=safe(units,{u:'unknown' for u in UNITS});unit_at=start;unit_wall=int(time.time())
            d['health']=last_health;d['services']=last_units;d['services_updated']=unit_wall
            d['sample_interval_seconds']=SAMPLE_INTERVAL
            # Commit accumulated totals before publishing; no historical values fabricated.
            atomic(LEDGER,ledger.data,0o600);atomic(PUBLIC,d,0o640,gid)
            last_error=None
        except Exception as e:
            if type(e).__name__!=last_error:print('R73_SAMPLE_REVIEW='+type(e).__name__,flush=True);last_error=type(e).__name__
        time.sleep(max(.2,SAMPLE_INTERVAL-(time.monotonic()-start)))
if __name__=='__main__':main()
