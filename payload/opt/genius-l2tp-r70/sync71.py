"""R71 consumes the already validated three-API union; no external fetches."""
import contextlib,concurrent.futures,datetime as dt,json,os,re,sys,time
from pathlib import Path
import fleet as f
import route71 as r
from fleet import _fast77 as portfast
import port_host81 as ports
# Verified installed policy validator and nft interval parser.
sys.path.append('/opt/genius-auto-vpn-r55')
from policy_snapshot import validate,utc
from host_owned import timed_coverage
FEED=Path('/var/lib/genius-auto-vpn-r46/policy.json')
STATUS=f.STATE/'routing71.json'
LEASE=900
need=f.need
def reason(e):
    s=str(e);return s if re.fullmatch('[A-Z][A-Z0-9_]{0,80}',s) else type(e).__name__
def policy():
    d=json.loads(f.read(FEED,1024*1024));now=dt.datetime.now(dt.timezone.utc)
    need(d.get('source_semantics')=='union of all published eligible IPv4 entries; no app, PTR, ownership, age or timeline filtering' and set(d['source_counts'])=={'collector','AS36131','AS212879'},'AUTHORITATIVE_FEED_REQUIRED')
    targets=validate(d,now);age=int((now-utc(d['created_utc'])).total_seconds())
    return targets,d['policy_sha256'],age
@contextlib.contextmanager
def locked():
    end=time.monotonic()+8
    while True:
        cm=f.lock()
        try:cm.__enter__();break
        except BlockingIOError:
            if time.monotonic()>=end:raise
            time.sleep(.12)
    try:yield f.load()
    finally:cm.__exit__(None,None,None)
def report(d):f.atomic(STATUS,json.dumps(d,separators=(',',':')))
def previous():
    try:return json.loads(f.read(STATUS))
    except (OSError,ValueError):return {}
def environment():
    need(Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()=='1','HOST_FORWARD_DISABLED')
    xs=json.loads(f.cmd('ip','-j','-4','route','show','default'))
    need(len(xs)==1 and xs[0]['dev']=='__R81_WAN__','HOST_WAN_DRIFT')
def batch(ready,targets,ttl=LEASE):
    need(type(ttl) is int and 1<=ttl<=LEASE,'LEASE')
    for addr,dev in ready.items():
        need(re.fullmatch('ppp[0-9]+',dev) and addr==f.peer(int(addr.split('.')[-1])),'PEER_BINDING')
    s=f'flush set inet {f.TABLE} ready\nflush set inet {f.TABLE} targets\n'
    if ready:s+=f'add element inet {f.TABLE} ready {{ '+', '.join(f'"{dev}" . {addr} timeout {ttl}s' for addr,dev in sorted(ready.items()))+' }\n'
    if targets:s+=f'add element inet {f.TABLE} targets {{ '+', '.join(f'{x} timeout {ttl}s' for x in targets)+' }\n'
    return s
def elements(name):
    rows=json.loads(f.cmd('nft','-j','list','set','inet',f.TABLE,name))['nftables'];ss=[x['set'] for x in rows if x.get('set',{}).get('name')==name]
    need(len(ss)==1 and ss[0]['table']==f.TABLE,'SET_READBACK')
    a=list(ss[0].get('elem',[]))
    for x in rows:
        if 'element' in x:a.extend(x['element'].get('elem',[]))
    return a
def ready_coverage(el,ttl):
    out={}
    for x in el:
        e=x['elem'];v=e['val']
        need(set(v)=={'concat'} and len(v['concat'])==2,'READY_ELEMENT')
        dev,addr=v['concat'];need(re.fullmatch('ppp[0-9]+',dev) and addr not in out,'READY_ELEMENT')
        need(e['timeout'] in (ttl,ttl*1000) and 0<e['expires']<=e['timeout'],'READY_TIMEOUT')
        out[addr]=dev
    return out
def replace(ready,targets,ttl=LEASE):
    f.attest();f.apply(batch(ready,targets,ttl))
    need(ready_coverage(elements('ready'),ttl)==ready,'READY_READBACK')
    need(timed_coverage(elements('targets'),ttl)==tuple(targets),'TARGET_READBACK')
def close():
    with locked():
        replace({},())
        if ports.present(6,portfast.rows(6)):ports.close(6,portfast)
def guard(rrow,dev,index,expiry):
    need(time.time()<expiry,'FEED_STALE')
    with locked() as d:
        now=f.find(d,rrow['name']);need(now and now['control']=='active' and now.get('api',{}).get('gen')==rrow['api']['gen'],'REGISTRY_CHANGED')
        addr=f.peer(now['slot'])
        rec=json.loads(f.read(f.RUN/dev));need(rec=={'ifindex':index,'user':f.login(now['slot']),'ip':addr} and int(Path('/sys/class/net',dev,'ifindex').read_text())==index,'PPP_BINDING_CHANGED')
def one(row,dev,targets,expiry,port_enabled=False):
    x={'slot':row['slot'],'name':row['name'],'ip':f.peer(row['slot']),'gen':row['api']['gen']}
    try:
        idx=int(Path('/sys/class/net',dev,'ifindex').read_text())
        check=lambda:guard(row,dev,idx,expiry)
        check()
        with r.Client(row,dev) as c:
            sync=r.Sync(row,c,f.STATE/('route71-'+str(row['slot'])+'.json'),check)
            n=sync.sync(targets,port_enabled=port_enabled)
        check()
        return dict(x,status='SYNCED',prefixes=n,port_ready=sync.port_ready,port_review=sync.port_review)
    except Exception as e:return dict(x,status='REVIEW',reason=reason(e))
def cycle():
    targets,rev,age=policy();environment()
    expiry=time.time()+max(0,2100-age-5);need(expiry>time.time(),'FEED_STALE')
    ttl=min(LEASE,int(expiry-time.time()));need(ttl>0,'FEED_STALE')
    old=previous();oldgood={(x['slot'],x.get('gen')) for x in old.get('rows',[]) if x['status']=='SYNCED'} if 0<=time.time()-old.get('updated',0)<=LEASE and time.time()<old.get('lease_until',0) else set()
    with locked() as d:
        links=f.refresh(d);rows=[x for x in d['rows'] if x['control']=='active']
        eligible=[x for x in rows if x.get('api') and f.peer(x['slot']) in links]
        # Withdrawals fenced atomically at start. Keep already-proven current peers only.
        prior={f.peer(x['slot']):links[f.peer(x['slot'])] for x in eligible if (x['slot'],x['api']['gen']) in oldgood}
        replace(prior,targets,ttl)
        port_enabled=False;port_cycle_ports=None
        try:
            if ports.enabled():
                port_cycle_ports=ports.ensure(6,portfast)
                prior_port={(x['slot'],x.get('gen')) for x in old.get('rows',[]) if x.get('port_ready') is True and x.get('status')=='SYNCED'}
                ports.prune(6,portfast,{f.peer(x['slot']):links[f.peer(x['slot'])] for x in eligible if (x['slot'],x['api']['gen']) in prior_port})
                port_enabled=True
            elif ports.present(6,portfast.rows(6)):ports.close(6,portfast)
        except Exception as exc:print('R8125_V6_HOST_REVIEW='+type(exc).__name__,flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        results=list(pool.map(lambda x:one(x,links[f.peer(x['slot'])],targets,expiry,port_enabled),eligible))
    with locked() as d:
        live=f.refresh(d);current={x['slot']:x for x in d['rows'] if x['control']=='active'}
        good={}
        for x in results:
            if x['status']!='SYNCED':continue
            y=current.get(x['slot'])
            if not y or y.get('api',{}).get('gen')!=x['gen'] or live.get(x['ip'])!=links[x['ip']]:
                x.update(status='WAITING',reason='BINDING_CHANGED');continue
            good[x['ip']]=live[x['ip']]
        ttl=min(LEASE,int(expiry-time.time()));need(ttl>0,'FEED_STALE')
        replace(good,targets,ttl)
        portgood={x['ip']:good[x['ip']] for x in results if x.get('port_ready') is True and x['ip'] in good}
        if port_enabled:
            try:ports.replace(6,portfast,portgood,require_enabled=True)
            except Exception as exc:
                portgood={};print('R8125_V6_HOST_REVIEW='+type(exc).__name__,flush=True)
        result={'updated':int(time.time()),'lease_until':int(time.time())+ttl,'prefixes':len(targets),'revision':rev,'feed_age_seconds':age,'enrolled':len(rows),'ready':len(eligible),'synced':len(good),'review':sum(x['status']=='REVIEW' for x in results),'waiting':len(rows)-len(eligible)+sum(x['status']=='WAITING' for x in results),'rows':results}
        result['status']='REVIEW' if result['review'] else 'SYNCED' if good else 'WAITING'
        result.update(port_configured_ports=ports.matched_config(port_cycle_ports),port_policy_enabled=port_enabled,port_synced=len(portgood),port_review=len(good)-len(portgood) if port_enabled else 0,port_review_reasons=sorted({r.get('port_review') for r in results if isinstance(r.get('port_review'),str)}))
        report(result)
    print('R71_STATUS='+json.dumps({k:v for k,v in result.items() if k!='rows'},separators=(',',':')),flush=True)
def main():
    os.umask(0o077);need(os.geteuid()==0,'ROOT')
    if sys.argv[1:]==['status']:
        d=previous();print(json.dumps({k:v for k,v in d.items() if k!='rows'},indent=2))
        for x in d.get('rows',[]):print(json.dumps({k:v for k,v in x.items() if k!='gen'}))
        return
    if sys.argv[1:]==['close']:close();return
    need(sys.argv[1:]==['sync'],'COMMAND')
    try:cycle()
    except Exception as e:
        try:close()
        except Exception:pass
        report({'updated':int(time.time()),'status':'REVIEW','reason':reason(e),'rows':[]})
        print('R71_REVIEW='+reason(e),flush=True);raise SystemExit(1) from None
if __name__=='__main__':main()
