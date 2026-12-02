#!/usr/bin/env python3
"""Read-only local OPSS admission status publisher. No API/network or routing writes."""
import hashlib,ipaddress,json,math,os,pwd,re,stat,subprocess,sys,tempfile,time
from pathlib import Path

PEER='10.253.246.8'
NAME='OPSS'
LIVE=Path('/opt/genius-auto-vpn-r55')
DIR=LIVE/'r81-ddos'
STATE=Path('/var/lib/genius-auto-vpn-r18/r55-fleet')
REQUEST=DIR/'activation-request.json'
SEAL=DIR/'prepared-intent.json'
REPORT=Path('/var/lib/genius-r81-ddos-status/status.json')
ROUTER_SHA='da087ddd839e3d0cdbb5eb10b2ed464ca69e4981789e09bc9b46d0f54a3e107e'
MODULE_HASHES={'ddos_active81.py': 'c3a5c8fba75304346364d617a6f6e4369486f7eb17f5388c5b1296c1e29c0292', 'ddos_active81_legacy.py': '1a534f3f442bf4725f55a148fbe1c55d3c2f6c7b3a4a463a1c2ac7b973e1988d', 'opss_multi81.py': 'ca678a8eebd12549d6c764e73e267735647e2b4afab7b4ea604eb3fa4485f87e'}
STATUS=Path('/var/lib/genius-auto-vpn-r55/status.json')
FLEET=Path('/var/lib/genius-auto-vpn-r56/status.json')
BINDINGS=Path('/run/genius-r55/port-bindings.json')
ACTIVE='PEER_SYNC_PASS R81_DDOS_ACTIVE='
SUSPENDED='PEER_SYNC_PASS R81_DDOS_SUSPENDED='
REVIEW='PEER_SYNC_REVIEW=R81_DDOS_'
PHASES={'NEW','ARMING','ACTIVE','HOLD','PAUSED','REVIEW'}
OID=re.compile(r'\*[0-9A-Fa-f]+')

PILOT_TARGET='104.26.12.205'
CONTINUOUS_REQUEST=REQUEST.with_name('continuous-activation.json')
def activation(req):
    if req.get('enabled') is not False:return None
    try:
        with os.fdopen(os.open(CONTINUOUS_REQUEST,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            st=os.fstat(f.fileno())
            if not (stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=4096):return None
            raw=f.read(4097)
        if len(raw)>4096:return None
        d=json.loads(raw)
        if not isinstance(d,dict) or set(d)!={'schema','peer','target','digest','nonce','created'}:return None
        if d['schema']!=1 or d['peer']!=PEER or d['target']!=PILOT_TARGET or d['digest']!=req['digest']:return None
        if not re.fullmatch('[0-9a-f]{32}',d['nonce']) or type(d['created']) is not int or not 0<d['created']<=time.time()+2:return None
        return d
    except (OSError,ValueError,KeyError,TypeError,AttributeError):return None

def need(ok,why):
    if not ok:raise ValueError(why)
def safe(path,owners=(0,),limit=16*1024*1024,private=False):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid in owners and not s.st_mode&(0o077 if private else 0o022) and s.st_size<=limit,'FILE_PERMISSIONS')
        raw=f.read(limit+1);need(len(raw)<=limit,'FILE_SIZE')
    return raw,s
def doc(path,owners=(0,),limit=16*1024*1024,private=False):
    raw,st=safe(path,owners,limit,private)
    d=json.loads(raw);need(isinstance(d,dict),'DOCUMENT')
    return d,st
def digest(j):
    return hashlib.sha256(json.dumps({k:j[k] for k in ('schema','route_mode','peer','binding','tag','args','items','foreign_order')},sort_keys=True,separators=(',',':')).encode()).hexdigest()
def code(e):
    s=str(e)
    return s if re.fullmatch('[A-Z][A-Z0-9_]{0,79}',s) else type(e).__name__
def identity(req,seal,j,b):
    need(set(req)=={'schema','peer','digest','enabled'} and req['schema']==1 and req['peer']==PEER and type(req['enabled']) is bool,'REQUEST')
    need(set(seal)=={'schema','peer','binding','digest'} and seal['schema']==1 and seal['peer']==PEER,'SEAL')
    need(j['schema']==1 and j['peer']==PEER and j['production_prepared'] is True and j['route_mode']=='BOUNDED_LAN_WARP_PILOT_V2' and b.get('ip')==PEER,'PEER')
    need(b['binding']+':'+b['generation']==j['binding']==seal['binding'] and req['digest']==seal['digest']==digest(j),'BINDING')
    need(len(j['items'])==16 and all(a['attempted'] is True and OID.fullmatch(a['id']) for a in j['items']),'OBJECTS')
    target=ipaddress.IPv4Address(j['args'][-1]);need(target.is_global,'TARGET')
    return str(target)
def guard_ok(j,st):
    g=st.get('guard') or {};a=next(a for a in j['items'] if a['label']=='guard')
    f=dict(a['match']);f.pop('dst-address-list');f['comment']=j['tag']+'-failclosed'
    return g.get('label')=='failclosed' and g.get('path')==a['path'] and g.get('match')==f and g.get('attempted') is True and bool(OID.fullmatch(g.get('id') or ''))
def last_event(raw,now,request_time,nonce,isp=False):
    """Only live daemon's latest relevant event; fixture command stdout never enters this query."""
    latest=None
    for line in raw.splitlines():
        try:
            x=json.loads(line);m=x['MESSAGE'];t=int(x['__REALTIME_TIMESTAMP'])/1000000
            if not isinstance(m,str) or not request_time<=t<=now+2:continue
            if m.startswith(ACTIVE):
                try:d=json.loads(m[len(ACTIVE):]);ttl=d['ttl_seconds'];verified=d['readback_epoch']
                except (ValueError,TypeError,KeyError):
                    if latest is None or t>=latest['at']:latest={'kind':'REVIEW','at':t}
                    continue
                if d.get('peer')!=PEER or d.get('admission') is not True or (d.get('fail_closed') is not (not isp) or (isp and d.get('isp_fallback') is not True)) or d.get('routing_controller_synced') is not True or d.get('scope')!='one IPv4 /32 TCP443' or type(ttl) not in (int,float) or not math.isfinite(ttl) or not 0<ttl<=900 or d.get('continuous_lease') is not True or d.get('activation_nonce')!=nonce or type(verified) not in (int,float) or not math.isfinite(verified) or not request_time<=verified<=t+2:
                    e={'kind':'REVIEW','at':t}
                else:e={'kind':'ACTIVE','at':t,'verified':verified,'expires':math.floor(verified+ttl)-5}
            elif m.startswith(SUSPENDED):
                d=json.loads(m[len(SUSPENDED):])
                if d.get('peer')!=PEER:continue
                e={'kind':'SUSPENDED','at':t}
            elif m.startswith(REVIEW):e={'kind':'REVIEW','at':t}
            else:continue
            if latest is None or e['at']>=latest['at']:latest=e
        except (ValueError,TypeError,KeyError,AttributeError):continue
    return latest
def logs():
    p=subprocess.run(['journalctl','--boot','-u','genius-auto-vpn-r55.service','--since','20 minutes ago','--grep','^PEER_SYNC_(PASS R81_DDOS_(ACTIVE|SUSPENDED|PAIR_ACTIVE|PAIR_ROLLED_BACK|PAIR_ISP_FALLBACK|EXTRA_WITHDRAWN)=|REVIEW=R81_DDOS_)','-n','30','--no-pager','-o','json'],capture_output=True,text=True,timeout=12,check=True)
    return p.stdout
def route_health(now,uid):
    try:
        s,_=doc(STATUS,(0,uid));r,_=doc(FLEET,(0,uid));b,_=doc(BINDINGS,(0,uid))
        age=now-s['updated'];same=s['updated']==r.get('summary',{}).get('updated')
        ps=[p for p in r.get('peers',[]) if p.get('ip')==PEER]
        if not same or len(ps)!=1 or age<0 or r.get('error'):return 'UNKNOWN','UNKNOWN'
        if age>180:return 'STALE','UNKNOWN'
        p=ps[0]
        routing=p['status'] if p['status'] in ('SYNCED','WAITING','REVIEW') else 'UNKNOWN'
        bound=bool(p.get('binding')) and b.get(PEER)==p['binding']
        return routing,('CURRENT' if bound else 'NOT_CURRENT')
    except (OSError,KeyError,TypeError,ValueError):return 'UNKNOWN','UNKNOWN'

PAIR_AUTH=DIR/'opss-pair-request.json'
PAIR_SIDE='r81-opss-pair.json'
PAIR_ACTIVE='PEER_SYNC_PASS R81_DDOS_PAIR_ACTIVE='
PAIR_ROLLBACK='PEER_SYNC_PASS R81_DDOS_PAIR_ROLLED_BACK='
PAIR_TARGETS={(PILOT_TARGET,'tcp',443),('74.125.250.129','udp',19302)}
EXTRA_AUTH=DIR/'opss-extra-authorization.json'
LEGACY_HOSTS=['stun1.l.google.com','stun2.l.google.com']
HTTPS_HOST='ip.hetzner.com'
EXTRA_HOSTS=[*LEGACY_HOSTS,HTTPS_HOST]
CATALOG_HOSTS=['ident.me','tnedi.me','ifconfig.me','api.ip.sb']
VERIFIED_HOSTS=['api.seeip.org', 'ip.seeip.org', 'ip.me']
VERIFIED_AUTH=DIR/'opss-catalog-verified-v2.json'
CATALOG_AUTH=DIR/'opss-catalog-expansion.json'
MAX_EXTRA=len(EXTRA_HOSTS+CATALOG_HOSTS)
CATALOG_QUEUE=Path('/run/genius-r81-opss-catalog/ready.json')

def catalog_authorized(req,a,now):
    if not a:return False
    try:
        q,_=doc(CATALOG_AUTH,limit=4096)
        return (set(q)=={'schema','peer','digest','pair_nonce','hosts','max_extra','created'} and
            q['schema']==1 and q['peer']==PEER and q['digest']==req['digest'] and
            q['pair_nonce']==a['nonce'] and q['hosts']==CATALOG_HOSTS and
            type(q['max_extra']) is int and q['max_extra']==MAX_EXTRA and
            type(q['created']) is int and 0<q['created']<=now+2)
    except (OSError,ValueError,TypeError,KeyError):return False


def verified_authorized(req,a,now):
    if not catalog_authorized(req,a,now):return False
    try:
        q,_=doc(VERIFIED_AUTH,limit=4096)
        return (set(q)=={'schema','peer','digest','pair_nonce','hosts','max_extra','created'} and
            q['schema']==1 and q['peer']==PEER and q['digest']==req['digest'] and
            q['pair_nonce']==a['nonce'] and q['hosts']==VERIFIED_HOSTS and
            type(q['max_extra']) is int and q['max_extra']==MAX_EXTRA and
            type(q['created']) is int and 0<q['created']<=now+2)
    except (OSError,ValueError,TypeError,KeyError):return False

def extra_authorized(req,a,now,rows=()):
    if not a:return False
    try:
        q,_=doc(EXTRA_AUTH,limit=4096)
        enabled=catalog_authorized(req,a,now)
        allowed=set(q['hosts'])|(set(CATALOG_HOSTS) if enabled else set())
        if enabled and verified_authorized(req,a,now):allowed.update(VERIFIED_HOSTS)
        return (set(q)=={'schema','peer','digest','pair_nonce','hosts','created'} and q['schema']==1 and q['peer']==PEER
            and q['digest']==req['digest'] and q['pair_nonce']==a['nonce'] and q['hosts'] in (LEGACY_HOSTS,EXTRA_HOSTS)
            and len(rows)<=(MAX_EXTRA if enabled else 1) and all(r['host'] in allowed for r in rows)
            and type(q['created']) is int and 0<q['created']<=now+2)
    except (OSError,ValueError,TypeError,KeyError):return False

def expanded_scope(d,now):
    if d.get('schema')==1:return set(PAIR_TARGETS),set(PAIR_LABELS),None
    rows=d.get('extra');epoch=d.get('extra_epoch')
    need(isinstance(rows,list) and 1<=len(rows)<=MAX_EXTRA and type(epoch) is int and 0<epoch<=now+2,'EXTRA_SCOPE')
    wanted=set(PAIR_TARGETS);labels=set(PAIR_LABELS);seen={x[0] for x in wanted};hosts=set()
    for r in rows:
        need(type(r) is dict and set(r)=={'host','address'} and r['host'] in EXTRA_HOSTS+CATALOG_HOSTS+VERIFIED_HOSTS and r['host'] not in hosts,'EXTRA_ENTRY')
        hosts.add(r['host'])
        q=ipaddress.IPv4Address(r['address'])
        need(q.is_global and not q.is_multicast and str(q)==r['address'] and str(q) not in seen,'EXTRA_ADDRESS')
        seen.add(str(q));pr='ex'+hashlib.sha256(str(q).encode()).hexdigest()[:10]
        labs={pr+'-'+k for k in ('route','blackhole','mark','nat','guard','failclosed','return')}
        need(not labels&labs,'EXTRA_LABEL_COLLISION')
        labels|=labs
        proto,port=('udp',19302) if r['host'] in LEGACY_HOSTS else ('tcp',443)
        wanted.add((str(q),proto,port))
    if d.get('schema')==3:
        need(d.get('phase') in ('EXPANDING','CONTRACTING') and d.get('change') in [{'address':r['address']} for r in rows],'EXTRA_TRANSITION')
    return wanted,labels,epoch

PAIR_LABELS={'stun-route','stun-blackhole','stun-mark','stun-nat','stun-guard','stun-failclosed','stun-return'}

def pair_auth(req,w,now):
    if not w:return None
    try:
        a,_=doc(PAIR_AUTH,limit=4096)
        need(set(a)=={'schema','peer','digest','legacy_nonce','nonce','target','port','created'} and
            a['schema']==1 and a['peer']==PEER and a['digest']==req['digest'] and a['legacy_nonce']==w['nonce'] and
            a['target']=='74.125.250.129' and a['port']==19302 and re.fullmatch('[0-9a-f]{32}',a['nonce']) and
            type(a['created']) is int and 0<a['created']<=now+2,'PAIR_AUTH')
        return a
    except FileNotFoundError:return None

ISP_AUTH=DIR/'opss-isp-failover-v1.json'
def isp_marker(req,w,now):
    try:
        d,_=doc(ISP_AUTH,limit=4096)
        if w and set(d)=={'schema','peer','digest','legacy_nonce','created','mode'} and d['schema']==1 and d['peer']==PEER and d['digest']==req['digest'] and d['legacy_nonce']==w['nonce'] and d['mode']=='ISP_FALLBACK' and type(d['created']) is int and 0<d['created']<=now+2:return d
    except (OSError,ValueError,KeyError,TypeError):pass
    return None

def pair_event(raw,now,a,wanted=None,epoch=None,isp=None):
    wanted=PAIR_TARGETS if wanted is None else wanted
    latest=None
    for line in raw.splitlines():
        try:
            x=json.loads(line);m=x['MESSAGE'];t=int(x['__REALTIME_TIMESTAMP'])/1000000
            if not isinstance(m,str) or not max(a['created'],(isp or {}).get('created',0))<=t<=now+2:continue
            if m.startswith(PAIR_ACTIVE):
                d=json.loads(m[len(PAIR_ACTIVE):]);v=d['readback_epoch'];ts=d['targets']
                need(d['peer']==PEER and d['nonce']==a['nonce'] and d['admission'] is True and
                     d['routing_controller_synced'] is True and d['customer_egress_proven'] is False and (not isp or (d.get('isp_fallback') is True and v>=isp['created'])) and
                     type(v) in (int,float) and math.isfinite(v) and a['created']<=v<=t+2 and
                     isinstance(ts,list) and len(ts)==len(wanted) and {(r['address'],r['protocol'],r['port']) for r in ts}==wanted and d.get('extra_epoch')==epoch and (epoch is None or v>=epoch) and
                     all(type(r['ttl_seconds']) in (int,float) and math.isfinite(r['ttl_seconds']) and 0<r['ttl_seconds']<=900 for r in ts),'PAIR_EVENT')
                e={'kind':'ACTIVE','at':t,'verified':v,'expires':math.floor(v+min(r['ttl_seconds'] for r in ts))-5}
            elif m.startswith('PEER_SYNC_PASS R81_DDOS_PAIR_ISP_FALLBACK='):
                d=json.loads(m.split('=',1)[1]);v=d['readback_epoch']
                need(isp and d['peer']==PEER and d['nonce']==a['nonce'] and d['selectors']==len(wanted) and
                     d['leases_remaining']==0 and d['selection_disabled'] is True and d['customer_egress_proven'] is False and
                     d['extra_epoch']==epoch and (epoch is None or v>=epoch) and
                     len(d['targets'])==len(wanted) and {(r['address'],r['protocol'],r['port']) for r in d['targets']}==wanted and
                     type(v) in (int,float) and isp['created']<=v<=t+2,'ISP_FALLBACK_EVENT')
                e={'kind':'FALLBACK','at':t,'verified':v}
            elif m.startswith((PAIR_ROLLBACK,SUSPENDED,REVIEW,'PEER_SYNC_PASS R81_DDOS_EXTRA_WITHDRAWN=')):e={'kind':'REVIEW','at':t}
            else:continue
            if latest is None or e['at']>=latest['at']:latest=e
        except (ValueError,TypeError,KeyError,AttributeError):
            if 't' in locals() and a['created']<=t<=now+2 and (latest is None or t>=latest['at']):latest={'kind':'REVIEW','at':t}
    return latest

def catalog_queue_status(now):
    out={'state':'REVIEW','candidate_count':0,'poll_seconds':5,'batch_seconds':600}
    try:
        d,_=doc(CATALOG_QUEUE,limit=8192)
        need(set(d)=={'schema','created','catalog_sha256','catalog_hosts','candidates','routing_authority','status'} and d['schema']==1 and d['routing_authority'] is False and d['status']=='CANDIDATES_ONLY' and type(d['created']) is int and 0<=now-d['created']<=20 and isinstance(d['candidates'],list) and len(d['candidates'])<=len(CATALOG_HOSTS+VERIFIED_HOSTS),'CATALOG_QUEUE')
        need(all(isinstance(r,dict) and set(r)=={'host','address'} and r['host'] in CATALOG_HOSTS+VERIFIED_HOSTS for r in d['candidates']),'CATALOG_QUEUE_ROWS')
        out.update(state='CURRENT',candidate_count=len(d['candidates']))
    except (OSError,ValueError,KeyError,TypeError):pass
    return out

def pair_sample(out,path,uid,j,req,w,now,fetch_logs):
    a=pair_auth(req,w,now)
    try:d,_=doc(path.with_name(PAIR_SIDE),(uid,),limit=65536,private=True)
    except FileNotFoundError:
        if a:out['pair_state']='PENDING'
        return False
    keys={'schema','peer','binding','digest','nonce','phase','ids','leases','pending','main','ever'}
    need(((d.get('schema')==1 and set(d)==keys) or (d.get('schema')==2 and set(d)==keys|{'extra','extra_epoch'}) or (d.get('schema')==3 and set(d)==keys|{'extra','extra_epoch','change'})) and
        d['peer']==PEER and d['binding']==j['binding'] and d['digest']==req['digest'] and
        re.fullmatch('[0-9a-f]{32}',d['nonce']) and d['phase'] in ('STAGING','READY','ACTIVE','ROLLBACK','ROLLED_BACK','REVIEW','EXPANDING','CONTRACTING'),'PAIR_STATE')
    out['pair_state']=d['phase']
    isp=isp_marker(req,w,now)
    wanted,labels,epoch=expanded_scope(d,now)
    out['extra_automatic_enabled']=extra_authorized(req,a,now,d.get('extra',[]))
    out['https_automatic_enabled']=extra_authorized(req,a,now,({'host':HTTPS_HOST},))
    out['catalog_automatic_enabled']=catalog_authorized(req,a,now) and extra_authorized(req,a,now)
    out['verified_scope_enabled']=verified_authorized(req,a,now) and out['catalog_automatic_enabled']
    out['extra_scope']=d.get('extra',[])
    out['catalog_queue']=catalog_queue_status(now)
    if epoch is not None and not out['extra_automatic_enabled']:
        out.update(state='REVIEW',reason='EXTRA_AUTH_REVOKED',phase=d['phase']);return True
    if d['phase']=='ROLLED_BACK':
        need(not d['ids'] and not d['leases'] and d['pending'] is None,'PAIR_CLEANUP')
        return False
    out.update(phase=d['phase'],state='CHECKING',reason='PAIR_TRANSITION')
    if not a:
        out.update(state='REVIEW',reason='PAIR_AUTH_REVOKED');return True
    need(d['nonce']==a['nonce'],'PAIR_AUTH_NONCE')
    if d['phase']=='READY' and isp and d['pending'] is None and not d['leases'] and set(d['ids'])==labels:
        e=pair_event(fetch_logs(),now,a,wanted,epoch,isp)
        if e and e['kind']=='FALLBACK' and now-e['verified']<=300:
            out.update(isp_fallback_state='SELECTION_WITHDRAWN_READBACK',reason='WARP_HANDSHAKE_ISP_FALLBACK',last_verified=int(e['verified']))
        return True
    if d['phase']!='ACTIVE' or d['pending'] is not None:return True
    need(set(d['ids'])==labels and all(isinstance(v,str) and OID.fullmatch(v) for v in d['ids'].values()) and
        set(d['leases'])=={x[0] for x in wanted} and all(isinstance(v,str) and OID.fullmatch(v) for v in d['leases'].values()) and
        len({v.upper() for v in d['leases'].values()})==len(wanted) and set(d['ever'])==set(d['leases']),'PAIR_JOURNAL_ADMISSION')
    e=pair_event(fetch_logs(),now,a,wanted,epoch,isp)
    if isp and e and e['kind']=='ACTIVE' and e['expires']>now:out['isp_fallback_state']='WARP_ACTIVE_READBACK'
    if not e or e['kind']!='ACTIVE' or e['expires']<=now:
        out.update(state='UNCONFIRMED',reason='PAIR_NO_CURRENT_READBACK');return True
    out.update(state='ACTIVE_READBACK',reason='PAIR_LAST_READBACK',last_verified=int(e['verified']),
        lease_until_estimate=e['expires'],selectors=[{'address':ip,'protocol':proto,'port':port} for ip,proto,port in sorted(wanted)],
        pair_nonce=a['nonce'],client_tls_proven=False,client_stun_proven=False)
    return True

def sample(now=None,fetch_logs=logs):
    now=time.time() if now is None else now
    managed=REQUEST.exists() or SEAL.exists()
    out={'schema':1,'updated':int(now),'peer':PEER,'managed':managed,'target':None,'phase':'UNKNOWN','state':'NOT_MANAGED' if not managed else 'REVIEW','reason':'NO_REQUEST' if not managed else 'PENDING','last_verified':None,'lease_until_estimate':None,'routing':'UNKNOWN','port_binding':'UNKNOWN','client_tls_proven':False}
    if not managed:return out
    try:
        uid=pwd.getpwnam('geniusautovpn5').pw_uid
        req,reqst=doc(REQUEST,limit=4096);seal,_=doc(SEAL,limit=4096)
        need(hashlib.sha256(safe(LIVE/'production_router.py',limit=1024*1024)[0]).hexdigest()==ROUTER_SHA,'CONTROLLER_DRIFT')
        for name,h in MODULE_HASHES.items():need(hashlib.sha256(safe(DIR/name,limit=1024*1024)[0]).hexdigest()==h,'MODULE_DRIFT')
        paths=list(STATE.glob('*/r81-warp-router-pilot.json'))
        need(len(paths)==1,'JOURNAL_COUNT')
        path=paths[0];st=path.parent.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==uid and not st.st_mode&0o077,'JOURNAL_DIR')
        j,_=doc(path,(uid,),private=True);b,_=doc(path.with_name('r49-stage.json'),(uid,),private=True)
        out['target']=identity(req,seal,j,b)
        state=j.get('production_live') or {};phase=state.get('phase')
        out['phase']=phase if phase in PHASES else 'UNKNOWN'
        out['routing'],out['port_binding']=route_health(now,uid)
        w=activation(req)
        isp=isp_marker(req,w,now)
        if isp:out.update(isp_failover_enabled=True,isp_fallback_state='NOT_YET_VERIFIED')
        if pair_sample(out,path,uid,j,req,w,now,fetch_logs):return out
        if not w:
            out.update(state='PAUSE_REQUESTED' if phase!='PAUSED' else 'PAUSED',reason='REQUEST_DISABLED');return out
        event=last_event(fetch_logs(),now,max(reqst.st_mtime,w['created'],(isp or {}).get('created',0)),w['nonce'],bool(isp))
        need(out['target']==PILOT_TARGET,'PILOT_TARGET_DRIFT')
        if phase!='ACTIVE' or state.get('pending') or j.get('toggle'):
            out.update(state='REVIEW' if phase in ('REVIEW','HOLD') else 'CHECKING',reason='JOURNAL_NOT_ACTIVE');return out
        need(j.get('admitted') is True and j.get('lease_attempted') is True and bool(OID.fullmatch(j.get('lease_id') or '')) and guard_ok(j,state) and state.get('activation_nonce')==w['nonce'],'JOURNAL_ADMISSION')
        if not event or event['kind']!='ACTIVE':
            out.update(state='UNCONFIRMED',reason='NO_CURRENT_ACTIVE_READBACK');return out
        out.update(last_verified=int(event['verified']),lease_until_estimate=event['expires'])
        if event['expires']<=now:
            out.update(state='UNCONFIRMED',reason='LEASE_ESTIMATE_EXPIRED');return out
        out.update(state='ACTIVE_READBACK',reason='LAST_READBACK')
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,StopIteration,subprocess.SubprocessError) as e:
        out.update(state='REVIEW',reason=code(e))
    return out
def publish(d):
    st=REPORT.parent.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'REPORT_DIRECTORY')
    fd,tmp=tempfile.mkstemp(dir=REPORT.parent,prefix='.status-')
    try:
        with os.fdopen(fd,'w') as f:
            os.fchmod(f.fileno(),0o644);json.dump(d,f,sort_keys=True);f.flush();os.fsync(f.fileno())
        os.replace(tmp,REPORT)
    finally:Path(tmp).unlink(missing_ok=True)
if __name__=='__main__':
    try:
        need(os.geteuid()==0,'ROOT_REQUIRED')
        need(sys.argv[1:] in (['--sample'],['--publish']),'MODE')
        d=sample()
        if sys.argv[1:]==['--publish']:publish(d)
        print('R81_DDOS_PANEL_STATUS='+json.dumps(d,sort_keys=True),flush=True)
    except Exception as e:print('R81_DDOS_PANEL_STATUS_REVIEW='+code(e),flush=True);sys.exit(1)
