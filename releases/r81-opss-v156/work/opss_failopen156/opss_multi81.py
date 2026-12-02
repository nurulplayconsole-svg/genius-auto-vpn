"""OPSS-only transition of the already registered exact WARP overlay to two tuples.
This module is called by the existing R55 worker under its authenticated Store lock.
No profile registration, connection flush, base firewall edits, or fleet-wide change.
"""
import copy, hashlib, http.client, ipaddress as ip, json, os, re, socket, ssl, stat, struct, subprocess, time
from pathlib import Path
import ddos_active81_legacy as old

l,c,p,s,pre,policy,stage=old.l,old.c,old.p,old.s,old.pre,old.policy,old.stage
need,OID=old.need,old.OID
PEER=old.PEER
TCP=old.PILOT_TARGET
UDP='74.125.250.129'
PORT=19302
HOST='stun.l.google.com'
TTL=old.TTL
ROOT=Path(__file__).resolve().parent
AUTH=ROOT/'opss-pair-request.json'
SIDE='r81-opss-pair.json'
HEX=re.compile(r'[0-9a-f]{32}\Z')
PHASES={'STAGING','READY','ACTIVE','ROLLBACK','ROLLED_BACK','REVIEW','EXPANDING','CONTRACTING'}
# Operator authorizes only documented Google STUN services, never arbitrary
# DNS results from the discovery catalog. Both existing selectors stay fixed.
EXTRA_AUTH=ROOT/'opss-extra-authorization.json'
LEGACY_HOSTS=('stun1.l.google.com','stun2.l.google.com')
HTTPS_HOST='ip.hetzner.com'
EXTRA_HOSTS=(*LEGACY_HOSTS,HTTPS_HOST)
HTTPS_PATHS={HTTPS_HOST:'/', 'ident.me':'/', 'tnedi.me':'/', 'ifconfig.me':'/ip', 'api.ip.sb':'/ip'}
CATALOG_HOSTS=tuple(h for h in HTTPS_PATHS if h!=HTTPS_HOST)
VERIFIED_HOSTS=('api.seeip.org', 'ip.seeip.org', 'ip.me')
HTTPS_PATHS.update({h:'/' for h in VERIFIED_HOSTS})
VERIFIED_AUTH=ROOT/'opss-catalog-verified-v2.json'
RECOVERY_AUTH=ROOT/'opss-pair-recovery-v1.json'
RECOVERY_ATTEMPT='r81-opss-pair-recovery-attempt.json'
RECOVERY_SECONDS=600
RECOVERY_HOUR=3600
RECOVERY_LIMIT=3
CATALOG_AUTH=ROOT/'opss-catalog-expansion.json'
ALL_HOSTS=(*EXTRA_HOSTS,*CATALOG_HOSTS,*VERIFIED_HOSTS)

CATALOG=Path('/var/lib/genius-r81-ddos-discovery/catalog.json')

def service(host):
    need(host in ALL_HOSTS,'EXTRA_HOST')
    return ('tcp',443) if host in HTTPS_PATHS else ('udp',PORT)

MAX_EXTRA=7 # preserve the V142 live capacity; expanding candidate pool is not expanding rule budget
ATTEMPT='r81-opss-extra-attempt.json'
RETRY_SECONDS=600
LEGACY_RETRY_SECONDS=900
BATCH_START_BUDGET=120
MIN_EXISTING_LEASE=300
QUEUE=Path("/run/genius-r81-opss-catalog/ready.json")

def extra_entries(d):
    rows=d.get('extra',[]) if d else []
    need(type(rows) is list and len(rows)<=MAX_EXTRA,'EXTRA_SCOPE')
    seen={TCP,UDP};hosts=set()
    for r in rows:
        need(type(r) is dict and set(r)=={'host','address'} and r['host'] in ALL_HOSTS and r['host'] not in hosts,'EXTRA_ENTRY')
        hosts.add(r['host'])
        a=ip.IPv4Address(r['address'])
        need(str(a)==r['address'] and a.is_global and not a.is_multicast and r['address'] not in seen,'EXTRA_ADDRESS')
        seen.add(r['address'])
    return rows

def entries(d):
    return [(TCP,'tcp',443,c.HOST),(UDP,'udp',PORT,HOST)]+[(r['address'],*service(r['host']),r['host']) for r in extra_entries(d)]

def targets(d):return [r[0] for r in entries(d)]
def extra_prefix(r):return 'ex'+hashlib.sha256(r['address'].encode()).hexdigest()[:10]
def extra_labels(j,d):return [k for k in definitions(j,d) if k.startswith('ex')]

def read_authorization(path):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=4096,'EXTRA_AUTH_FILE')
        raw=f.read(4097);need(len(raw)<=4096,'EXTRA_AUTH_SIZE')
        return json.loads(raw)

def recovery_auth(req,d):
    # Root-authorized bounded retry of the same previously approved pair.
    # This does not authorize any new selector or bypass live topology checks.
    try:
        a=auth(req)
        q=read_authorization(RECOVERY_AUTH)
        return bool(a and d['phase']=='ROLLED_BACK' and d['schema']==1 and
                    d['nonce']==a['nonce'] and d['digest']==req['digest'] and
                    d['peer']==PEER and not d['ids'] and not d['leases'] and
                    d['pending'] is None and
                    set(q)=={'schema','peer','digest','pair_nonce','created'} and
                    q['schema']==1 and q['peer']==PEER and q['digest']==req['digest'] and
                    q['pair_nonce']==a['nonce'] and type(q['created']) is int and
                    0<q['created']<=time.time()+2)
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        return False

def recovery_slot(store,d,commit=False):
    # Persist the attempt before changing the legacy admission; never clear
    # a rollback sidecar or bypass an ambiguous journal after a lost reply.
    q=old.Journal(store.d/RECOVERY_ATTEMPT)
    past=q.load()
    now=int(time.time())
    times=[]
    if past is not None:
        need(set(past)=={'schema','nonce','times'} and past['schema']==1 and
            past['nonce']==d['nonce'] and isinstance(past['times'],list) and
            len(past['times'])<=RECOVERY_LIMIT and
            all(type(t) is int and 0<t<=now for t in past['times']) and
            sorted(set(past['times']))==past['times'],'PAIR_RECOVERY_ATTEMPT_STATE')
        times=[t for t in past['times'] if now-t<RECOVERY_HOUR]
    if len(times)>=RECOVERY_LIMIT or (times and now-times[-1]<RECOVERY_SECONDS):
        return False
    if commit:q.save({'schema':1,'nonce':d['nonce'],'times':[*times,now]})
    return True

def catalog_auth(req,d):
    try:
        a=read_authorization(CATALOG_AUTH)
        return bool(set(a)=={'schema','peer','digest','pair_nonce','hosts','max_extra','created'} and
            a['schema']==1 and a['peer']==PEER and a['digest']==req['digest'] and a['pair_nonce']==d['nonce'] and
            a['hosts']==list(CATALOG_HOSTS) and type(a['max_extra']) is int and a['max_extra']==MAX_EXTRA and
            type(a['created']) is int and 0<a['created']<=time.time()+2)
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return False


def verified_auth(req,d):
    if not catalog_auth(req,d):return False
    try:
        a=read_authorization(VERIFIED_AUTH)
        return bool(set(a)=={'schema','peer','digest','pair_nonce','hosts','max_extra','created'} and
            a['schema']==1 and a['peer']==PEER and a['digest']==req['digest'] and a['pair_nonce']==d['nonce'] and
            a['hosts']==list(VERIFIED_HOSTS) and type(a['max_extra']) is int and a['max_extra']==MAX_EXTRA and
            type(a['created']) is int and 0<a['created']<=time.time()+2)
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return False

def extra_auth(req,d):
    try:
        a=read_authorization(EXTRA_AUTH)
        rows=extra_entries(d)
        valid=(set(a)=={'schema','peer','digest','pair_nonce','hosts','created'} and
            a['schema']==1 and a['peer']==PEER and a['digest']==req['digest'] and a['pair_nonce']==d['nonce'] and
            a['hosts'] in (list(LEGACY_HOSTS),list(EXTRA_HOSTS)) and
            type(a['created']) is int and 0<a['created']<=time.time()+2)
        if not valid:return False
        enabled=catalog_auth(req,d)
        if len(rows)>(MAX_EXTRA if enabled else 1):return False
        hosts=set(a['hosts'])|(set(CATALOG_HOSTS) if enabled else set())
        if enabled and verified_auth(req,d):hosts.update(VERIFIED_HOSTS)
        return all(r['host'] in hosts for r in rows)
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return False

def dns4(host):
    need(host in ALL_HOSTS,'EXTRA_HOST')
    proto,port=service(host)
    rs={v[4][0] for v in socket.getaddrinfo(host,port,socket.AF_INET,socket.SOCK_DGRAM if proto=='udp' else socket.SOCK_STREAM)}
    need(1<=len(rs)<=16 and all(ip.IPv4Address(a).is_global and not ip.IPv4Address(a).is_multicast for a in rs),'EXTRA_DNS')
    return rs

def stun_binding(address,timeout=2.0):
    """Bounded public STUN Binding check, not a client WARP egress test."""
    try:
        a=ip.IPv4Address(address)
        if not a.is_global or a.is_multicast:return False
        tx=os.urandom(12);cookie=0x2112a442
        msg=struct.pack('!HHI12s',1,0,cookie,tx)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout);sock.connect((address,PORT))
            sock.send(msg);raw=sock.recv(1024)
        if len(raw)<20:return False
        typ,n,magic,rid=struct.unpack('!HHI12s',raw[:20])
        if typ!=0x0101 or n!=len(raw)-20 or n%4 or magic!=cookie or rid!=tx:return False
        pos=20
        while pos<len(raw):
            if pos+4>len(raw):return False
            k,num=struct.unpack('!HH',raw[pos:pos+4]);start=pos+4
            if start+num>len(raw):return False
            if k==0x0020 and num==8 and raw[start:start+2]==b'\0\1':
                port=struct.unpack('!H',raw[start+2:start+4])[0]^(cookie>>16)
                mapped=ip.IPv4Address(struct.unpack('!I',raw[start+4:start+8])[0]^cookie)
                if port and mapped.is_global and not mapped.is_multicast:return True
            pos=start+((num+3)//4)*4
        return False
    except (OSError,ValueError,struct.error):return False

def https_response(address,host=HTTPS_HOST,prefix=()):
    """Use the documented curl client; require authenticated HTTP 200 and one public IPv4.
    A service response from this host is not proof of downstream WARP egress.
    """
    try:
        a=ip.IPv4Address(address)
        if host not in HTTPS_PATHS or str(a)!=address or not a.is_global or a.is_multicast:
            return 'HTTPS_SCOPE'
        cmd=[*prefix,'/usr/bin/curl','-q','--ipv4','--noproxy','*',
             '--proto','=https','--cacert','/etc/ssl/certs/ca-certificates.crt',
             '--connect-timeout','3','--max-time','8','--max-filesize','64',
             '--silent','--show-error','--fail','--resolve',host+':443:'+address,
             *(['--user-agent','GENIUS-Operator-IPcheck/81'] if host=='api.ip.sb' else []),'--output','-','--write-out','\n%{http_code}','https://'+host+HTTPS_PATHS[host]]
        result=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C'},timeout=10,check=False)
        if result.returncode!=0:return 'CURL_EXIT_'+str(result.returncode)
        data,sep,status=result.stdout.rpartition(b'\n')
        if not sep or status!=b'200':return 'HTTP_STATUS_REVIEW'
        if len(data)>64:return 'BODY_SIZE_REVIEW'
        try:v=ip.IPv4Address(data.decode('ascii').strip())
        except (ValueError,UnicodeError):return 'BODY_IPV4_REVIEW'
        return 'PASS' if v.is_global and not v.is_multicast else 'BODY_NONPUBLIC'
    except subprocess.TimeoutExpired:return 'CURL_TIMEOUT'
    except (OSError,ValueError,TypeError):return 'HTTPS_PROBE_REVIEW'

def https_check(address,host=HTTPS_HOST):
    return https_response(address,host)=='PASS'

def https_catalog_ok(address,host=HTTPS_HOST):
    # Known-collision screening only; DNS/TLS never prove global exclusivity.
    try:
        with os.fdopen(os.open(CATALOG,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            st=os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=4*1024*1024,'EXTRA_CATALOG')
            data=json.load(f)
        now=time.time()
        need(data.get('schema')==1 and data.get('activation')=='NOT_ACTIVE' and data.get('route_writes')==0 and
             type(data.get('updated')) is int and 0<=now-data['updated']<=3600,'EXTRA_CATALOG_STALE')
        plan=data['planning'];coverage=plan['coverage'];rows=coverage['rows']
        need(plan.get('status')=='CANDIDATES_ONLY' and type(rows) is list and 0<len(rows)<=2048 and
             coverage.get('observed_hosts')==coverage.get('total_hosts')==len(rows),'EXTRA_CATALOG_ROWS')
        found=False
        for row in rows:
            need(type(row.get('observed_at')) is int and 0<=now-row['observed_at']<=3600,'EXTRA_CATALOG_ROW_STALE')
            if address not in row.get('ipv4',[]):continue
            if row['host']!=host:return False
            found=(row.get('dns_status')=='OK' and row.get('ipv4')==[address] and
                not row.get('genius_prefix_overlap') and not row.get('genius_port_overlap') and
                type(row.get('observed_at')) is int and 0<=now-row['observed_at']<=3600)
        return found
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return False

def discover_extra():
    out=[];seen={TCP,UDP}
    for h in (HTTPS_HOST,*LEGACY_HOSTS):
        try:rs=dns4(h)
        except (OSError,ValueError):continue
        if h in HTTPS_PATHS and len(rs)!=1:continue
        for a in sorted(rs):
            if a not in seen:
                out.append({'host':h,'address':a});seen.add(a);break
    return out[:3]

def discover_catalog(existing):
    # The 5-second VPS observer provides hints only. Actual admission always
    # repeats current DNS, catalog, TLS, policy and router proofs below.
    try:
        with os.fdopen(os.open(QUEUE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            st=os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=8192,'QUEUE_FILE')
            q=json.load(f)
        need(type(q) is dict and set(q)=={'schema','created','catalog_sha256','catalog_hosts','candidates','routing_authority','status'} and q['schema']==1 and q['routing_authority'] is False and q['status']=='CANDIDATES_ONLY' and type(q['created']) is int and 0<=time.time()-q['created']<=20 and re.fullmatch('[0-9a-f]{64}',q['catalog_sha256']),'QUEUE_STALE')
        rows=q['candidates'];need(type(rows) is list and len(rows)<=len(CATALOG_HOSTS+VERIFIED_HOSTS),'QUEUE_ROWS')
        seen={TCP,UDP}|{r['address'] for r in existing};hosts={r['host'] for r in existing};out=[]
        for r in rows:
            need(type(r) is dict and set(r)=={'host','address'} and r['host'] in CATALOG_HOSTS+VERIFIED_HOSTS,'QUEUE_ENTRY')
            a=ip.IPv4Address(r['address']);need(str(a)==r['address'] and a.is_global and not a.is_multicast,'QUEUE_ADDRESS')
            if r['host'] not in hosts and r['address'] not in seen:
                out.append(r);seen.add(r['address']);hosts.add(r['host'])
        return out
    except (OSError,ValueError,KeyError,TypeError,AttributeError):return []

def auth(req):
    # Private root authorization, scoped to the existing registered identity.
    try:
        fd=os.open(AUTH,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=4096,'PAIR_AUTH_FILE')
            d=json.load(f)
        need(set(d)=={'schema','peer','digest','legacy_nonce','nonce','target','port','created'} and
             d['schema']==1 and d['peer']==PEER and d['digest']==req['digest'] and d['target']==UDP and
             d['port']==PORT and HEX.fullmatch(d['nonce']) and HEX.fullmatch(d['legacy_nonce']) and
             type(d['created']) is int and 0<d['created']<=time.time()+2,'PAIR_AUTH')
        a=req.get('continuous')
        return d if a and req.get('enabled') and d['legacy_nonce']==a['nonce'] else None
    except (OSError,ValueError,KeyError,TypeError):return None

def definitions(j,d=None):
    by={a['label']:a for a in j['items']}
    tag=j['tag'];g=(j.get('production_live') or {}).get('guard')
    need(g and g.get('id') and g.get('attempted') and
         all(g.get(k)==old.guard_spec(j)[k] for k in ('label','path','match')),'PAIR_GUARD')
    out={}
    def clone(label,suffix,anchor=None,updates=None,prefix='stun'):
        a=by[label];f=dict(a['match']);f.update(updates or {})
        name=prefix+'-'+suffix
        f['comment']=tag+'-'+name
        out[name]={'label':name,'path':a['path'],'match':f,'before':by[anchor]['id'] if anchor else None}
    dst=UDP+'/32';fields={'dst-address':dst,'protocol':'udp','dst-port':str(PORT)}
    clone('route','route',updates={'dst-address':dst})
    clone('blackhole','blackhole',updates={'dst-address':dst})
    clone('mark','mark','mark',fields)
    clone('nat','nat','nat',fields)
    clone('guard','guard','guard',fields)
    clone('guard','failclosed','guard',fields)
    out['stun-failclosed']['match'].pop('dst-address-list')
    clone('return-counter','return','return-drop',{'src-address':dst,'protocol':'udp','src-port':str(PORT)})
    for r in extra_entries(d):
        dst=r['address']+'/32';pr=extra_prefix(r)
        proto,port=service(r['host'])
        fields={'dst-address':dst,'protocol':proto,'dst-port':str(port)}
        clone('route','route',updates={'dst-address':dst},prefix=pr)
        clone('blackhole','blackhole',updates={'dst-address':dst},prefix=pr)
        clone('mark','mark','mark',fields,pr)
        clone('nat','nat','nat',fields,pr)
        clone('guard','guard','guard',fields,pr)
        clone('guard','failclosed','guard',fields,pr)
        out[pr+'-failclosed']['match'].pop('dst-address-list')
        clone('return-counter','return','return-drop',{'src-address':dst,'protocol':proto,'src-port':str(port)},pr)
    return out

def side(store):
    return old.Journal(store.d/SIDE)

def verify_state(d,j,req):
    keys={'schema','peer','binding','digest','nonce','phase','ids','leases','pending','main','ever'}
    need(isinstance(d,dict) and ((d.get('schema')==1 and set(d)==keys) or (d.get('schema')==2 and set(d)==keys|{'extra','extra_epoch'}) or (d.get('schema')==3 and set(d)==keys|{'extra','extra_epoch','change'})),'PAIR_STATE_SCHEMA')
    defs=definitions(j,d)
    need((d['schema']==1 or (bool(extra_entries(d)) and type(d['extra_epoch']) is int and 0<d['extra_epoch']<=time.time()+2)) and
         d['schema'] in (1,2,3) and d['peer']==PEER and d['binding']==j['binding'] and d['digest']==req['digest'] and
         HEX.fullmatch(d['nonce']) and d['phase'] in PHASES,'PAIR_STATE')
    if d['schema']==3:
        q=d['change']
        need(type(q) is dict and set(q)=={'address'} and q['address'] in {r['address'] for r in extra_entries(d)} and d['phase'] in ('EXPANDING','CONTRACTING'),'EXTRA_TRANSITION')
    elif d['schema']==2 and d['phase'] in ('EXPANDING','CONTRACTING'):
        need(len(extra_entries(d))==1,'EXTRA_LEGACY_TRANSITION')
    need(isinstance(d['ids'],dict) and set(d['ids'])<=set(defs) and
         all(isinstance(v,str) and OID.fullmatch(v) for v in d['ids'].values()),'PAIR_IDS')
    allids=[(a['path'],a['id'].upper()) for a in j['items']+[j['production_live']['guard']]]
    allids += [(defs[k]['path'],v.upper()) for k,v in d['ids'].items()]
    need(len(allids)==len(set(allids)),'PAIR_ID_COLLISION')
    need(isinstance(d['leases'],dict) and set(d['leases'])<=set(targets(d)) and
         all(isinstance(v,str) and OID.fullmatch(v) for v in d['leases'].values()) and
         len({v.upper() for v in d['leases'].values()})==len(d['leases']),'PAIR_LEASE_IDS')
    need(isinstance(d['ever'],list) and len(d['ever'])==len(set(d['ever'])) and set(d['ever'])<=set(targets(d)),'PAIR_EVER')
    need(isinstance(d['main'],list) and len(d['main'])==len(targets(d)),'PAIR_MAIN')
    need(d['pending'] is None or isinstance(d['pending'],dict),'PAIR_PENDING')
    if d['phase']=='ROLLED_BACK':need(not d['ids'] and not d['leases'] and d['pending'] is None,'PAIR_ROLLBACK_STATE')
    return defs

def object_for(j,d,label):
    if label in definitions(j,d):
        a=dict(definitions(j,d)[label]);a['id']=d['ids'].get(label);a['attempted']=a['id'] is not None
        return a
    if label=='failclosed':return j['production_live']['guard']
    return next(a for a in j['items'] if a['label']==label)

def without_change(d):
    if not d or d.get('schema')!=3:return None
    return {'extra':[r for r in extra_entries(d) if r['address']!=d['change']['address']]}

def allowed(j,d=None):
    return ','.join(sorted(a+'/32' for a in targets(d)))

def lease_add(j,target):
    tag=j['tag']+'-lease'
    return p.cmd(l.AL,'add',{'list':tag,'comment':tag,'address':target+'/32','timeout':str(TTL)+'s'})

def pending_words(j,d):
    q=d['pending']
    if not q:return None
    op=q.get('op');label=q.get('label')
    if op=='add':
        need(set(q)=={'op','label'} and label in definitions(j,d) and label not in d['ids'],'PAIR_ADD')
        a=object_for(j,d,label);f=dict(a['match'],disabled='yes')
        if a['before']:f['place-before']=a['before']
        return p.cmd(a['path'],'add',f)
    if op=='remove':
        need(set(q)=={'op','label'} and label in d['ids'],'PAIR_REMOVE')
        a=object_for(j,d,label);return p.cmd(a['path'],'remove',{'.id':a['id']})
    if op=='toggle':
        need(set(q)=={'op','label','disabled'} and type(q['disabled']) is bool and
             label in set(d['ids'])|{'mark','failclosed'},'PAIR_TOGGLE')
        a=object_for(j,d,label);return p.cmd(a['path'],'set',{'.id':a['id'],'disabled':'yes' if q['disabled'] else 'no'})
    if op=='peer':
        need(set(q)=={'op','union'} and type(q['union']) is bool,'PAIR_PEER')
        a=object_for(j,d,'peer')
        return p.cmd(a['path'],'set',{'.id':a['id'],'allowed-address':allowed(j,d) if q['union'] else TCP+'/32'})
    if op=='peer_extra':
        need(set(q)=={'op','extended'} and type(q['extended']) is bool and d['schema'] in (2,3),'EXTRA_PEER')
        a=object_for(j,d,'peer')
        return p.cmd(a['path'],'set',{'.id':a['id'],'allowed-address':allowed(j,d if q['extended'] else without_change(d))})
    if op=='lease-add':
        need(set(q)=={'op','target'} and q['target'] in targets(d) and q['target'] not in d['leases'],'PAIR_GRANT')
        return lease_add(j,q['target'])
    if op=='lease-remove':
        need(set(q)=={'op','target'} and q['target'] in d['leases'],'PAIR_REVOKE')
        return p.cmd(l.AL,'remove',{'.id':d['leases'][q['target']]})
    raise ValueError('PAIR_PENDING_OP')

def read_commands(j,b,d=None):
    out=old.read_commands(j,b)
    def collect(path,fields,q=()):
        out.add(old.read_key(old.query(path,fields,q)));return []
    for label in definitions(j,d):
        a=object_for(j,d or {'ids':{}},label)
        s.row(collect,a)
    p.rows(collect,c.ROUTE,'dst-address,gateway,immediate-gw,routing-table,disabled,active,dynamic,connect')
    p.rows(collect,c.MANGLE,'chain,new-routing-mark,routing-mark,disabled,dynamic',['=all='])
    for target,proto,port,_ in entries(d):
        for v in (target,target+':'+str(port)):
            p.rows(collect,'/ip/firewall/connection/','protocol,dst-address,dst-port',['?protocol='+proto,'?dst-address='+v])
    return out

def permit(store,b,w):
    if not b or b.get('ip')!=PEER or not w:return False
    try:
        j,_,req=old.load(store,b)
        if j is None:return old.permit(store,b,w)
        d=side(store).load()
        if d is None:
            if w[0].endswith('/print') and auth(req):
                return old.read_key(w) in read_commands(j,b) or old.permit(store,b,w)
            return old.permit(store,b,w)
        verify_state(d,j,req)
        if d['phase']=='ROLLED_BACK':
            if w[0].endswith('/print') and recovery_auth(req,d):
                return old.read_key(w) in read_commands(j,b) or old.permit(store,b,w)
            return old.permit(store,b,w)
        if w[0].endswith('/print'):
            return old.read_key(w) in read_commands(j,b,d) or old.permit(store,b,w)
        if w!=pending_words(j,d):return False
        q=d['pending'];op=q['op']
        # Cleanup never requires ongoing new authority; enabling does.
        cleanup=op in ('remove','lease-remove') or op=='toggle' and q['disabled'] or op=='peer' and not q['union'] or op=='peer_extra' and not q['extended']
        if cleanup:return True
        a=auth(req)
        extra_write=((op=='peer' and d['schema'] in (2,3) and q['union']) or op=='peer_extra' or str(q.get('label','')).startswith('ex') or q.get('target') not in (None,TCP,UDP))
        return bool(a and a['nonce']==d['nonce'] and old.independent_ready(b) and
                    d['phase'] in ('STAGING','READY','ACTIVE','EXPANDING') and (not extra_write or extra_auth(req,d)))
    except (ValueError,KeyError,TypeError,AttributeError,OSError,StopIteration):return False

def normalized(a):
    # Existing exact verifier handles blackhole switch normalization only
    # under this canonical label. UDP's schema is otherwise identical.
    if a['label'].endswith('-blackhole'):return dict(a,label='blackhole')
    return a

def checked(reader,a,disabled=None):
    r=l.checked(reader,normalized(a),disabled)
    need(a['id'] is not None and r['.id']==a['id'],'PAIR_OBJECT_ID')
    return r

def peer_row(reader,j,union=None,d=None):
    a=next(a for a in j['items'] if a['label']=='peer')
    r=s.row(reader,a)
    need(r and not p.switch_set(r,'disabled'),'PAIR_PEER_DISABLED')
    try:addrs={str(ip.IPv4Network(x.strip())) for x in r['allowed-address'].split(',')}
    except (AttributeError,KeyError,ValueError):raise ValueError('PAIR_PEER_ALLOWED') from None
    before={TCP+'/32'};base=before|{UDP+'/32'};after={x+'/32' for x in targets(d)}
    possible=(before,base,after) if not d or d.get('schema')!=3 else (after,{x+'/32' for x in targets(without_change(d))})
    need(addrs in possible and (union is None or (addrs==after if union else addrs==before)),'PAIR_PEER_ALLOWED')
    need(l.identity(a,dict(r,**{'allowed-address':TCP+'/32'})),'PAIR_PEER_IDENTITY')
    return r,addrs==after

def candidate(reader,b,j,desired,extra_ids,d=None):
    need(old.independent_ready(b),'PAIR_BASE_NOT_READY')
    # Current root plan, not discovery catalog authority.
    ports=old.port_config81.current_ports()
    nets=tuple(ip.IPv4Network(n) for n in desired)
    need(nets and all(not any(ip.IPv4Address(t) in n for n in nets) for t in targets(d)) and
         not ({443,PORT}&set(ports)),'PAIR_GENIUS_POLICY_CONFLICT')
    need(l.resolve4(c.HOST)==TCP,'PAIR_TCP_DNS_DRIFT')
    dns={x[4][0] for x in socket.getaddrinfo(HOST,PORT,socket.AF_INET,socket.SOCK_DGRAM)}
    need(UDP in dns and len(dns)<=16,'PAIR_STUN_DNS_DRIFT')
    pi=stage.prefix_items(7,b);po=stage.port_items(b)['objects']
    live=pre.net4([a['fields']['dst-address'] for a in pi if a['kind']=='ROUTE' and a['fields']['dst-address']!='0.0.0.0/0'])
    need(not any(ip.IPv4Address(t) in n for n in live for t in targets(d)),'PAIR_GENIUS_LIVE_CONFLICT')
    endpoint=j['args'][3];dev,src=j['args'][-3:-1]
    need(all(t!=endpoint and ip.IPv4Address(t) not in ip.IPv4Network(src) for t in targets(d)),'PAIR_SCOPE')
    _,wan=p.topology(reader,endpoint);scopes=pre.owned_scopes(b,reader)
    need(set(scopes)=={(dev,ip.IPv4Network(src))} and not pre.live_scope_summary(scopes,reader,wan)['source_network_blockers'],'PAIR_SCOPE_DRIFT')
    lists={}
    for r in p.rows(reader,l.AL,'list,address,disabled,dynamic,invalid'):
        if not p.switch_set(r,'disabled'):lists.setdefault(r.get('list'),[]).append(r)
    owned={a['id'] for a in pi if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting'}
    owned.update(a['row']['.id'] for a in po if a['kind']=='MANGLE' and a['fields'].get('chain')=='prerouting')
    ours={a['id'] for a in j['items'] if a['path']==c.MANGLE}|set(extra_ids)
    foreign=[r for r in p.rows(reader,c.MANGLE,policy.RULE_FIELDS,['=all=']) if r.get('.id') not in ours]
    reports=policy.analyze(foreign,owned,scopes,[(h,proto,port,ip.IPv4Network(t+'/32'),False) for t,proto,port,h in entries(d)],lists)
    need(len(reports)==len(targets(d)) and all(r['possible_overlap']==0 for r in reports),'PAIR_FOREIGN_MANGLE_DRIFT')
    need(not any(r.get('action')=='fasttrack-connection' and not p.switch_set(r,'disabled') for r in c.rules(reader,c.FILTER)),'PAIR_FASTTRACK_DRIFT')
    need(not any(not p.switch_set(r,'disabled') for r in c.rules(reader,c.RAW)),'PAIR_RAW_DRIFT')

class Pair:
    def __init__(self,store,base,call,desired,port_enabled,guard):
        self.store,self.base,self.call,self.desired,self.port_enabled,self.guard=store,base,call,tuple(desired),port_enabled,guard
        self.j,self.legacy_journal,self.req=old.load(store,base)
        need(self.j is not None,'PAIR_LEGACY')
        self.journal=side(store);self.d=self.journal.load()
        self.rows={};self.fallback=None
        self.by={a['label']:a for a in self.j['items']}
        self.defs=definitions(self.j,self.d)
        self.isp_failover=old.isp_failover(self.req)

    def reader(self,path,fields,q=()):
        self.guard();return self.call(old.query(path,fields,q))
    def a(self,label):return object_for(self.j,self.d,label)
    def save(self):
        verify_state(self.d,self.j,self.req);self.journal.save(self.d)
    def phase(self,value):self.d['phase']=value;self.save()
    def authority(self):
        a=auth(old.request() or {})
        need(a and a['nonce']==self.d['nonce'],'PAIR_AUTH_REVOKED')
    def mutate(self,q):
        self.guard();need(self.d['pending'] is None,'PAIR_PENDING')
        self.d['pending']=q;self.save()
        self.call(pending_words(self.j,self.d))
    def finish(self):
        self.d['pending']=None;self.save()
    def static_read(self,label):
        return checked(self.reader,self.a(label))
    def toggle(self,label,disabled):
        a=self.a(label);r=checked(self.reader,a)
        if c.disabled_flag(r)[0] is disabled:return
        self.mutate({'op':'toggle','label':label,'disabled':disabled})
        # Dependent RouterOS rules may settle briefly after enabling.
        for attempt in range(5):
            try:checked(self.reader,a,disabled);break
            except ValueError:
                if disabled or attempt==4:raise
                time.sleep(.4)
        self.finish()
    def edit_peer(self,union):
        _,current=peer_row(self.reader,self.j,d=self.d)
        if current==union:return
        self.mutate({'op':'peer','union':union})
        peer_row(self.reader,self.j,union,d=self.d);self.finish()
    def add(self,label):
        a=self.a(label);need(not a['id'] and s.row(self.reader,normalized(a)) is None,'PAIR_STATIC_COLLISION')
        self.mutate({'op':'add','label':label})
        r=s.row(self.reader,normalized(a))
        need(r and l.identity(normalized(a),r) and c.disabled_flag(r)[0] is True,'PAIR_ADD_READBACK')
        self.d['ids'][label]=r['.id'];self.finish()
    def remove(self,label):
        a=self.a(label);r=s.row(self.reader,normalized(a))
        if r:
            checked(self.reader,a,True)
            self.mutate({'op':'remove','label':label})
            need(s.row(self.reader,normalized(a)) is None,'PAIR_REMOVE_READBACK')
        del self.d['ids'][label];self.finish()
    def lease_rows(self,allow_pending=False):
        tag=self.j['tag']+'-lease'
        rs=p.rows(self.reader,l.AL,'list,address,comment,dynamic,disabled,invalid,timeout',['?list='+tag])
        need(len(rs)<=len(targets(self.d)),'PAIR_LEASE_COUNT')
        out={};seen=set()
        for r in rs:
            target=str(ip.IPv4Network(r['address'],strict=False).network_address)
            need(target in targets(self.d) and target not in out and ip.IPv4Network(r['address'],strict=False).prefixlen==32,'PAIR_FOREIGN_LEASE')
            k=self.d['leases'].get(target);q=self.d['pending']
            need(k==r.get('.id') or (k is None and allow_pending and q=={'op':'lease-add','target':target}),'PAIR_LEASE_ID')
            # Reuse the previously verified exact dynamic timeout semantics.
            jo=dict(self.j,args=[*self.j['args'][:-1],target],lease_id=k)
            need(l.lease_identity(jo,r,TTL),'PAIR_LEASE_SHAPE')
            oid=r['.id'].upper()
            need(oid not in seen and not any(v.upper()==oid for t,v in self.d['leases'].items() if t!=target),'PAIR_LEASE_ID_REUSE')
            out[target]=r;seen.add(oid)
        return out
    def revoke(self,target):
        rows=self.lease_rows()
        if target in rows:
            self.mutate({'op':'lease-remove','target':target})
            need(target not in self.lease_rows(),'PAIR_LEASE_REMOVE')
        self.d['leases'].pop(target,None);self.finish()
    def recover(self):
        q=self.d['pending']
        if q is None:return
        op=q['op'];label=q.get('label')
        # Lost add replies are not adopted. Timed leases expire; inert static
        # rows require review if an exact acknowledged ID is unavailable.
        if op=='add':
            need(s.row(self.reader,normalized(self.a(label))) is None,'PAIR_UNCONFIRMED_STATIC_ADD')
        elif op=='remove':
            a=self.a(label);r=s.row(self.reader,normalized(a))
            if r:checked(self.reader,a,True)
            else:self.d['ids'].pop(label)
        elif op=='toggle':checked(self.reader,self.a(label))
        elif op in ('peer','peer_extra'):peer_row(self.reader,self.j,d=self.d)
        elif op=='lease-add':
            need(q['target'] not in self.lease_rows(True),'PAIR_UNCONFIRMED_LEASE_WAIT')
        elif op=='lease-remove':
            if q['target'] not in self.lease_rows():self.d['leases'].pop(q['target'],None)
        else:raise ValueError('PAIR_PENDING_OP')
        self.finish()
    def candidate(self,base_only=False):
        ids=[v for k,v in self.d['ids'].items() if k.endswith('-mark')]
        candidate(self.reader,self.base,self.j,self.desired,ids,None if base_only else self.d)
        if not base_only and extra_entries(self.d):
            need(extra_auth(self.req,self.d),'EXTRA_AUTH_REVOKED')
            for row in extra_entries(self.d):
                rs=dns4(row['host'])
                need(row['address'] in rs,'EXTRA_DNS_DRIFT')
                if row['host'] in HTTPS_PATHS:
                    need(rs=={row['address']} and (https_catalog_ok(row['address']) if row['host']==HTTPS_HOST else https_catalog_ok(row['address'],row['host'])),'EXTRA_HTTPS_CATALOG_REVIEW')
    def grant(self,target):
        self.authority();self.candidate()
        need(target not in self.lease_rows(),'PAIR_LEASE_EXISTS')
        self.proof()
        if target!=TCP and target not in self.d['ever']:
            _,proto,port,_=next(x for x in entries(self.d) if x[0]==target)
            self.no_connections(target,proto,port)
        self.authority()
        self.mutate({'op':'lease-add','target':target})
        r=self.lease_rows(True).get(target)
        need(r,'PAIR_LEASE_ADD_READBACK')
        self.d['leases'][target]=r['.id']
        if target not in self.d['ever']:self.d['ever'].append(target)
        self.finish()
    def no_connections(self,target,proto,port):
        for v in (target,target+':'+str(port)):
            need(not p.rows(self.reader,'/ip/firewall/connection/','protocol,dst-address,dst-port',['?protocol='+proto,'?dst-address='+v]),'PAIR_EXISTING_CONNECTION')
    def expected_order(self):
        allold=self.j['items']+([] if self.isp_failover else [self.j['production_live']['guard']])
        groups={(m,ch):[a['id'] for a in rows] for m,ch,rows in c.fence_groups(allold)}
        for label in self.defs:
            a=self.a(label)
            if a['path'] not in c.MENUS or (self.isp_failover and label.endswith('-failclosed')):continue
            key=(a['path'],a['match']['chain']);ls=groups[key];anchor=a['before']
            need(anchor in ls,'PAIR_ORDER_ANCHOR')
            ls.insert(ls.index(anchor),a['id'])
        return groups
    def proof(self):
        need(set(self.d['ids'])==set(self.defs),'PAIR_OBJECTS_INCOMPLETE')
        for a in self.j['items']:
            if a['label']=='peer':continue
            checked(self.reader,a,None if a['path']==c.TABLE else False)
        checked(self.reader,self.j['production_live']['guard'],self.isp_failover)
        for label in self.defs:checked(self.reader,self.a(label),self.isp_failover and label.endswith('-failclosed'))
        peer,_=peer_row(self.reader,self.j,True,d=self.d)
        need(old.fresh_warp_peer(peer,self.j['args'][3],self.j['args'][4]),'PAIR_HANDSHAKE')
        w=self.by['warp']['match']['name'];t=self.by['table']['match']['name']
        peers=[r for r in p.rows(self.reader,c.PEERS,'interface,disabled') if r.get('interface')==w]
        need(len(peers)==1 and peers[0]['.id']==self.by['peer']['id'],'PAIR_PEER_EXCLUSIVITY')
        owned_marks={self.by['mark']['id']}|{self.a(k)['id'] for k in self.defs if k.endswith('-mark')}
        need(not any(r.get('.id') not in owned_marks and
            (r.get('new-routing-mark')==t or r.get('routing-mark')==t)
            for r in p.rows(self.reader,c.MANGLE,'chain,new-routing-mark,routing-mark,disabled,dynamic',['=all='])),'PAIR_TABLE_REFERENCE')
        for r in p.rows(self.reader,c.ROUTE,'dst-address,gateway,immediate-gw,routing-table,disabled,active,dynamic,connect'):
            if r.get('gateway') in (w,w+'@main') or r.get('immediate-gw')==w:
                owned=r.get('routing-table')==t and r.get('.id') in ({self.by['route']['id']}|{self.a(k)['id'] for k in self.defs if k.endswith('-route')})
                connected=(r.get('routing-table')=='main' and r.get('dst-address')==str(ip.IPv4Interface(self.j['args'][2]).network) and
                    p.switch_set(r,'dynamic') and p.switch_set(r,'connect') and p.switch_set(r,'active') and not p.switch_set(r,'disabled'))
                need(owned or connected,'PAIR_FOREIGN_WARP_ROUTE')
        iface=p.exact_projection(self.reader,'/interface/','name,type,disabled,running','name',w)
        need(iface and iface['.id']==self.by['warp']['id'] and iface.get('type')=='wg' and p.switch_set(iface,'running') and not p.switch_set(iface,'disabled'),'PAIR_WARP_INTERFACE')
        for menu in (c.ROUTE,'/routing/route/'):
            rs=p.rows(self.reader,menu,p.ROUTE_DIAG,['?routing-table='+t])
            need(len(rs)==2*len(targets(self.d)) and all(r.get('routing-table')==t for r in rs),'PAIR_ROUTE_EXCLUSIVITY')
            pairs=[(TCP,self.by['route'],self.by['blackhole']),(UDP,self.a('stun-route'),self.a('stun-blackhole'))]
            pairs += [(r['address'],self.a(extra_prefix(r)+'-route'),self.a(extra_prefix(r)+'-blackhole')) for r in extra_entries(self.d)]
            for target,route,blackhole in pairs:
                r=l.exact.one(rs,'comment',route['match']['comment']);b=l.exact.one(rs,'comment',blackhole['match']['comment'])
                need(r and b and r.get('dst-address')==b.get('dst-address')==target+'/32' and
                     r.get('gateway') in (w,w+'@main') and r.get('immediate-gw')==w and p.switch_set(r,'active') and
                     not any(p.switch_set(r,k) for k in ('disabled','inactive','invalid','unreachable','ecmp')) and
                     p.switch_set(b,'blackhole') and b.get('distance')=='254' and not p.switch_set(b,'disabled'),'PAIR_ROUTE_PROOF')
        need([l.route_paths(self.reader,self.j['args'][3],x) for x in targets(self.d)]==self.d['main'],'PAIR_MAIN_PATH_DRIFT')
        source=l.sole_source(self.reader,self.by)
        expected=self.expected_order()
        for (menu,chain),ids in expected.items():
            rs=c.rules(self.reader,menu)
            live=[r for r in rs if r.get('chain')==chain and not p.switch_set(r,'disabled') and not l.dynamic_safe(rs,r,chain,self.by,source)]
            need([r['.id'] for r in live[:len(ids)]]==ids and all(not p.switch_set(r,'dynamic') and l.invalid_form(r) in ('ABSENT','FALSE') for r in live[:len(ids)]),'PAIR_RULE_ORDER')
            if chain==self.j['tag']+'r':
                need(len([r for r in rs if r.get('chain')==chain])==len(targets(self.d))+1 and
                    [r['.id'] for r in rs if r.get('jump-target')==chain]==[self.by['return-jump']['id']],'PAIR_PRIVATE_CHAIN')
        return True

    def snapshot(self):
        self.rows={}
        for a in self.j['items']+[self.a(x) for x in self.d['ids']]:
            k=old.inert.KINDS.get(a['path'])
            if k:
                r=checked(self.reader,a);self.rows.setdefault(k,{})[a['id']]=r

    project=old.Overlay.project

    def start(self,a,retry=False):
        # Called after normal legacy result and base attestation. Legacy mark
        # and lease are already paused before *any* second-scope mutation.
        if retry:
            need(self.d is not None and recovery_auth(self.req,self.d),'PAIR_RECOVERY_AUTH')
            verify_state(self.d,self.j,self.req)
        else:
            need(self.d is None,'PAIR_ALREADY_STARTED')
        st=self.j['production_live']
        need(st['phase']=='PAUSED' and not self.j['admitted'] and not self.j['lease_attempted'] and self.j['lease_id'] is None and not l.lease_rows(self.reader,self.j),'PAIR_LEGACY_NOT_WITHDRAWN')
        self.d=dict(schema=1,peer=PEER,binding=self.j['binding'],digest=self.req['digest'],nonce=a['nonce'],
                    phase='STAGING',ids={},leases={},pending=None,main=[l.route_paths(self.reader,self.j['args'][3],x) for x in (TCP,UDP)],ever=[])
        need(st.get('main')==self.d['main'][0],'PAIR_LEGACY_MAIN')
        peer_row(self.reader,self.j,False)
        self.candidate()
        self.no_connections(UDP,'udp',PORT)
        # No new object until exact prior absence of every requested label.
        need(all(s.row(self.reader,normalized(self.a(x))) is None for x in self.defs),'PAIR_STATIC_COLLISION')
        self.save()
        for label in self.defs:self.add(label)
        self.edit_peer(True)
        for label in ('stun-route','stun-blackhole','stun-nat','stun-guard','stun-return'):
            self.toggle(label,False)
        self.phase('READY')

    def release_selection(self):
        # Exact journal objects only. Once the address-list leases are absent,
        # the ordinary routing policy handles NEW flows. No broad accept.
        self.recover()
        for label in ['failclosed']+[k for k in self.d['ids'] if k.endswith('-failclosed')]:
            self.toggle(label,True)
        for label in ['mark']+[k for k in self.d['ids'] if k.endswith('-mark')]:
            self.toggle(label,True)
        for target in targets(self.d):self.revoke(target)
        need(not self.lease_rows(),'ISP_FALLBACK_LEASE_REMAINING')

    def pause_warp(self):
        need(self.isp_failover and self.d['phase'] in ('READY','ACTIVE') and set(self.d['ids'])==set(self.defs),'ISP_FALLBACK_STATE')
        self.release_selection()
        self.phase('READY')
        old.emit('PAIR_ISP_FALLBACK',{'peer':PEER,'nonce':self.d['nonce'],'readback_epoch':time.time(),
            'selectors':len(targets(self.d)),'targets':[{'address':a,'protocol':proto,'port':port} for a,proto,port,_ in entries(self.d)],
            'extra_epoch':self.d.get('extra_epoch'),'leases_remaining':0,'selection_disabled':True,
            'customer_egress_proven':False,'reason':'WARP_HANDSHAKE'})

    def rollback(self):
        if self.isp_failover:self.release_selection()
        while extra_entries(self.d):self.contract()
        self.recover();self.phase('ROLLBACK')
        for label in ('mark','stun-mark'):
            if label=='mark' or label in self.d['ids']:self.toggle(label,True)
        for target in (TCP,UDP):self.revoke(target)
        for label in ('failclosed','stun-failclosed'):
            if label=='failclosed' or label in self.d['ids']:self.toggle(label,True)
        for label in reversed(tuple(self.d['ids'])):self.toggle(label,True)
        self.edit_peer(False)
        for label in reversed(tuple(self.d['ids'])):self.remove(label)
        need(not self.lease_rows() and not self.d['ids'],'PAIR_ROLLBACK_REMAINING')
        self.phase('ROLLED_BACK')
        old.emit('PAIR_ROLLED_BACK',{'peer':PEER,'admission':False,'legacy_ready_next_cycle':True})

    def reconcile(self):
        self.authority();self.candidate()
        need(self.d['phase'] in ('READY','ACTIVE'),'PAIR_PHASE')
        if self.isp_failover:
            for label in ['failclosed']+[k for k in self.d['ids'] if k.endswith('-failclosed')]:
                self.toggle(label,True)
            peer,_=peer_row(self.reader,self.j,True,d=self.d)
            need(old.fresh_warp_peer(peer,self.j['args'][3],self.j['args'][4]),'PAIR_HANDSHAKE')
        if self.d['phase']=='READY':
            if self.isp_failover:
                for label in ['mark']+[k for k in self.d['ids'] if k.endswith('-mark')]:self.toggle(label,False)
            else:
                for label in ('failclosed','stun-failclosed','mark','stun-mark'):self.toggle(label,False)
        self.proof();self.candidate()
        for target in targets(self.d):
            r=self.lease_rows().get(target)
            if r and p.age_seconds(r['timeout'])>old.RENEW_BELOW:continue
            self.revoke(target);self.grant(target)
        self.proof();self.candidate();self.authority()
        rs=self.lease_rows();need(set(rs)==set(targets(self.d)),'PAIR_FINAL_LEASES')
        self.phase('ACTIVE')
        old.emit('PAIR_ACTIVE',{'peer':PEER,'nonce':self.d['nonce'],'readback_epoch':time.time(),
            'targets':[{'address':a,'protocol':proto,'port':port,'ttl_seconds':p.age_seconds(rs[a]['timeout'])} for a,proto,port,_ in entries(self.d)],
            'admission':True,'routing_controller_synced':True,'customer_egress_proven':False,'isp_fallback':self.isp_failover,'extra_epoch':self.d.get('extra_epoch')})

    def edit_extra_peer(self,extended):
        r,_=peer_row(self.reader,self.j,d=self.d)
        wanted=allowed(self.j,self.d if extended else without_change(self.d))
        if set(x.strip() for x in r['allowed-address'].split(','))==set(wanted.split(',')):return
        self.mutate({'op':'peer_extra','extended':extended})
        r,_=peer_row(self.reader,self.j,d=self.d)
        need(set(x.strip() for x in r['allowed-address'].split(','))==set(wanted.split(',')),'EXTRA_PEER_READBACK')
        self.finish()

    def contract_one(self,address):
        self.recover()
        rows=extra_entries(self.d)
        row=next(r for r in rows if r['address']==address)
        if self.d['schema']==3:
            need(self.d['change']=={'address':address},'EXTRA_CHANGE_ID')
        else:
            self.d['schema']=3;self.d['change']={'address':address}
        self.phase('CONTRACTING')
        labs=[k for k in self.defs if k.startswith(extra_prefix(row)+'-')]
        for k in labs:
            if k.endswith('-mark') and k in self.d['ids']:self.toggle(k,True)
        self.revoke(address)
        for k in reversed(labs):
            if k in self.d['ids']:self.toggle(k,True)
        self.edit_extra_peer(False)
        for k in reversed(labs):
            if k in self.d['ids']:self.remove(k)
        need(not any(k in self.d['ids'] for k in labs) and address not in self.d['leases'],'EXTRA_CLEANUP')
        self.d['ever']=[v for v in self.d['ever'] if v!=address]
        self.d['main'].pop(2+rows.index(row))
        remaining=[r for r in rows if r!=row]
        self.d.pop('change')
        if remaining:
            self.d.update(schema=2,extra=remaining,extra_epoch=int(time.time()))
        else:
            self.d.pop('extra');self.d.pop('extra_epoch');self.d['schema']=1
        self.defs=definitions(self.j,self.d)
        self.phase('ACTIVE')
        old.emit('EXTRA_WITHDRAWN',{'peer':PEER,'address':address,'base_pair_retained':True,'remaining_extra':len(remaining)})

    def contract(self):
        # Finish just the in-flight transition on recovery, not healthy older routes.
        if self.d.get('schema')==3:
            self.contract_one(self.d['change']['address']);return
        if self.d['phase'] in ('EXPANDING','CONTRACTING'):
            self.contract_one(extra_entries(self.d)[-1]['address']);return
        for row in reversed(list(extra_entries(self.d))):
            self.contract_one(row['address'])

    def prune_invalid(self):
        # Individually screen drift where possible. Unidentified aggregate
        # conflicts still fail closed, rather than guessing which rule is safe.
        rows=list(extra_entries(self.d))
        removed=False
        for row in rows:
            try:
                h,a=row['host'],row['address']
                need(extra_auth(self.req,dict(self.d,extra=[row])),'EXTRA_AUTH_REVOKED')
                rs=dns4(h);need(a in rs,'EXTRA_DNS_DRIFT')
                if h in HTTPS_PATHS:
                    need(rs=={a} and (https_catalog_ok(a) if h==HTTPS_HOST else https_catalog_ok(a,h)),'EXTRA_HTTPS_CATALOG_REVIEW')
                candidate(self.reader,self.base,self.j,self.desired,[v for k,v in self.d['ids'].items() if k.endswith('-mark')],dict(self.d,extra=[row]))
            except (OSError,ValueError):
                self.contract_one(row['address']);removed=True
        # Revoking the new capability preserves the original first slot.
        if not catalog_auth(self.req,self.d):
            while len(extra_entries(self.d))>1:
                self.contract_one(extra_entries(self.d)[-1]['address']);removed=True
        if not removed and extra_entries(self.d):
            self.contract()

    def expand(self):
        existing=list(extra_entries(self.d));enabled=catalog_auth(self.req,self.d)
        if len(existing)>=(MAX_EXTRA if enabled else 1) or not extra_auth(self.req,self.d):return
        # Bound retries on an active router; do not churn on DNS failure or
        # a persistent service conflict every short controller cycle.
        attempt=old.Journal(self.store.d/ATTEMPT)
        prior=attempt.load()
        now=int(time.time())
        if prior is not None:
            need(set(prior)=={'schema','nonce','at'} and prior['schema']==1 and prior['nonce']==self.d['nonce'] and
                 type(prior['at']) is int and 0<prior['at']<=now+2,'EXTRA_ATTEMPT_STATE')
            if now-prior['at']<(RETRY_SECONDS if enabled else LEGACY_RETRY_SECONDS):return
        attempt.save({'schema':1,'nonce':self.d['nonce'],'at':now})
        start=time.monotonic();added=0;considered=0
        rows=discover_extra()+(discover_catalog(existing) if enabled else [])
        if enabled and not verified_auth(self.req,self.d):rows=[r for r in rows if r['host'] not in VERIFIED_HOSTS]
        rows=[r for r in rows if r['address'] not in targets(self.d) and r['host'] not in {a['host'] for a in existing}]
        def report(row,reason):
            old.emit('EXTRA_QUALIFICATION',{'peer':PEER,'host':row.get('host'),'address':row.get('address'),'reason':reason})
        if not rows:
            report({},'NO_DISTINCT_CANDIDATE')
            if enabled:old.emit('EXTRA_BATCH',{'peer':PEER,'interval_seconds':RETRY_SECONDS,'considered':0,'added':0,'active_selectors':len(targets(self.d)),'candidate_hints':0,'client_egress_proven':False})
            return
        self.proof()
        for row in rows:
            existing=list(extra_entries(self.d))
            if len(existing)>=(MAX_EXTRA if enabled else 1):break
            if row['address'] in targets(self.d) or row['host'] in {r['host'] for r in existing}:continue
            if enabled:
                if time.monotonic()-start>=BATCH_START_BUDGET:
                    report(row,'BATCH_BUDGET_DEFERRED');break
                self.guard()
                live=self.lease_rows()
                if set(live)!=set(targets(self.d)) or min(p.age_seconds(r['timeout']) for r in live.values())<=MIN_EXISTING_LEASE:
                    report(row,'BATCH_LEASE_BUDGET_DEFERRED');break
            considered+=1
            # A hint from the observer is never sufficient to admit a tuple.
            try:
                if not (dns4(row['host'])=={row['address']} if row['host'] in HTTPS_PATHS else row['address'] in dns4(row['host'])):
                    report(row,'DNS_CHANGED');continue
            except (OSError,ValueError):
                report(row,'DNS_REVIEW');continue
            hyp=dict(self.d,schema=2,extra=[*existing,row])
            if not extra_auth(self.req,hyp):continue
            if row['host'] in HTTPS_PATHS:
                if not (https_catalog_ok(row['address']) if row['host']==HTTPS_HOST else https_catalog_ok(row['address'],row['host'])):
                    report(row,'CATALOG_MISSING_STALE_OR_CONFLICT');continue
                if not (https_check(row['address']) if row['host']==HTTPS_HOST else https_check(row['address'],row['host'])):
                    report(row,'TLS_OR_IP_RESPONSE_REVIEW');continue
            elif not stun_binding(row['address']):
                report(row,'STUN_RESPONSE_REVIEW');continue
            # Qualification reads existing base topology and live GENIUS
            # policy. Candidate failure cannot revoke the existing pair.
            try:
                candidate(self.reader,self.base,self.j,self.desired,[v for k,v in self.d['ids'].items() if k.endswith('-mark')],hyp)
                # Connection query is admitted only once the target has
                # been durably scoped. No router writes before its proof.
                main=l.route_paths(self.reader,self.j['args'][3],row['address'])
            except (ValueError,OSError) as e:
                report(row,old.code(e));continue
            report(row,'QUALIFIED_PENDING_LIVE_ADMISSION')
            self.d.update(schema=3,extra=[*existing,row],extra_epoch=int(time.time()),phase='EXPANDING',change={'address':row['address']},main=[*self.d['main'],main])
            self.defs=definitions(self.j,self.d);self.save()
            try:
                self.authority();self.candidate()
                self.no_connections(row['address'],*service(row['host']))
                labs=[k for k in self.defs if k.startswith(extra_prefix(row)+'-')]
                need(all(s.row(self.reader,normalized(self.a(k))) is None for k in labs),'EXTRA_STATIC_COLLISION')
                for k in labs:self.add(k)
                self.edit_extra_peer(True)
                self.authority();self.candidate()
                for suffix in ('route','blackhole','nat','guard','return','failclosed','mark'):
                    self.toggle(extra_prefix(row)+'-'+suffix,self.isp_failover and suffix=='failclosed')
                self.proof();self.grant(row['address']);self.d.pop('change');self.d['schema']=2;self.phase('ACTIVE')
                self.reconcile();added+=1
                if not enabled:break
            except Exception as e:
                old.review('EXTRA_'+old.code(e))
                self.contract_one(row['address'])
                break
        if enabled:old.emit('EXTRA_BATCH',{'peer':PEER,'interval_seconds':RETRY_SECONDS,'considered':considered,'added':added,'active_selectors':len(targets(self.d)),'candidate_hints':len(rows),'client_egress_proven':False})

    def result(self,base=None,port_ready=False):
        if base is not None:self.base=base
        try:
            need(port_ready is True,'PAIR_PORT_NOT_READY')
            self.reconcile()
        except Exception as e:
            old.review('PAIR_'+old.code(e))
            if self.isp_failover and str(e)=='PAIR_HANDSHAKE':
                try:self.pause_warp()
                except Exception as x:old.review('PAIR_ISP_FALLBACK_'+old.code(x))
                return
            try:
                if extra_entries(self.d):
                    self.prune_invalid()
                    if port_ready is True:
                        try:self.reconcile();return
                        except Exception as base_error:old.review('PAIR_BASE_'+old.code(base_error))
                self.rollback()
            except Exception as x:old.review('PAIR_ROLLBACK_'+old.code(x))
            return
        try:self.expand()
        except Exception as e:old.review('EXTRA_'+old.code(e))


class Overlay:
    """R55 compatible wrapper; all other peers use unchanged legacy code."""
    def __init__(self,store,base,call,desired,port_enabled,guard=lambda:None):
        self.args=(store,base,call,desired,port_enabled,guard);self.pair=None
        d=side(store).load() if base and base.get('ip')==PEER else None
        if d and d.get('phase')!='ROLLED_BACK':
            pair=Pair(*self.args);verify_state(pair.d,pair.j,pair.req)
            try:
                pair.recover()
                if extra_entries(pair.d):
                    if d['phase'] in ('EXPANDING','CONTRACTING'):
                        pair.contract()
                    elif d['phase']=='ACTIVE':
                        try:pair.candidate()
                        except (OSError,ValueError):
                            pair.prune_invalid()
                if pair.d['phase'] not in ('READY','ACTIVE') or not port_enabled:
                    raise ValueError('PAIR_RECOVER_ROLLBACK')
                pair.authority();pair.candidate();pair.snapshot()
            except Exception as exc:
                old.review('PAIR_'+old.code(exc))
                pair.rollback()
            if pair.d['phase']!='ROLLED_BACK':
                pair.fallback=None
                self.pair=pair;self.legacy=None;return
        self.legacy=old.Overlay(*self.args)
    def project(self,k,rows):
        return (self.pair or self.legacy).project(k,rows)
    def result(self,base=None,port_ready=False):
        if self.pair:return self.pair.result(base,port_ready)
        self.legacy.result(base,port_ready)
        o=self.legacy
        if not port_ready or not o.j or not o.req or o.st['phase']!='ACTIVE':return
        a=auth(o.req)
        if not a:return
        previous=side(o.store).load()
        retry=previous is not None
        pair=None
        try:
            if retry:
                if not recovery_auth(o.req,previous):return
                verify_state(previous,o.j,o.req)
                if not recovery_slot(o.store,previous):return
                # The legacy route must have a current exact lease and full
                # live proof before starting a retry. A stale 'ACTIVE' string
                # or a transport error is not a sufficient foundation.
                need(not o.suspended and old.independent_ready(base or o.base) and
                     o.j['admitted'] is True and o.j['lease_attempted'] is True and
                     o.j['lease_id'] and o.st.get('pending') is None and
                     not o.j.get('toggle'),'PAIR_RECOVERY_BASE_NOT_READY')
                rs=l.lease_rows(o.reader,o.j)
                need(len(rs)==1 and l.lease_identity(o.j,rs[0],TTL) and
                     p.age_seconds(rs[0]['timeout'])>MIN_EXISTING_LEASE,'PAIR_RECOVERY_LEASE')
                old.active_order(o.reader,base or o.base,o.j,o.st['guard'])
                o.renew_route_proof()
                peer_row(o.reader,o.j,False)
                # The earlier rollback proved exact removal. Recheck all
                # pair labels before touching the healthy legacy route.
                need(all(s.row(o.reader,normalized(object_for(o.j,previous,k))) is None
                         for k in definitions(o.j,previous)),'PAIR_RECOVERY_STATIC_COLLISION')
            candidate(o.reader,base or o.base,o.j,o.desired,[])
            for v in (UDP,UDP+':'+str(PORT)):
                need(not p.rows(o.reader,'/ip/firewall/connection/','protocol,dst-address,dst-port',['?protocol=udp','?dst-address='+v]),'PAIR_EXISTING_CONNECTION')
            if retry:
                if not recovery_auth(old.request() or {},previous):return
                if not recovery_slot(o.store,previous,commit=True):return
                old.emit('PAIR_RECOVERY_ATTEMPT',{'peer':PEER,'retry_interval_seconds':RECOVERY_SECONDS,'hourly_limit':RECOVERY_LIMIT})
            o.suspend()
            args=list(self.args);args[1]=base or o.base
            pair=Pair(*args)
            pair.start(a,retry=retry);pair.reconcile()
        except Exception as e:
            old.review('PAIR_MIGRATION_'+old.code(e))
            try:
                # Never roll back a prior terminal sidecar; it may coexist
                # with a healthy legacy lease. Only a newly persisted
                # in-flight pair journal is eligible for rollback.
                current=side(o.store).load()
                if pair is not None and current is not None and current['phase']!='ROLLED_BACK':
                    pair=Pair(*(list(self.args[:1])+[base or o.base]+list(self.args[2:])))
                    pair.rollback()
            except Exception as x:old.review('PAIR_ROLLBACK_'+old.code(x))
