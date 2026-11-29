"""Compile every configured source independently; preserve original native adapters."""
import argparse, concurrent.futures, csv, datetime as dt, grp, hashlib, http.client
import io, ipaddress, json, re, socket, ssl, subprocess, sys, time, xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urljoin
import base_feed as base
import source_config as cfg
import manual_prefix81 as manual
import collector_bridge as bridge
COLLECTOR_MODE="__R81_COLLECTOR_MODE__"
COEXIST="__R81_COEXIST__"=="YES"
COLOCATED_COLLECTOR="https://cdn.geniusapps.store/collector/history.json"
LIMIT=2*1024*1024
MAX_AGE=35*60
CACHE=Path('/var/lib/genius-auto-vpn-r46/r79-cache.json')
SEMANTICS='union of all published eligible IPv4 entries; no app, PTR, ownership, age or timeline filtering'
IP_TOKEN=re.compile(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?\Z')
TARGET_KEYS={'ip','ip_address','ipv4','address','prefix','cidr','network','dst','destination','ips','ip_addresses','ip_list','prefixes','cidrs','addresses','destinations','targets'}
EMPTY_KEYS={'ips','ip','prefixes','addresses','networks','cidrs','ranges','results','items','data','records','destinations','targets','list','ip_list','ip_addresses','ipv4_addresses'}
PAGE_KEYS={'next','next_page','nextpage','next_cursor','nextcursor','has_more','hasmore','pagination','continuation','continuation_token','page','pages','total_pages','totalpages'}
PROTECTED_HOSTS={ipaddress.ip_address('__R81_PUBLIC_IPV4__')}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def public_ip(ip):
    ip=ipaddress.ip_address(ip)
    return ip.version==4 and ip.is_global and not ip.is_multicast and not ip.is_reserved and ip not in PROTECTED_HOSTS
def resolve(host,port,*,colocated=False):
    a={x[4][0] for x in socket.getaddrinfo(host,port,socket.AF_INET,socket.SOCK_STREAM)}
    if colocated:
        require(COEXIST and host=="cdn.geniusapps.store" and port==443,'COLOCATED_COLLECTOR_SCOPE')
        require(a and all(public_ip(ip) or ipaddress.ip_address(ip) in PROTECTED_HOSTS for ip in a),'PRIVATE_OR_PROTECTED_ENDPOINT')
    else:require(a and all(public_ip(ip) for ip in a),'PRIVATE_OR_PROTECTED_ENDPOINT')
    return sorted(a)
class HTTPSPinned(http.client.HTTPSConnection):
    def __init__(self,host,port,address,timeout):
        super().__init__(host,port,timeout=timeout,context=ssl.create_default_context());self.address=address
    def connect(self):
        self.sock=socket.create_connection((self.address,self.port),self.timeout)
        try:self.sock=self._context.wrap_socket(self.sock,server_hostname=self.host)
        except BaseException:self.sock.close();raise
class HTTPPinned(http.client.HTTPConnection):
    def __init__(self,host,port,address,timeout):
        super().__init__(host,port,timeout=timeout);self.address=address
    def connect(self):self.sock=socket.create_connection((self.address,self.port),self.timeout)
def fetch(url,*,native_collector=False):
    colocated=COEXIST and native_collector and url==COLOCATED_COLLECTOR
    deadline=time.monotonic()+12
    for _ in range(4):
        p=cfg.url_parts(url);port=p.port or (443 if p.scheme=='https' else 80)
        address=(resolve(p.hostname,port,colocated=True) if colocated else resolve(p.hostname,port))[0]
        remaining=deadline-time.monotonic();require(remaining>0,'FETCH_TIMEOUT')
        conn=(HTTPSPinned if p.scheme=='https' else HTTPPinned)(p.hostname,port,address,min(remaining,5))
        try:
            conn.request('GET',(p.path or '/')+('?' + p.query if p.query else ''),headers={'Accept':'application/json, text/plain, text/csv, application/xml, */*;q=0.1','Accept-Encoding':'identity','User-Agent':'GENIUS-Destination-Feed/1','Connection':'close'})
            res=conn.getresponse()
            if res.status in (301,302,303,307,308):
                require(not colocated,'COLOCATED_COLLECTOR_REDIRECT')
                dest=urljoin(url,res.getheader('Location',''));require(dest!=url,'REDIRECT_LOOP')
                require(not (p.scheme=='https' and cfg.url_parts(dest).scheme!='https'),'TLS_DOWNGRADE')
                url=dest;continue
            require(res.status==200,'HTTP_'+str(res.status))
            require(res.getheader('Content-Encoding','identity').lower()=='identity','ENCODING_UNSUPPORTED')
            length=res.getheader('Content-Length')
            if length is not None:require(length.isdecimal() and int(length)<=LIMIT,'BODY_LIMIT')
            require('text/html' not in res.getheader('Content-Type','').lower(),'HTML_NOT_FEED')
            out=bytearray()
            while True:
                require(time.monotonic()<deadline,'FETCH_TIMEOUT')
                block=res.read1(65536)
                if not block:break
                out.extend(block);require(len(out)<=LIMIT,'BODY_LIMIT')
            if length is not None:require(len(out)==int(length),'INCOMPLETE_BODY')
            return bytes(out)
        finally:conn.close()
    raise ValueError('REDIRECT_LIMIT')
def candidate(s):
    s=s.strip()
    if not IP_TOKEN.fullmatch(s):return None
    try:return ipaddress.ip_network(s if '/' in s else s+'/32',strict=True)
    except ValueError:raise ValueError('MALFORMED_IPV4')
def parse(raw,selector=''):
    require(len(raw)<=LIMIT,'BODY_LIMIT')
    text=raw.decode('utf-8-sig').strip()
    require(text,'EMPTY_RESPONSE_NOT_AUTHORITATIVE')
    values=[];empty=False; nodes=0;ipv6=0
    def is_ipv6(x):
        if ':' not in x:return False
        try:return ipaddress.ip_network(x,strict=True).version==6
        except ValueError:return False
    def walk(v,depth=0,key='',selected=False):
        nonlocal empty,nodes,ipv6
        nodes+=1;require(nodes<=50000 and depth<=35,'STRUCTURE_LIMIT')
        if isinstance(v,dict):
            lower={str(k).lower():x for k,x in v.items()}
            require(not lower.get('error') and not lower.get('errors') and lower.get('success') is not False and str(lower.get('status','')).lower() not in ('error','failed','failure'),'API_ERROR')
            require(not any(k in lower and lower[k] not in (None,False,'',0,[],{}) for k in PAGE_KEYS),'PAGINATED_RESPONSE')
            for k,x in v.items():
                if isinstance(k,str) and IP_TOKEN.fullmatch(k):values.append(k)
                walk(x,depth+1,str(k).lower(),False)
        elif isinstance(v,list):
            if not v and (selected or key in EMPTY_KEYS or depth==0):empty=True
            for x in v:walk(x,depth+1,key,selected)
        elif isinstance(v,str):
            # Exact IP values and comma/whitespace-separated lists; no substring scraping.
            bits=re.split(r'[,;\s]+',v.strip())
            if bits and all(IP_TOKEN.fullmatch(x) or is_ipv6(x) for x in bits):
                values.extend(x for x in bits if IP_TOKEN.fullmatch(x))
                ipv6+=sum(is_ipv6(x) for x in bits)
            elif key in TARGET_KEYS or selected:
                raise ValueError('INVALID_DESTINATION_VALUE')
    if text.startswith(('{','[')):
        def pairs(items):
            d={}
            for k,v in items:
                require(k not in d,'DUPLICATE_JSON_KEY');d[k]=v
            return d
        doc=json.loads(text,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('INVALID_JSON_CONSTANT')))
        # Check response-level errors/pagination even with an explicit selector.
        if selector:
            def check(v,depth=0):
                require(depth<=35,'STRUCTURE_LIMIT')
                if isinstance(v,dict):
                    l={str(k).lower():x for k,x in v.items()}
                    require(not l.get('error') and not l.get('errors') and l.get('success') is not False and str(l.get('status','')).lower() not in ('error','failed','failure'),'API_ERROR')
                    require(not any(k in l and l[k] not in (None,False,'',0,[],{}) for k in PAGE_KEYS),'PAGINATED_RESPONSE')
            check(doc)
            rows=[doc];path=selector.removeprefix('$.').split('.')
            for part in path:
                wild=part.endswith('[*]');k=part[:-3] if wild else part
                new=[]
                for v in rows:
                    require(isinstance(v,dict) and k in v,'JSON_PATH_NOT_FOUND')
                    x=v[k]
                    if wild:
                        require(isinstance(x,list),'JSON_PATH_NOT_ARRAY')
                        if not x:empty=True
                        new.extend(x)
                    else:new.append(x)
                rows=new
            for v in rows:walk(v,selected=True)
        else:walk(doc)
    elif text.startswith('<'):
        require(not selector,'JSON_PATH_REQUIRES_JSON')
        require(not re.search(r'<!\s*(?:DOCTYPE|ENTITY)|<\s*(?:html|!doctype\s+html)\b',text,re.I),'UNSAFE_XML_OR_HTML')
        root=ET.fromstring(text)
        require(root.tag.rsplit('}',1)[-1].lower() not in ('html','error','errors','fault'),'API_ERROR')
        for node in root.iter():
            nodes+=1;require(nodes<=50000,'STRUCTURE_LIMIT')
            tag=node.tag.rsplit('}',1)[-1].lower()
            require(tag not in ('error','errors','fault') or not (node.text or '').strip(),'API_ERROR')
            require(tag not in PAGE_KEYS,'PAGINATED_RESPONSE')
            if len(node)==0 and not (node.text or '').strip() and tag in EMPTY_KEYS:empty=True
            if node.text:walk(node.text)
            for v in node.attrib.values():walk(v)
    else:
        require(not selector,'JSON_PATH_REQUIRES_JSON')
        # Text/CSV: every nonempty row needs an IP token or a recognized header.
        for row in csv.reader(io.StringIO(text)):
            fields=[x.strip() for x in row if x.strip()]
            if not fields or fields[0].startswith('#'):continue
            before=len(values)+ipv6
            for x in fields:walk(x)
            if len(values)+ipv6==before:
                require(all(x.casefold().replace(' ','_') in EMPTY_KEYS|{'name','country','asn','description','type','id','ip_address','ipv4','prefix','cidr','network','address'} for x in fields),'UNRECOGNIZED_TEXT_ROW')
        # Header-only and blank bodies are ambiguous, not authoritative empties.
    require(values or empty or ipv6,'NO_RECOGNIZED_IP_LIST')
    require(len(values)+ipv6<=10000,'SOURCE_ROW_LIMIT')
    nets=set();excluded=ipv6
    for s in values:
        n=candidate(s)
        require(n is not None,'MALFORMED_IPV4')
        try:nets.add(base.net4(str(n)))
        except ValueError:
            # Never add broad public routes or private/protected infrastructure.
            excluded+=1
    require(not values or nets or excluded,'UNRECOGNIZED_FEED')
    # A non-empty response containing only prohibited addresses is a valid
    # snapshot of zero *eligible* targets, but is clearly reported.
    return sorted(str(n) for n in nets),excluded
def merged(rows):
    nets=list(ipaddress.collapse_addresses(base.net4(x) for x in rows))
    targets=[str(n) for n in nets]
    require(len(targets)<=128 and sum(n.num_addresses for n in nets)<=65536 and len(','.join(['10.253.246.1/32']+targets).encode())<=3500,'UNION_CAPACITY')
    return targets
def attempt(r,fetcher):
    try:
        rows,excluded=parse(fetcher(r['url']),r['selector'])
        return {'ok':True,'rows':rows,'excluded':excluded}
    except Exception as e:
        code=str(e)
        return {'ok':False,'reason':code if re.fullmatch(r'[A-Z][A-Z0-9_]{0,80}',code) else type(e).__name__}
def compile_extra(original,registry,cache,results,now):
    targets=merged(original['destinations']);new_cache={};report=[]
    for r in registry['rows']:
        ident=r['id'];fp=cfg.fingerprint(r);old=cache.get(ident,{})
        if old.get('fingerprint')!=fp:old={}
        row={'id':ident,'fingerprint':fp,'status':'DISABLED','count':0,'excluded':0,'last_success':None,'reason':'','prefixes':[]}
        if r['enabled']:
            res=results.get(ident,{'ok':False,'reason':'FETCH_MISSING'})
            raw=None
            if res['ok']:
                try:merged(targets+res['rows']);raw={'fingerprint':fp,'rows':res['rows'],'excluded':res['excluded'],'last_success':now}
                except ValueError:res={'ok':False,'reason':'UNION_CAPACITY'}
            if raw is not None:row['status']='OK'
            elif old and 0<=now-old['last_success']<=MAX_AGE:
                try:merged(targets+old['rows']);raw=old;row['status']='LAST_GOOD'
                except ValueError:row['status']='CAPACITY_EXCLUDED'
            else:row['status']='STALE_EXCLUDED' if old else 'REVIEW'
            if not res['ok']:row['reason']=res['reason']
            if raw is not None:
                targets=merged(targets+raw['rows']);new_cache[ident]=raw
                row.update(count=len(raw['rows']),excluded=raw['excluded'],last_success=raw['last_success'],prefixes=raw['rows'])
            elif old:
                # Keep old metadata to distinguish stale from never fetched.
                new_cache[ident]=old;row['last_success']=old['last_success']
        report.append(row)
    d=dict(original)
    d.update(destinations=targets,prefix_count=len(targets),ipv4_addresses=sum(ipaddress.ip_network(x).num_addresses for x in targets),policy_sha256=hashlib.sha256(json.dumps(targets,separators=(',',':')).encode()).hexdigest())
    # Existing v6/v7 validators deliberately keep the original source_counts
    # keys. Custom source details are separate and the existing union is valid.
    d['extra_sources']={r['id']:r['count'] for r in report}
    return d,new_cache,{'schema':1,'revision':registry['revision'],'updated':now,'policy_revision':d['policy_sha256'],'prefixes':len(targets),'rows':report}
def native_result(key,doc,now):
    # No generic scraping of built-in API metadata.
    if key=='collector':
        rows,meta=base.collector(doc,now)
        excluded=meta['ipv6_not_supported']+meta['protected_excluded']
    else:rows,excluded=base.ripe(doc,key,now)
    return {'ok':True,'rows':sorted(map(str,rows)),'excluded':excluded}

def attempt_any(row):
    key=cfg.native_key(row)
    if key is None:return attempt(row,fetch)
    try:
        # Native schemas use the same public-DNS-pinned TLS transport.
        raw=fetch(row['url'],native_collector=True) if COEXIST and key=='collector' else fetch(row['url'])
        return native_result(key,json.loads(raw),dt.datetime.now(dt.timezone.utc))
    except Exception as e:
        code=str(e)
        return {'ok':False,'reason':code if re.fullmatch(r'[A-Z][A-Z0-9_]{0,80}',code) else type(e).__name__}

def skeleton(now):
    return {'schema':1,'scope':'desired IPv4 destination policy, not app-exclusive; no live routes',
            'created_utc':dt.datetime.fromtimestamp(now,dt.timezone.utc).isoformat(),
            'source_counts':{k:0 for k in cfg.ORIGINALS},'source_semantics':SEMANTICS,
            'collector_review':{},'asn_ipv6_omitted':0,'routing_active':False,'destinations':[]}

def compile_all(registry,cache,results,now):
    cfg.validate(registry)
    d,new_cache,report=compile_extra(skeleton(now),registry,cache,results,now)
    # Keep the historical keys for R55's schema compatibility; real source
    # status/names are in the unified registry/report, not hardcoded in UI.
    for r,q in zip(registry['rows'],report['rows']):
        key=cfg.native_key(r)
        if key:
            d['source_counts'][key]=q['count']
            d['extra_sources'].pop(r['id'],None)
    return d,new_cache,report

def isolated_attempt(row):
    try:
        # Exact configured native source only. The trusted parent performs the
        # private object read; the unprivileged parser never receives a token.
        if cfg.native_key(row)=='collector' and COLLECTOR_MODE=='gcs-private-relay':
            raw=bridge.download(row['url'])
            proc=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--collector-doc'],
                input=raw,capture_output=True,timeout=18,check=True,
                user='nobody',group='nogroup',extra_groups=[])
            require(len(proc.stdout)<=512000,'FETCH_RESULT_LIMIT')
            return json.loads(proc.stdout)
        proc=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--one'],
            input=json.dumps(row),text=True,capture_output=True,
            timeout=55 if cfg.native_key(row) else 18,check=True,
            user='nobody',group='nogroup',extra_groups=[])
        require(len(proc.stdout)<=512000,'FETCH_RESULT_LIMIT')
        return json.loads(proc.stdout)
    except Exception as e:
        return {'ok':False,'reason':type(e).__name__}

def main():
    p=argparse.ArgumentParser();p.add_argument('--output');p.add_argument('--one',action='store_true');p.add_argument('--collector-doc',action='store_true');a=p.parse_args()
    if a.collector_doc:
        require(not a.one and not a.output,'INVALID_ARGUMENTS')
        try:
            raw=sys.stdin.buffer.read(bridge.LIMIT+1)
            result=native_result('collector',bridge.unwrap(raw),dt.datetime.now(dt.timezone.utc))
        except Exception as e:
            code=str(e);result={'ok':False,'reason':code if re.fullmatch(r'[A-Z][A-Z0-9_]{0,80}',code) else type(e).__name__}
        print(json.dumps(result));return
    if a.one:
        require(not a.output,'INVALID_ARGUMENTS')
        row=cfg.validate_row(json.load(sys.stdin));print(json.dumps(attempt_any(row)));return
    require(a.output,'OUTPUT_REQUIRED')
    registry=cfg.load()
    try:cache=cfg.read(CACHE,4*1024*1024)
    except FileNotFoundError:cache={}
    enabled=[r for r in registry['rows'] if r['enabled']]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results=dict(zip([r['id'] for r in enabled],pool.map(isolated_attempt,enabled)))
    now=int(time.time())
    # Serialize publish vs registry changes. The feed only opens the lock
    # read-only because its service sandbox does not permit config writes.
    with cfg.locked():
        require(cfg.load()==registry,'REGISTRY_CHANGED_RETRY')
        d,cache,report=compile_all(registry,cache,results,now)
        d,report=manual.policy_union(d,report,manual.read_for_feed(),base.net4)
        cfg.atomic(CACHE,cache)
        cfg.atomic(Path(a.output),d)
        cfg.atomic(cfg.REPORT,report,0o640,grp.getgrnam('geniusautovpn5').gr_gid)
    print('R80_FEED_COMPLETE '+json.dumps({'prefixes':d['prefix_count'],'revision':d['policy_sha256'],'sources':len(enabled),'status_counts':{status:sum(x['status']==status for x in report['rows']) for status in sorted({x['status'] for x in report['rows']})}}))
if __name__=='__main__':main()
