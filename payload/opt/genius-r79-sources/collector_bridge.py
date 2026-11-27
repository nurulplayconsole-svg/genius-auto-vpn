"""Private, bounded relay of the existing published collector IP list only.

No phone receiver, device records, credentials, or customer payloads are
collected by this module. Source expiry never creates an authoritative empty
list. The same native R80 parser still decides eligible destinations.
"""
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

LIMIT=2*1024*1024
MAX_AGE=600
SCOPE='published operator service endpoint observations; not route approval'
METADATA='http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token'

def require(ok,reason):
    if not ok:raise ValueError(reason)

def decode(raw):
    require(isinstance(raw,bytes) and 0<len(raw)<=LIMIT,'COLLECTOR_RELAY_SIZE')
    def pairs(items):
        d={}
        for k,v in items:
            require(k not in d,'COLLECTOR_RELAY_DUPLICATE_KEY')
            d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('COLLECTOR_RELAY_INVALID_JSON')))

def minimal(doc):
    require(isinstance(doc,dict) and set(doc)=={'schema_version','scope','retention_days','unique_ips','ips'},'COLLECTOR_RELAY_DOCUMENT')
    require(type(doc['schema_version']) is int and doc['schema_version']==1 and doc['scope']==SCOPE and doc['retention_days'] in (30,None),'COLLECTOR_RELAY_SCOPE')
    rows=doc['ips']
    require(isinstance(rows,list) and len(rows)<=10000 and type(doc['unique_ips']) is int and len(rows)==doc['unique_ips'],'COLLECTOR_RELAY_COUNT')
    seen=set();ret=[]
    for row in rows:
        require(isinstance(row,dict) and isinstance(row.get('ip'),str),'COLLECTOR_RELAY_IP')
        ip=ipaddress.ip_address(row['ip'])
        require(ip.version==4 and ip.is_global and not ip.is_multicast and not ip.is_reserved and str(ip)==row['ip'] and ip not in seen,'COLLECTOR_RELAY_IP')
        seen.add(ip);ret.append({'ip':str(ip)})
    return {**{k:doc[k] for k in ('schema_version','scope','retention_days','unique_ips')},'ips':ret}

def envelope(raw,now=None):
    stamp=int(time.time()) if now is None else now
    require(type(stamp) is int and stamp>0,'COLLECTOR_RELAY_CLOCK')
    return json.dumps({'schema':1,'published_at':stamp,'document':minimal(decode(raw))},separators=(',',':')).encode()

def unwrap(raw,now=None):
    stamp=int(time.time()) if now is None else now
    d=decode(raw)
    require(isinstance(d,dict) and set(d)=={'schema','published_at','document'} and type(d['schema']) is int and d['schema']==1,'COLLECTOR_RELAY_SCHEMA')
    require(type(d['published_at']) is int and 0<=stamp-d['published_at']<=MAX_AGE,'COLLECTOR_RELAY_STALE')
    # Reject envelope fields which were not meant to survive the projection.
    doc=minimal(d['document'])
    require(doc==d['document'],'COLLECTOR_RELAY_EXTRA_METADATA')
    return doc

def object_ref(url):
    p=urllib.parse.urlsplit(url)
    require(p.scheme=='https' and p.netloc=='storage.googleapis.com' and not p.query and not p.fragment and p.path.startswith('/') and not p.path.startswith('//'),'COLLECTOR_GCS_URL')
    parts=p.path.lstrip('/').split('/',1)
    require(len(parts)==2,'COLLECTOR_GCS_URL')
    bucket,obj=parts
    require(re.fullmatch(r'[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]',bucket) is not None and re.fullmatch(r'[A-Za-z0-9_./-]{1,240}',obj) is not None and all(x not in ('','.','..') for x in obj.split('/')),'COLLECTOR_GCS_OBJECT')
    return bucket,obj

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())

def request(url,headers,limit=LIMIT,data=None):
    with OPENER.open(urllib.request.Request(url,headers=headers,data=data),timeout=12) as r:
        require(r.status==200,'COLLECTOR_GCS_HTTP')
        if url==METADATA:require(r.headers.get('Metadata-Flavor')=='Google','COLLECTOR_GCS_METADATA')
        raw=r.read(limit+1)
        require(len(raw)<=limit,'COLLECTOR_GCS_LIMIT')
        return raw

def auth():
    # Only the attached service-account identity; no keys or user tokens in files.
    doc=json.loads(request(METADATA,{'Metadata-Flavor':'Google'},16384))
    token=doc.get('access_token')
    require(isinstance(token,str) and re.fullmatch(r'[A-Za-z0-9._~+/-]{20,8192}={0,2}',token) is not None,'COLLECTOR_GCS_TOKEN')
    return {'Authorization':'Bearer '+token,'Accept-Encoding':'identity'}

def resource(url):
    bucket,obj=object_ref(url)
    return 'https://storage.googleapis.com/storage/v1/b/'+bucket+'/o/'+urllib.parse.quote(obj,safe='')

def download(url):
    return request(resource(url)+'?alt=media',auth())

def upload(url,body,now=None):
    # Single designated publisher. GCS object generation precondition prevents
    # overwriting another publisher's simultaneous update. Preflight and test
    # still need to establish real bucket IAM and VM OAuth scope.
    unwrap(body,now=now)
    bucket,obj=object_ref(url)
    headers=auth()
    try:
        current=json.loads(request(resource(url)+'?fields=generation',headers,16384))
        generation=current.get('generation')
        require(isinstance(generation,str) and generation.isdecimal(),'COLLECTOR_GCS_GENERATION')
    except urllib.error.HTTPError as e:
        if e.code!=404:raise
        generation='0'
    query=urllib.parse.urlencode({'uploadType':'media','name':obj,'ifGenerationMatch':generation})
    target='https://storage.googleapis.com/upload/storage/v1/b/'+bucket+'/o?'+query
    result=json.loads(request(target,{**headers,'Content-Type':'application/json'},65536,data=body))
    require(result.get('bucket')==bucket and result.get('name')==obj and isinstance(result.get('generation'),str) and result['generation'].isdecimal(),'COLLECTOR_GCS_WRITE_READBACK')
    # Independent content readback; a concurrent replacement is visible.
    raw=request(resource(url)+'?alt=media',headers)
    require(raw==body,'COLLECTOR_GCS_READBACK_MISMATCH')
    return result['generation']
