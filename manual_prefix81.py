"""Portable manual public IPv4 destination policy; pure validated data only."""
import hashlib,ipaddress as ip,json,os,pwd,re,stat,time
from pathlib import Path

PATH=Path('/var/lib/genius-r79-sources/config/manual-prefixes.json')
MAX_PREFIXES=128
MAX_ADDRESSES=65536
MAX_WORD=3500
TOKEN=re.compile(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?\Z',re.ASCII)
BLOCK=tuple(map(ip.IPv4Network,('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4')))
def net(value,endpoint=None,strict=True):
    if not isinstance(value,str) or not TOKEN.fullmatch(value):raise ValueError('INVALID_IPV4_CIDR')
    n=ip.IPv4Network(value,strict=strict)
    if n.prefixlen<16 or not n.is_global or n.is_multicast or any(n.overlaps(x) for x in BLOCK) or (endpoint is not None and ip.IPv4Address(endpoint) in n):
        raise ValueError('PROTECTED_OR_BROAD_PREFIX')
    return n
def merged(rows,validator=net):
    targets=list(ip.collapse_addresses(validator(x) for x in rows))
    # Collapse must never create an otherwise forbidden aggregate (e.g. /15).
    for x in targets:validator(str(x))
    out=list(map(str,targets))
    if len(out)>MAX_PREFIXES or sum(x.num_addresses for x in targets)>MAX_ADDRESSES or len(','.join(['10.253.246.1/32']+out).encode())>MAX_WORD:
        raise ValueError('UNION_CAPACITY')
    return out
def validate(d):
    if not isinstance(d,dict) or set(d)!={'schema','prefixes'} or type(d['schema']) is not int or d['schema']!=1 or not isinstance(d['prefixes'],list) or len(d['prefixes'])>MAX_PREFIXES:
        raise ValueError('MANUAL_SCHEMA')
    if merged(d['prefixes'])!=d['prefixes']:raise ValueError('MANUAL_NONCANONICAL')
    return d
def revision(rows):
    return hashlib.sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest()
def read(path=None):
    path=PATH if path is None else path
    try:fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    except FileNotFoundError:return {'schema':1,'prefixes':[]}
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=pwd.getpwnam('geniusautovpn5').pw_uid or s.st_mode&0o077 or s.st_size>8192:
            raise ValueError('MANUAL_FILE')
        return validate(json.load(f))
def parse(raw,endpoint):
    if not isinstance(raw,str) or not 0<len(raw)<=2048:raise ValueError('INVALID_INPUT')
    bits=re.split(r'[,;\s]+',raw.strip(),flags=re.ASCII)
    if not bits or len(bits)>128:raise ValueError('INPUT_LIMIT')
    return [str(net(x,endpoint,strict=False)) for x in bits]
def change(old,action,raw,endpoint,automatic=None):
    old=validate(old)
    if action=='add':
        rows=merged(old['prefixes']+parse(raw,endpoint))
        if rows==old['prefixes']:return old
        if automatic is None:raise ValueError('WAIT_FOR_FEED_REPORT')
        merged(automatic+rows,lambda x:net(x,endpoint))
    elif action=='remove':
        # Exact canonical saved row only; cannot subtract unintended ranges.
        n=str(net(raw,None))
        if n!=raw or n not in old['prefixes']:raise ValueError('MANUAL_ROW_CHANGED')
        rows=[x for x in old['prefixes'] if x!=n]
    else:raise ValueError('INVALID_ACTION')
    return validate({'schema':1,'prefixes':rows})
def policy_union(document,report,manual,validator):
    """Never sacrifice the existing API union on bad/oversized manual data."""
    auto=list(document['destinations'])
    report=dict(report)
    # The authoritative automatic union is already bounded by the feed.
    state={'status':'EMPTY','revision':None,'configured':[], 'included':[],
           'automatic_destinations':auto,'reason':''}
    result=dict(document)
    try:
        rows=validate(manual)['prefixes'];state.update(revision=revision(rows),configured=rows)
        if rows:
            targets=merged(auto+rows,validator)
            result.update(destinations=targets,prefix_count=len(targets),
                ipv4_addresses=sum(ip.IPv4Network(x).num_addresses for x in targets),
                policy_sha256=revision(targets))
            state.update(status='INCLUDED',included=rows)
    except (ValueError,TypeError,KeyError) as e:
        state.update(status='REVIEW',reason=str(e) if str(e) in ('UNION_CAPACITY','UNSAFE_OR_UNSUPPORTED_PREFIX','PROTECTED_OR_BROAD_PREFIX') else 'INVALID_MANUAL_POLICY')
    report.update(manual=state,policy_revision=result['policy_sha256'],prefixes=result['prefix_count'])
    return result,report
def read_for_feed():
    try:return read()
    except (OSError,ValueError,TypeError,KeyError):return None
def read_report(path,registry_revision,now=None):
    now=time.time() if now is None else now
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o027 or s.st_size>2*1024*1024:raise ValueError('REPORT_FILE')
        d=json.load(f)
    if d.get('schema')!=1 or d.get('revision')!=registry_revision or not 0<=now-d['updated']<=240:raise ValueError('STALE_REPORT')
    m=d['manual']
    if not isinstance(m,dict) or set(m)!={'status','revision','configured','included','automatic_destinations','reason'} or not isinstance(m['reason'],str) or (m['revision'] is not None and m['revision']!=revision(m['configured'])) or not isinstance(d.get('policy_revision'),str) or not re.fullmatch(r'[a-f0-9]{64}',d['policy_revision']) or m.get('status') not in ('EMPTY','INCLUDED','REVIEW') or not isinstance(m['automatic_destinations'],list) or not isinstance(m['configured'],list) or not isinstance(m['included'],list):
        raise ValueError('REPORT_SCHEMA')
    # Validate automatic capacity, canonical shape and saved configuration.
    if merged(m['automatic_destinations'])!=m['automatic_destinations']:raise ValueError('REPORT_UNION')
    for name in ('configured','included'):validate({'schema':1,'prefixes':m[name]})
    if m['status']=='INCLUDED' and (m['included']!=m['configured'] or not m['included']):raise ValueError('REPORT_INCLUDED')
    if m['status']!='INCLUDED' and m['included']:raise ValueError('REPORT_INCLUDED')
    if revision(merged(m['automatic_destinations']+m['included']))!=d['policy_revision']:raise ValueError('REPORT_POLICY_HASH')
    return d
