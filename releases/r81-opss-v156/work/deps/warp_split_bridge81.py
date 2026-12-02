"""Explicit, identity-bound WARP routing intent. No RouterOS write authority.

Controller evaluates known GENIUS conflicts after existing sync; absent a
separately verified static WARP resource, every selector remains unprepared.
Discovery is advisory; no claim of client egress or general IP leak protection.
"""
import hashlib, ipaddress, json, os, re, sqlite3, stat, tempfile, time
from pathlib import Path
import warp_split_policy81 as policy

DB=Path('/var/lib/genius-auto-vpn-r5-admin/warp81-policy.sqlite3')
FLEET=Path('/var/lib/genius-auto-vpn-r18/r55-fleet')
RECEIPT='r81-warp-intent.json'
HEX=re.compile(r'[0-9a-f]{64}\Z')
MAX_RECEIPT_AGE=1000

def require(ok,reason):
    if not ok: raise ValueError(reason)

def identity(bid,gen):
    require(isinstance(bid,str) and HEX.fullmatch(bid) and isinstance(gen,str) and HEX.fullmatch(gen),'IDENTITY')
    return hashlib.sha256((bid+'\n'+gen).encode()).hexdigest()

def peer_ip(v):
    require(isinstance(v,str) and str(ipaddress.IPv4Address(v))==v and ipaddress.IPv4Address(v) in ipaddress.IPv4Network('10.253.246.0/24'),'V7_PEER')
    require(ipaddress.IPv4Address(v) not in tuple(ipaddress.IPv4Address('10.253.246.'+str(x)) for x in (0,1,255)),'V7_PEER')
    return v

def secure_stat(p):
    s=p.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,'PRIVATE_FILE')
    require(s.st_size<=16*1024*1024,'FILE_SIZE')
    return s

def policy_read(path=DB):
    if not os.path.lexists(path):return None
    secure_stat(path)
    c=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=2)
    try:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='warp81_split_policy'").fetchone():
            require(not c.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone(),'POLICY_SCHEMA')
            return None
        row=c.execute('SELECT revision,document FROM warp81_split_policy WHERE singleton=1').fetchone()
        if row is None:return None
        require(isinstance(row[1],bytes) and len(row[1])<=8*1024*1024,'POLICY_SIZE')
        p=policy.parse_policy(json.loads(row[1]))
        require(p.revision==row[0] and policy.canonical(p)==row[1],'POLICY_DRIFT')
        return p
    finally:c.close()

def update(path,ip,bound,selector,action,rev):
    """Owner and live inventory authentication are required by the caller."""
    peer_ip(ip)
    require(isinstance(bound,str) and HEX.fullmatch(bound),'IDENTITY')
    require(action in ('warp_add','warp_remove','warp_clear'),'ACTION')
    require(type(rev) is int and 0<=rev<2**63-1,'REVISION')
    old=policy_read(path)
    require((old.revision if old else 0)==rev,'REVISION_CONFLICT')
    doc=old.doc() if old else {'schema':1,'revision':0,'routers':[]}
    rs={r['router']:r for r in doc['routers']}
    current=rs.get(ip)
    if current and current['binding']!=bound:
        require(action=='warp_clear','OLD_BINDING_REVIEW')
    if action=='warp_clear':rs.pop(ip,None)
    else:
        require(isinstance(selector,policy.Selector),'SELECTOR')
        ss=set(policy.Selector.parse(s) for s in current['approved_destinations']) if current else set()
        if action=='warp_add':ss.add(selector)
        else:ss.discard(selector)
        if ss:rs[ip]={'router':ip,'binding':bound,'enabled':True,'approved_destinations':[s.doc() for s in sorted(ss)]}
        else:rs.pop(ip,None)
    doc['routers']=list(rs.values());doc['revision']=rev+1
    new=policy.parse_policy(doc)
    # Separate private database, no access to account credentials or VPN keys.
    if not os.path.lexists(path):
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
    secure_stat(path)
    c=sqlite3.connect(path,timeout=3)
    try:return policy.replace_store(c,new.doc(),expected_revision=rev,owner=True)
    finally:c.close()

def evaluate(p,ip,bid,gen,targets,ports,ready,now=None):
    now=int(time.time()) if now is None else now
    bound=identity(bid,gen);peer_ip(ip)
    r=next((r for r in p.routers if r.router==ip),None) if p else None
    state='NO_REQUEST';items=[]
    if r:
        if r.binding!=bound:state='IDENTITY_REVIEW'
        elif not r.enabled:state='DISABLED'
        elif not ready:state='BASE_NOT_READY'
        else:
            nets=[ipaddress.IPv4Network(n,strict=True) for n in targets]
            require(nets and len(nets)<=4096 and all(n.prefixlen>0 for n in nets),'GENIUS_PREFIXES')
            require(ports and all(type(x) is int and 1<=x<=65535 for x in ports),'GENIUS_PORTS')
            state='PREPARATION_REQUIRED'
            for s in r.selectors:
                reason=('GENIUS_PORT_CONFLICT' if s.port in ports else
                        'GENIUS_PREFIX_CONFLICT' if any(ipaddress.IPv4Address(s.address) in n for n in nets) else
                        'STATIC_AND_OUTER_ENDPOINT_PROOF_REQUIRED')
                items.append(dict(s.doc(),reason=reason))
    return {'schema':1,'ip':ip,'bid':bid,'identity':bound,'updated':now,
            'revision':p.revision if p else 0,'state':state,'selectors':items,
            'controller_admission':False,'client_egress_verified':False}

def record(store,row,bid,gen,targets,ports,ready):
    """Runs under existing per-router lock, no network/API commands."""
    b=store.load()
    require(b and (b.get('ip'),b.get('binding'),b.get('generation'))==(row['ip'],bid,gen),'BASE_IDENTITY')
    ready=bool(ready and b.get('state')=='OWNED' and b.get('pending') is None and
               (b.get('port81') or {}).get('phase')=='ACTIVE' and
               (b.get('port81') or {}).get('pending') is None)
    d=evaluate(policy_read(),row['ip'],bid,gen,targets,ports,ready)
    fd,n=tempfile.mkstemp(dir=store.d,prefix='.warp-intent-')
    try:
        with os.fdopen(fd,'w') as f:json.dump(d,f,sort_keys=True);f.flush();os.fsync(f.fileno())
        os.replace(n,store.d/RECEIPT)
        fd=os.open(store.d,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(n):os.unlink(n)
    return d

def read_receipt(path,bid,now=None):
    now=time.time() if now is None else now
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_size<=131072,'RECEIPT_FILE')
        raw=f.read(131073)
    require(len(raw)<=131072,'RECEIPT_SIZE')
    d=json.loads(raw)
    require(set(d)=={'schema','ip','bid','identity','updated','revision','state','selectors','controller_admission','client_egress_verified'}
            and d['schema']==1 and d['bid']==bid and HEX.fullmatch(d['identity']) and type(d['updated']) is int
            and 0<=now-d['updated']<=MAX_RECEIPT_AGE and type(d['revision']) is int
            and d['controller_admission'] is False and d['client_egress_verified'] is False
            and d['state'] in ('NO_REQUEST','IDENTITY_REVIEW','DISABLED','BASE_NOT_READY','PREPARATION_REQUIRED')
            and isinstance(d['selectors'],list) and len(d['selectors'])<=policy.MAX_SELECTORS,'RECEIPT_SHAPE')
    peer_ip(d['ip'])
    for x in d['selectors']:
        require(set(x)=={'address','protocol','port','reason'} and x['reason'] in
                ('GENIUS_PORT_CONFLICT','GENIUS_PREFIX_CONFLICT','STATIC_AND_OUTER_ENDPOINT_PROOF_REQUIRED'),'RECEIPT_SELECTOR')
        policy.Selector.parse({k:x[k] for k in ('address','protocol','port')})
    return d

def receipts(fleet=FLEET):
    result={};duplicates=set()
    for p in sorted(fleet.iterdir())[:512] if fleet.exists() else []:
        if not HEX.fullmatch(p.name) or not p.is_dir() or p.is_symlink():continue
        try:d=read_receipt(p/RECEIPT,p.name)
        except (OSError,ValueError,TypeError,KeyError):continue
        if d['ip'] in result:duplicates.add(d['ip'])
        result[d['ip']]=d
    return {k:v for k,v in result.items() if k not in duplicates}
