"""R81.25H exact separate port-gate host ownership.

Kernel-created reference in an isolated network namespace. Existing gates,
routing, marks, queues and other tables are never rewritten. Only the new
ready set is mutable after exact structural and static-element attestation.
"""
import copy,ipaddress,json,os,re,secrets,stat,tempfile
from pathlib import Path
from r8125_port_gate import gate,TABLES,READY,PORTSET,BLOCK

RUN=Path('/run/genius-r8125-host')
ENABLED=Path('/etc/genius-r81/port-policy-enabled')
WAN='__R81_WAN__'; ENDPOINT='__R81_PUBLIC_IPV4__'
SETS={READY,PORTSET,BLOCK}
COMMENTS={'R8125-PORT-'+x for x in ('NEW','OUT','BACK','NAT')}
INGRESS='R8125-PORT-INGRESS'
LEASE=900
def need(ok,reason):
    if not ok:raise ValueError(reason)
def enabled():
    try:
        s=ENABLED.lstat()
    except FileNotFoundError:return False
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and ENABLED.read_text()=='R8125_PORT_POLICY_ENABLED\n','PORT_ENABLE_MARKER')
    return True
def owned(row):
    return (row.get('set',{}).get('name') in SETS or row.get('element',{}).get('name') in SETS
            or row.get('rule',{}).get('comment') in COMMENTS)
def split(rows):
    return [r for r in rows if not owned(r)],[r for r in rows if owned(r)]
def canonical(rows,handles=False):
    """Keep static port and infrastructure coverage, never timed members.
    Preserve original rule order within each chain."""
    groups={}
    for row in rows:
        k,x=next(iter(row.items()));x=copy.deepcopy(x)
        if k=='element' and x.get('name')==READY:continue
        if k=='set' and x.get('name')==READY:x.pop('elem',None)
        if not handles:x.pop('handle',None)
        x.pop('index',None)
        for e in x.get('expr',[]):
            if 'counter' in e:e['counter']=None
        if 'elem' in x:x['elem']=sorted(x['elem'],key=lambda v:json.dumps(v,sort_keys=True))
        key=(k,x.get('chain') if k=='rule' else x.get('name'))
        groups.setdefault(key,[]).append(x)
    return [[list(k),groups[k]] for k in sorted(groups)]
def check_count(rows,v):
    sets=[r['set'] for r in rows if 'set' in r]
    rules=[r['rule'] for r in rows if 'rule' in r]
    need(len(sets)==3 and {s['name'] for s in sets}==SETS and len(rules)==4
         and {r['comment'] for r in rules}==COMMENTS,'PORT_HOST_OBJECTS')
    need(all(x.get('family')=='inet' and x.get('table')==TABLES[v] for r in rows for x in r.values()),'PORT_HOST_TABLE')
def read_state(v):
    p=RUN/f'v{v}.json'
    try:fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    except FileNotFoundError:return None
    with os.fdopen(fd) as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_size<2_000_000,'PORT_HOST_STATE')
        d=json.load(f)
    need(d.get('version')==v and set(d)=={'version','expected','confirmed'},'PORT_HOST_JOURNAL')
    return d
def save_state(v,d):
    RUN.mkdir(mode=0o700,exist_ok=True)
    st=RUN.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077,'PORT_HOST_DIR')
    fd,n=tempfile.mkstemp(dir=RUN,prefix='.port-')
    try:
        with os.fdopen(fd,'w') as f:json.dump(d,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
        os.replace(n,RUN/f'v{v}.json')
    finally:Path(n).unlink(missing_ok=True)
def project(v,rows):
    base,ext=split(rows)
    if ext:
        check_count(ext,v);d=read_state(v)
        need(d and canonical(ext)==d['expected'],'PORT_HOST_UNOWNED_OR_DRIFT')
        if d.get('confirmed') is not None:need(canonical(ext,True)==d['confirmed'],'PORT_HOST_HANDLE_DRIFT')
    return base
def present(v,rows):
    project(v,rows)
    return bool(split(rows)[1])
def base_reference(v):
    # Only dependency set types and chains are needed to compile the exact
    # extension. No actual customer or endpoint data is used.
    t='inet '+TABLES[v]
    names=([('r36_armed','ipv4_addr'),('r55_sources','ipv4_addr'),('r55_destinations','ipv4_addr')]
           if v==7 else [('bound','ifname . ipv4_addr'),('ready','ifname . ipv4_addr'),('targets','ipv4_addr')])
    nat='r36_nat' if v==7 else 'natout'
    return (f'add table {t}\n'+''.join(f'add set {t} {n} {{ type {ty}; }}\n' for n,ty in names)
            +f'add chain {t} forward {{ type filter hook forward priority -40; policy accept; }}\n'
            +f'add chain {t} {nat} {{ type nat hook postrouting priority 95; policy accept; }}\n')
def extension(v):
    return gate(v,WAN,ENDPOINT,managed_ingress=True)
def reference(v,fast):
    ns='r8125-ref-'+secrets.token_hex(5)
    fast.cmd('ip','netns','add',ns)
    try:
        def ex(*a,stdin=None):return fast.cmd('ip','netns','exec',ns,*a,stdin=stdin)
        text=base_reference(v)+extension(v)
        ex('/usr/sbin/nft','-c','-f','-',stdin=text)
        ex('/usr/sbin/nft','-f','-',stdin=text)
        rows=json.loads(ex('/usr/sbin/nft','-j','-s','list','table','inet',TABLES[v]))['nftables']
        _,ext=split(rows);check_count(ext,v)
        return canonical(ext)
    finally:fast.cmd('ip','netns','del',ns)
def ensure(v,fast):
    with fast.lock():
        rs=fast.rows(v)
        if present(v,rs):
            d=read_state(v)
            if d['confirmed'] is None:
                # Only an exact atomic create with EMPTY timed admission can
                # recover an unconfirmed journal after an interrupted install.
                need(not elements(v,fast),'PORT_HOST_AMBIGUOUS_ADMISSION')
                d['confirmed']=canonical(split(rs)[1],True);save_state(v,d)
            return
        if v==6:fast.remove(v) # old ingress fence denies non-feed traffic
        expected=reference(v,fast)
        d={'version':v,'expected':expected,'confirmed':None};save_state(v,d)
        fast.apply(extension(v))
        rs=fast.rows(v);need(present(v,rs),'PORT_HOST_CREATE')
        need(not elements(v,fast),'PORT_HOST_CREATE_ARMED')
        d['confirmed']=canonical(split(rs)[1],True);save_state(v,d)
def elements(v,fast):
    rs=json.loads(fast.nft('-j','list','set','inet',TABLES[v],READY))['nftables']
    ss=[r['set'] for r in rs if r.get('set',{}).get('name')==READY]
    need(len(ss)==1,'PORT_HOST_READY_SET')
    out=list(ss[0].get('elem',[]))
    for r in rs:
        if r.get('element',{}).get('name')==READY:out.extend(r['element'].get('elem',[]))
    return out
def bound(v,peer,dev):
    p=ipaddress.IPv4Address(peer)
    need(p in ipaddress.IPv4Network(f'10.253.{246 if v==7 else 247}.0/24') and 2<=int(str(p).split('.')[-1])<=151,'PORT_HOST_PEER')
    need(dev=='g-auto-v7' if v==7 else bool(re.fullmatch(r'ppp[0-9]+',dev)),'PORT_HOST_INTERFACE')
    return str(p) if v==7 else f'"{dev}" . {p}'
def ready_batch(v,mapping,ttl=LEASE):
    need(v in TABLES and type(ttl) is int and 1<=ttl<=LEASE and len(mapping)<=150,'PORT_HOST_LEASE')
    t='inet '+TABLES[v]
    text=f'flush set {t} {READY}\n'
    if mapping:text+=f'add element {t} {READY} {{ '+', '.join(f'{bound(v,k,d)} timeout {ttl}s' for k,d in sorted(mapping.items()))+' }\n'
    return text
def coverage(v,items,ttl=LEASE):
    out={}
    for x in items:
        e=x.get('elem',{});val=e.get('val')
        if v==7:peer,dev=val,'g-auto-v7'
        else:
            need(isinstance(val,dict) and set(val)=={'concat'} and len(val['concat'])==2,'PORT_HOST_READY_VALUE')
            dev,peer=val['concat']
        bound(v,peer,dev)
        need(peer not in out and e.get('timeout') in (ttl,ttl*1000) and 0<e.get('expires',0)<=e['timeout'],'PORT_HOST_READY_TTL')
        out[peer]=dev
    return out
def replace(v,fast,mapping,ttl=LEASE,require_enabled=False):
    with fast.lock():
        need(present(v,fast.rows(v)),'PORT_HOST_MISSING')
        try:
            if require_enabled:need(enabled(),'PORT_ENABLE_MARKER_WITHDRAWN')
            fast.apply(ready_batch(v,mapping,ttl))
            need(present(v,fast.rows(v)) and coverage(v,elements(v,fast),ttl)==mapping,'PORT_HOST_READY_READBACK')
        except Exception:
            if present(v,fast.rows(v)):fast.apply(ready_batch(v,{},ttl))
            raise
def prune(v,fast,allowed):
    """Withdrawal prior to sync, without extending unverified leases."""
    with fast.lock():
        if not present(v,fast.rows(v)):return
        previous=coverage(v,elements(v,fast))
        remove={k:d for k,d in previous.items() if allowed.get(k)!=d}
        if remove:
            t='inet '+TABLES[v]
            fast.apply(f'delete element {t} {READY} {{ '+', '.join(bound(v,k,d) for k,d in remove.items())+' }\n')
        need(all(allowed.get(k)==d for k,d in coverage(v,elements(v,fast)).items()),'PORT_HOST_WITHDRAWAL')
def close(v,fast):
    with fast.lock():
        rs=fast.rows(v)
        if not present(v,rs):return
        if v==6:fast.remove(v)
        rs=fast.rows(v);project(v,rs)
        _,ext=split(rs);t='inet '+TABLES[v]
        text=f'flush set {t} {READY}\n'
        for r in ext:
            if 'rule' in r:
                x=r['rule'];need(type(x.get('handle')) is int,'PORT_HOST_HANDLE')
                text+=f'delete rule {t} {x["chain"]} handle {x["handle"]}\n'
        text+=''.join(f'delete set {t} {n}\n' for n in sorted(SETS))
        fast.apply(text);need(not split(fast.rows(v))[1],'PORT_HOST_CLOSE')
        (RUN/f'v{v}.json').unlink(missing_ok=True)
