"""R77: exact same-table one-way flowtable extension, original gates retained."""
import contextlib, copy, fcntl, json, os, re, secrets, stat, subprocess, tempfile, threading, time, sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
if str(HERE) not in sys.path:sys.path.append(str(HERE))
import port_host81 as _port
RUN=Path('/run/genius-fast77')
LOCK=Path('/var/lib/genius-l2tp-r70/.r77-lock')
TABLES={7:'genius_auto_vpn_r8',6:'genius_l2tp_r70'}
FAST='r77_fast'; EARLY='r77_ingress'; LATE='r77_late'
NAMES={FAST,EARLY,LATE}
PRIVATE='{ 10.0.0.0/8, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }'
_rlock=threading.RLock()
_local=threading.local()

def need(ok,reason):
    if not ok:raise ValueError(reason)

def cmd(*args,stdin=None,timeout=15):
    p=subprocess.run(args,input=stdin,text=True,capture_output=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if p.returncode:raise RuntimeError('R77_COMMAND_'+Path(args[0]).name.upper()+':'+p.stderr.strip()[:200])
    return p.stdout.strip()

def nft(*args,stdin=None):return cmd('/usr/sbin/nft',*args,stdin=stdin)
def rows(v):return json.loads(nft('-j','-s','list','table','inet',TABLES[v]))['nftables']
def apply(s):
    if s:nft('-c','-f','-',stdin=s);nft('-f','-',stdin=s)
def ensure_run():
    RUN.mkdir(mode=0o700,exist_ok=True)
    s=RUN.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700,'R77_STATE_DIR')

@contextlib.contextmanager
def lock():
    with _rlock:
        if getattr(_local,'held',False):
            yield
            return
        fd=os.open(LOCK,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
        try:
            deadline=time.monotonic()+8
            while True:
                try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
                except BlockingIOError:
                    if time.monotonic()>=deadline:raise
                    time.sleep(.05)
            _local.held=True
            yield
        finally:
            _local.held=False;os.close(fd)

def read_state(v):
    p=RUN/f'v{v}.json'
    try:fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    except FileNotFoundError:return None
    with os.fdopen(fd) as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077 and st.st_size<2000000,'R77_STATE_FILE')
        d=json.load(f)
    need(d.get('version')==v and set(d)=={'version','devices','expected','handles'},'R77_STATE_SCHEMA')
    return d

def write_state(v,d):
    ensure_run()
    fd,n=tempfile.mkstemp(dir=RUN,prefix='.r77-')
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(d,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
        os.replace(n,RUN/f'v{v}.json')
    finally:Path(n).unlink(missing_ok=True)

def valid_devices(v,devices):
    need(isinstance(devices,list) and len(devices)==len(set(devices)) and 1<=len(devices)<=150,'R77_DEVICE_LIST')
    if v==7:need(devices==['g-auto-v7'],'R77_V7_DEVICE')
    else:need(v==6 and all(isinstance(x,str) and re.fullmatch(r'ppp[0-9]+',x) for x in devices),'R77_PPP_DEVICE')
    return devices

def draft(v,devices,port=False):
    devs=valid_devices(v,devices)
    ds=', '.join('"'+x+'"' for x in devs)
    scope=ds if len(devs)==1 else '{ '+ds+' }'
    if v==7:
        guard=['ip daddr 10.253.244.0/24 return',f'ip daddr {PRIVATE} return','meta nfproto ipv4 ip saddr != @r36_armed drop']
        body='ip saddr @r36_armed ip saddr @r55_sources ip daddr @r55_destinations'
        mark='0x47333601'
    else:
        guard=['ip daddr 10.253.247.1 return','meta nfproto ipv4 iifname . ip saddr != @bound drop','meta nfproto ipv4 iifname . ip saddr != @ready drop','meta nfproto ipv4 ip daddr != @targets drop']
        if port:
            guard.insert(-1,'meta nfproto ipv4 iifname . ip saddr @bound iifname . ip saddr @ready iifname . ip saddr @r8125_ready ip daddr != @r8125_protected meta l4proto { tcp, udp } th dport @r8125_ports return comment "R8125-PORT-INGRESS"')
        body='iifname . ip saddr @bound iifname . ip saddr @ready ip daddr @targets'
        mark='0x47373101'
    t='inet '+TABLES[v]
    return '\n'.join([
        f'add flowtable {t} {FAST} {{ hook ingress priority 0; devices = {{ {ds} }}; counter; }}',
        f'add chain {t} {EARLY} {{ type filter hook ingress devices = {{ {ds} }} priority -10; policy accept; }}',
        *[f'add rule {t} {EARLY} {r}' for r in guard],
        f'add chain {t} {LATE} {{ type filter hook forward priority 100; policy accept; }}',
        f'add rule {t} {LATE} iifname {scope} oifname "__R81_WAN__" {body} meta l4proto {{ tcp, udp }} ct direction original ct state established ct mark {mark} flow add @{FAST} counter'
    ])+'\n'

def split(rs):
    base=[];ext=[]
    for row in rs:
        hit=False
        for key in ('chain','flowtable','rule'):
            x=row.get(key,{})
            name=x.get('chain') if key=='rule' else x.get('name')
            if name in NAMES:
                need(key=='rule' and name in {EARLY,LATE} or key=='chain' and name in {EARLY,LATE} or key=='flowtable' and name==FAST,'R77_KIND')
                hit=True
        (ext if hit else base).append(row)
    return base,ext

def normalize(row):
    row=copy.deepcopy(row)
    k,x=next(iter(row.items()))
    x.pop('handle',None);x.pop('index',None)
    for e in x.get('expr',[]):
        if 'counter' in e:e['counter']=None
    # nft list order of bindings is non-semantic; rule order is not.
    for key in ('devices','dev'):
        if isinstance(x.get(key),list):x[key]=sorted(x[key])
    return row

def ident(row):
    k,x=next(iter(row.items()))
    return k,x.get('chain') if k=='rule' else x.get('name')

def group(rs):
    out={}
    for x in rs:out.setdefault(ident(x),[]).append(normalize(x))
    return out

def exact(actual,expected):return group(actual)==group(expected)

def handle_list(rs):
    # Exact IDs strengthen normal ownership; ordered within the guard chain.
    return {k:[next(iter(x.values())).get('handle') for x in xs] for k,xs in raw_group(rs).items()}
def raw_group(rs):
    out={}
    for x in rs:out.setdefault('|'.join(ident(x)),[]).append(x)
    return out

def detached(actual,expected):
    """Kernel may lose ingress bindings when devices disappear. Only remove
    known objects; never accept modified expressions or an added device."""
    a=group(actual);e=group(expected)
    for key,aa in a.items():
        ee=e.get(key,[])
        if len(aa)!=len(ee):return False
        for x,y in zip(aa,ee):
            if x==y:continue
            k=next(iter(x));xx=x[k].copy();yy=y[k].copy()
            if k not in ('chain','flowtable') or key[1] not in (FAST,EARLY):return False
            old=set();new=set()
            for field in ('dev','devices','device'):
                for obj,bag in ((xx,new),(yy,old)):
                    val=obj.pop(field,[])
                    if isinstance(val,str):val=[val]
                    if not isinstance(val,list) or not all(isinstance(q,str) for q in val):return False
                    bag.update(val)
            if xx!=yy or not new<=old:return False
    return True

def ownership(v,actual,allow_detached=False,cleanup=False):
    if not actual:return None
    d=read_state(v);need(d is not None,'R77_FOREIGN_EXTENSION')
    exp=d['expected']
    is_exact=exact(actual,exp)
    if not is_exact:
        need(allow_detached and detached(actual,exp),'R77_EXTENSION_DRIFT')
        if not cleanup:
            # No missing object groups or missing rule groups may be hidden
            # from the original ownership check.
            need(set(group(actual))==set(group(exp)),'R77_INCOMPLETE_EXTENSION')
            def devs(kind,name):
                x=next(r[kind] for r in actual if ident(r)==(kind,name))
                vals=set()
                for key in ('dev','device','devices'):
                    a=x.get(key,[])
                    vals.update([a] if isinstance(a,str) else a)
                return vals
            need(devs('flowtable',FAST)==devs('chain',EARLY),'R77_HOOK_MISMATCH')
    if d['handles']:
        actual_ids=handle_list(actual);known=d['handles']
        need(all(k in known and ids==known[k] for k,ids in actual_ids.items()),'R77_HANDLE_DRIFT')
    return d

def base_rows(v,read=None):
    # Callers get an original, unmodified ownership snapshot; only the exact
    # R77 extension may be projected out. No mutation in this path.
    with lock():
        rs=rows(v) if read is None else read()
        base,ext=split(rs)
        ownership(v,ext,allow_detached=True)
        return _port.project(v,base)

def deletion(v,ext):
    t='inet '+TABLES[v];named={ident(x) for x in ext}
    lines=[]
    for name in (LATE,EARLY):
        if ('chain',name) in named:lines.extend([f'flush chain {t} {name}',f'delete chain {t} {name}'])
    if ('flowtable',FAST) in named:lines.append(f'delete flowtable {t} {FAST}')
    return '\n'.join(lines)+'\n' if lines else ''

def remove(v):
    with lock():
        try:rs=rows(v)
        except RuntimeError:
            # A missing table is possible during a boot/guard rebuild. Do not
            # confuse an arbitrary failed read with missing table.
            listed=json.loads(nft('-j','list','tables'))['nftables']
            need(not any(x.get('table',{}).get('family')=='inet' and x['table'].get('name')==TABLES[v] for x in listed),'R77_TABLE_READ_FAILED')
            return
        _,ext=split(rs)
        if ext:
            ownership(v,ext,allow_detached=True,cleanup=True)
            apply(deletion(v,ext))
            need(not split(rows(v))[1],'R77_REMOVE_READBACK')
        (RUN/f'v{v}.json').unlink(missing_ok=True)

def template(v,devices,port=False):
    """Build reference objects with the actual server kernel/nft in a namespace.
    Never add a dummy device or table in the production namespace."""
    validate=valid_devices(v,devices)
    ns='r77ref-'+secrets.token_hex(5)
    cmd('ip','netns','add',ns)
    def ex(*args,stdin=None):return cmd('ip','netns','exec',ns,*args,stdin=stdin)
    try:
        ex('ip','-batch','-',stdin=''.join(f'link add {dev} type dummy\nlink set {dev} up\n' for dev in validate))
        t='inet '+TABLES[v]
        specs=([('r36_armed','ipv4_addr'),('r55_sources','ipv4_addr'),('r55_destinations','ipv4_addr')] if v==7 else [('bound','ifname . ipv4_addr'),('ready','ifname . ipv4_addr'),('targets','ipv4_addr')])
        if v==6 and port:specs += [('r8125_ready','ifname . ipv4_addr'),('r8125_protected','ipv4_addr'),('r8125_ports','inet_service')]
        s=f'add table {t}\n'+''.join(f'add set {t} {n} {{ type {ty}; }}\n' for n,ty in specs)+draft(v,devices,port)
        ex('/usr/sbin/nft','-c','-f','-',stdin=s)
        ex('/usr/sbin/nft','-f','-',stdin=s)
        _,ext=split(json.loads(ex('/usr/sbin/nft','-j','-s','list','table','inet',TABLES[v]))['nftables'])
        need(len(ext)==(7 if v==7 else 9 if port else 8),'R77_REFERENCE_OBJECT_COUNT')
        return [normalize(x) for x in ext]
    finally:cmd('ip','netns','del',ns)

def attach(v,mapping):
    """mapping {ifname:ifindex}, all verified by caller; recreate on index change."""
    devices=sorted(mapping)
    with lock():
        base,ext=split(rows(v))
        port=v==6 and _port.present(v,base)
        d=ownership(v,ext,allow_detached=True)
        old_port=any(r.get('rule',{}).get('comment')==_port.INGRESS for r in ext)
        if d and d['devices']==mapping and exact(ext,d['expected']) and port==old_port:return False
        if ext:remove(v)
        if not devices:return False
        expected=template(v,devices,port)
        # Never attach to a same-name replacement during reference generation.
        need(all(int(Path('/sys/class/net',n,'ifindex').read_text())==i for n,i in mapping.items()),'R77_INTERFACE_CHANGED')
        d={'version':v,'devices':mapping,'expected':expected,'handles':{}}
        write_state(v,d)
        apply(draft(v,devices,port))
        _,actual=split(rows(v))
        need(exact(actual,expected),'R77_INSTALL_READBACK')
        d['handles']=handle_list(actual);write_state(v,d)
        return True
