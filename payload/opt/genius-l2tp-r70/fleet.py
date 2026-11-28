"""R71: L2TP-only fleet, strict PPP peer binding and owner-requested plain API."""
import contextlib, fcntl, hashlib, ipaddress as ip, json, os, re, secrets, shutil, socket, sqlite3, stat, subprocess, tempfile, time, concurrent.futures
from pathlib import Path
import sys
sys.path.append('/opt/genius-fast77')
import fast77 as _fast77
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import api_read as wire
BASE=Path('/etc/genius-l2tp-r70'); STATE=Path('/var/lib/genius-l2tp-r70')
RUN=Path('/run/genius-r70-links')
POOL=ip.IPv4Network('10.253.247.0/24'); LOCAL='10.253.247.1'
PUBLIC='__R81_PUBLIC_IPV4__'; BIND='__R81_LOCAL_IPV4__'; TABLE='genius_l2tp_r70'
DOMAIN='bgp.geniusapps.store'; DNS_SCHED='genius-r81-l2tp-dns'
UNIT='genius-r70-l2tp.service'
V7=Path('/opt/genius-auto-vpn-r8/peers.sqlite3')
SLOTS=range(2,152); LIMIT=150
SERVICES=('genius-auto-vpn-r55.service','genius-auto-vpn-r8-v7.service','genius-auto-vpn-r46-feed.timer','genius-auto-vpn-r18-monitor.timer','genius-auto-vpn-r5-https.service')
def need(ok,reason):
    if not ok:raise ValueError(reason)
def cmd(*a,stdin=None,timeout=25):
    p=subprocess.run(a,input=stdin,text=True,capture_output=True,timeout=timeout,env=dict(os.environ,LC_ALL='C'))
    need(p.returncode==0,'COMMAND_FAILED_'+Path(a[0]).name.upper().replace('-','_'))
    return p.stdout.strip()
def ok(*a):return subprocess.run(a,capture_output=True,timeout=10).returncode==0
def atomic(p,b):
    if isinstance(b,str):b=b.encode()
    fd,n=tempfile.mkstemp(dir=p.parent,prefix='.r70-')
    try:
        with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
        os.replace(n,p)
        d=os.open(p.parent,os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(n):os.unlink(n)
def read(p,limit=2*1024*1024):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077 and s.st_size<=limit,'STATE_FILE')
        return f.read()
@contextlib.contextmanager
def lock():
    fd=os.open(STATE/'lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)
def label(n):
    need(isinstance(n,str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_. -]{0,63}',n) and n.strip()==n,'INVALID_ROUTER_NAME')
    return n
def seat(n):need(type(n) is int and n in SLOTS,'SLOT');return n
def peer(n):return '10.253.247.'+str(seat(n))
def login(n):return 'genius-r70-'+str(seat(n))
def iface(n):return 'genius-l2tp-r70' # same name on each distinct router
def load():
    d=json.loads(read(STATE/'fleet.json'))
    need(set(d)=={'schema','rows'} and d['schema']==1 and isinstance(d['rows'],list) and len(d['rows'])<=LIMIT,'FLEET_SCHEMA')
    names=set();slots=set()
    for r in d['rows']:
        n=seat(r['slot']);name=label(r['name']).casefold()
        need(n not in slots and name not in names and re.fullmatch('[a-f0-9]{64}',r['secret']) and r['control'] in ('active','revoked'),'FLEET_ROW')
        names.add(name);slots.add(n)
    return d
def dump(d):atomic(STATE/'fleet.json',json.dumps(d,separators=(',',':')))
def chap(d):
    return ''.join(f'{login(r["slot"])} genius-r70 "{r["secret"]}" {peer(r["slot"])}\n' for r in d['rows'] if r['control']=='active')
def sync_secrets(d):atomic(BASE/'ppp/chap-secrets',chap(d))
def ready_secrets(d):need(read(BASE/'ppp/chap-secrets')==chap(d).encode(),'CHAP_STATE_MISMATCH')
def v7_names():
    s=V7.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077,'V7_DB')
    with contextlib.closing(sqlite3.connect(V7.as_uri()+'?mode=ro',uri=True,timeout=4)) as c:
        active=[label(x[0]) for x in c.execute('SELECT name FROM reservations')]
        tables={x[0] for x in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        retired=[label(x[0]) for x in c.execute('SELECT name FROM retired')] if 'retired' in tables else []
    return active,retired
def find(d,n):return next((r for r in d['rows'] if r['name'].casefold()==label(n).casefold()),None)
def commands(n,pw):
    need(re.fullmatch('[a-f0-9]{64}',pw) is not None,'SECRET_FORMAT')
    addr=peer(n);name=iface(n);scheduler=DNS_SCHED+'-'+str(n)
    a='''{
:if ([:len [/system scheduler find where name="'''+scheduler+'''"]] != 0) do={:error "R81_DNS_SCHED_EXISTS"};
:if ([:len [/interface find where name="''' + name + '''"]] != 0) do={:error "R70_INTERFACE_EXISTS"};
:if ([:len [/ip address find where address="''' + addr + '''/32"]] != 0) do={:error "R70_ADDRESS_EXISTS"};
:foreach r in=[/ip route find] do={:local d [/ip route get $r dst-address]; :if (([:tostr $d] != "0.0.0.0/0") && (([:toip "''' + LOCAL + '''"] in $d) || ([:toip "''' + addr + '''"] in $d))) do={:error "R70_ROUTE_OVERLAP"}; };
:put "R70_PRECHECK_OK";
}'''
    # RouterOS v6 connect-to is numeric. Resolve once, then a narrowly
    # scoped periodic scheduler updates only this exact owned L2TP client.
    script=':do { :local x [/interface l2tp-client find where name="genius-l2tp-r70" and comment="GENIUS-R70-L2TP" and user="genius-r70-@SLOT@"]; :if ([:len $x] != 1) do={ :error "R81_DNS_BINDING"; }; :if ([/interface l2tp-client get $x disabled] = true) do={ :error "R81_DNS_DISABLED"; }; :local p [:resolve "bgp.geniusapps.store"]; :if ([:typeof $p] != "ip") do={ :error "R81_DNS_IPV4"; }; :if (($p in 0.0.0.0/8) || ($p in 10.0.0.0/8) || ($p in 100.64.0.0/10) || ($p in 127.0.0.0/8) || ($p in 169.254.0.0/16) || ($p in 172.16.0.0/12) || ($p in 192.0.0.0/24) || ($p in 192.0.2.0/24) || ($p in 192.168.0.0/16) || ($p in 198.18.0.0/15) || ($p in 198.51.100.0/24) || ($p in 203.0.113.0/24) || ($p in 224.0.0.0/3)) do={ :error "R81_DNS_NONPUBLIC"; }; :if ([/interface l2tp-client get $x connect-to] != $p) do={ /interface l2tp-client set $x connect-to=$p; }; :local y [/system scheduler find where name="genius-r81-l2tp-dns-@SLOT@"]; :if ([:len $y] = 1) do={ :if ([/system scheduler get $y run-count] < 3) do={ :log info "GENIUS-R81-DNS-OK-@SLOT@"; }; }; } on-error={ :log warning "GENIUS-R81-DNS-RETRY-@SLOT@"; }'.replace('@SLOT@',str(n))
    quoted='"'+script.replace('\\','\\\\').replace('"','\\"').replace('$','\\$')+'"'
    b='''{
:local remote [:resolve "'''+DOMAIN+'''"];
:if ($remote != [:toip "'''+PUBLIC+'''"]) do={:error "R81_DNS_REVIEW"};
/system scheduler add name="'''+scheduler+'''" interval=1m start-time=00:00:00 policy=read,write,test on-event='''+quoted+''' comment="GENIUS-R81-L2TP-DNS";
/interface l2tp-client add name='''+name+''' connect-to=$remote'''+''' user='''+login(n)+''' password="'''+pw+'''" use-ipsec=no allow=chap profile=default add-default-route=no use-peer-dns=no max-mtu=1400 max-mru=1400 disabled=no comment="GENIUS-R70-L2TP";
:put "R70_L2TP_CLIENT_CREATED";
}'''
    # User asked three blocks historically; third is read-only status, no API or routing edits.
    c='''{
:delay 5s;
/interface l2tp-client print where name="'''+name+'''";
:put "R70_CHECK_VPN_STATUS";
}'''
    return [a,b,c]
def issue(d,n):
    n=label(n);active,retired=v7_names()
    need(n.casefold() not in {x.casefold() for x in active+retired}|{x['name'].casefold() for x in d['rows']},'ROUTER_NAME_ALREADY_USED')
    need(len(active)+sum(r['control']=='active' for r in d['rows'])<LIMIT,'CAPACITY')
    used={r['slot'] for r in d['rows']}
    s=next((x for x in SLOTS if x not in used),None)
    need(s is not None and s not in used,'CAPACITY')
    r={'slot':s,'name':n,'secret':secrets.token_hex(32),'control':'active'}
    rendered=commands(s,r['secret'])
    # Intent is persisted before CHAP file update. On failure refuse further changes.
    d['rows'].append(r);dump(d);sync_secrets(d);ready_secrets(d)
    return {'commands':rendered}
GUARD=f"""table inet {TABLE} {{
 set bound {{
  type ifname . ipv4_addr
  flags timeout
  timeout 25s
 }}
 set ready {{
  type ifname . ipv4_addr
  flags timeout
 }}
 set targets {{
  type ipv4_addr
  flags interval,timeout
 }}
 chain input {{
  type filter hook input priority -40; policy accept;
  iifname . ip saddr @bound ip daddr {LOCAL} icmp type {{ echo-request, echo-reply }} counter accept
  iifname . ip saddr @bound ip daddr {LOCAL} meta l4proto tcp ct state established counter accept
  iifname "ppp*" counter drop
  ip saddr {POOL} counter drop
  ip daddr {POOL} counter drop
 }}
 chain output {{
  type filter hook output priority -40; policy accept;
  oifname . ip daddr @bound ip saddr {LOCAL} icmp type {{ echo-request, echo-reply }} counter accept
  oifname . ip daddr @bound ip saddr {LOCAL} meta l4proto tcp meta skuid 0 counter accept
  oifname "ppp*" counter drop
  ip saddr {POOL} counter drop
  ip daddr {POOL} counter drop
 }}
 chain forward {{
  type filter hook forward priority -40; policy accept;
  iifname . ip saddr @bound iifname . ip saddr @ready oifname "__R81_WAN__" ip daddr @targets meta l4proto {{ tcp, udp }} ct direction original ct state new ct mark 0 ct mark set 0x47373101 counter return comment "R71-NEW"
  iifname . ip saddr @bound iifname . ip saddr @ready oifname "__R81_WAN__" ip daddr @targets meta l4proto {{ tcp, udp }} ct direction original ct state {{ new, established }} ct mark 0x47373101 counter return comment "R71-OUT"
  iifname "__R81_WAN__" oifname . ip daddr @bound oifname . ip daddr @ready ip saddr @targets meta l4proto {{ tcp, udp }} ct direction reply ct state established ct mark 0x47373101 counter return comment "R71-BACK"
  iifname "ppp*" counter drop
  oifname "ppp*" counter drop
  ip saddr {POOL} counter drop
  ip daddr {POOL} counter drop
 }}
 chain natout {{
  type nat hook postrouting priority 94; policy accept;
  oifname "__R81_WAN__" ip saddr {POOL} ct direction original ct mark 0x47373101 counter masquerade comment "R71-NAT"
 }}
}}
"""
def apply(s):
    cmd('nft','-c','-f','-',stdin=s);cmd('nft','-f','-',stdin=s)
def shape():
    rows=_fast77.base_rows(6,lambda:json.loads(cmd('nft','-j','-s','list','table','inet',TABLE))['nftables']);clean=[]
    for r in rows:
        if 'metainfo'in r or 'element'in r:continue
        for k,v in r.items():
            v.pop('handle',None);v.pop('index',None)
            if k=='set':v.pop('elem',None)
            for e in v.get('expr',[]):
                if 'counter' in e:e['counter']=None
        clean.append(r)
    return hashlib.sha256(json.dumps(clean,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def attest():
    need(shape()==read(STATE/'shape').decode().strip(),'GUARD_DRIFT')
def guard_init():
    if ok('nft','list','table','inet',TABLE):attest()
    else:
        apply(GUARD)
        if (STATE/'shape').exists():attest()
        else:atomic(STATE/'shape',shape()+'\n')
    apply(f'flush set inet {TABLE} bound\nflush set inet {TABLE} ready\nflush set inet {TABLE} targets\n')
def live_links(d):
    # A trusted PPP ip-pre-up hook records authenticated PEERNAME, assigned
    # address and kernel ifindex, before the data can be admitted.
    active={peer(r['slot']):login(r['slot']) for r in d['rows'] if r['control']=='active'}
    links={}
    detail={x['ifindex']:x for x in json.loads(cmd('ip','-j','-d','link','show'))}
    for x in json.loads(cmd('ip','-j','-4','address','show')):
        name=x['ifname']
        if not re.fullmatch(r'ppp[0-9]+',name):continue
        l=detail.get(x['ifindex'],{})
        if l.get('ifname')!=name or l.get('link_type')!='ppp':continue
        if not {'UP','POINTOPOINT'}.issubset(x.get('flags',[])) or not {'UP','POINTOPOINT'}.issubset(l.get('flags',[])):continue
        a=[q for q in x.get('addr_info',[]) if q.get('family')=='inet']
        if len(a)!=1:continue
        z=a[0];remote=z.get('peer',z.get('address'))
        if 'peer' in z and 'address' in z and z['peer']!=z['address']:continue
        if z.get('local')!=LOCAL or remote not in active or z.get('prefixlen')!=32:continue
        p=RUN/name
        try:rec=json.loads(read(p))
        except (OSError,ValueError):continue
        if rec!={'ifindex':x['ifindex'],'user':active[remote],'ip':remote}:continue
        if remote in links:raise ValueError('DUPLICATE_PPP_PEER')
        route=json.loads(cmd('ip','-j','-4','route','get',remote,'from',LOCAL))
        if len(route)==1 and route[0].get('dev')==name:links[remote]=name
    return links
def refresh(d):
    ready_secrets(d);attest();links=live_links(d)
    s=f'flush set inet {TABLE} bound\n'
    if links:s+=f'add element inet {TABLE} bound {{ '+', '.join(f'"{v}" . {k} timeout 25s' for k,v in sorted(links.items()))+' }\n'
    apply(s)
    return links
def hook(args):
    # pppd invokes ip-pre-up in isolated /etc/ppp; no secrets printed.
    need(len(args)>=5,'PPP_HOOK_ARGS')
    n,_,_,local,remote=args[:5];u=os.environ.get('PEERNAME','')
    need(os.environ.get('IFNAME',n)==n,'PPP_HOOK_IFNAME')
    need(re.fullmatch('ppp[0-9]+',n) and local==LOCAL and re.fullmatch('genius-r70-[0-9]+',u),'PPP_HOOK_BINDING')
    slot=int(u.rsplit('-',1)[1]);need(peer(slot)==remote,'PPP_HOOK_ADDRESS')
    d=load();ready_secrets(d)
    need(any(r['slot']==slot and r['control']=='active' for r in d['rows']),'PPP_HOOK_UNKNOWN')
    idx=int(Path('/sys/class/net',n,'ifindex').read_text())
    atomic(RUN/n,json.dumps({'ifindex':idx,'user':u,'ip':remote},separators=(',',':')))
API_TRANSPORT='plain-api-v1'
def port(s):
    return wire.api_port(s)
def creds(u,p):
    need(type(u) is str and type(p) is str and 1<=len(u)<=128 and 1<=len(p)<=128 and not any(ord(c)<32 or ord(c)==127 for c in u+p),'API_CREDENTIAL_FORMAT')
def api_socket(r,prt,dev):
    # No public address or arbitrary destination. Require the exact live,
    # authenticated PPP identity and bind both device and source address.
    addr=peer(r['slot']);prt=port(prt)
    need(r['control']=='active' and isinstance(dev,str) and re.fullmatch(r'ppp[0-9]+',dev),'VPN_NOT_CONNECTED')
    state={'rows':[r]}
    need(live_links(state).get(addr)==dev,'VPN_BINDING_CHANGED')
    raw=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        raw.settimeout(4)
        raw.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,dev.encode()+b'\0')
        raw.bind((LOCAL,0));raw.connect((addr,prt))
        need(live_links(state).get(addr)==dev,'VPN_BINDING_CHANGED')
        return raw
    except BaseException:
        raw.close();raise
def probe(r,u,p,prt,links):
    creds(u,p);prt=port(prt);addr=peer(r['slot'])
    need(r['control']=='active' and addr in links,'VPN_NOT_CONNECTED')
    with api_socket(r,prt,links[addr]) as s:
        end=time.monotonic()+8
        wire.exchange(s,['/login','=name='+u,'=password='+p],end)
        i=wire.exchange(s,['/system/identity/print','=.proplist=name'],end);a=wire.exchange(s,['/system/resource/print','=.proplist=version,board-name'],end)
    need(len(i)==len(a)==1 and a[0].get('version','').startswith('6.49.') and bool(i[0].get('name')),'UNEXPECTED_ROUTER')
    return {'identity':i[0]['name'][:128],'version':a[0]['version'][:128],'board':a[0].get('board-name','')[:128]}
def aad(r,p,g,transport):
    need(transport==API_TRANSPORT,'API_TRANSPORT')
    return json.dumps(['r70',r['slot'],r['name'],peer(r['slot']),p,g,transport],separators=(',',':')).encode()
def decrypt(r):
    a=r['api']
    need(a.get('transport')==API_TRANSPORT and 'pin' not in a,'API_TRANSPORT')
    u,p=json.loads(AESGCM(read(STATE/'vault.key')).decrypt(bytes.fromhex(a['nonce']),bytes.fromhex(a['cipher']),aad(r,a['port'],a['gen'],a['transport'])))
    creds(u,p);return u,p
def save(d,r,u,p,prt,links):
    prt=port(prt);result=probe(r,u,p,prt,links)
    g=secrets.token_hex(16);nonce=secrets.token_bytes(12)
    cipher=AESGCM(read(STATE/'vault.key')).encrypt(nonce,json.dumps([u,p]).encode(),aad(r,prt,g,API_TRANSPORT))
    r['api']={'port':prt,'transport':API_TRANSPORT,'gen':g,'nonce':nonce.hex(),'cipher':cipher.hex(),'checked':int(time.time()),'state':'API verified',**result};dump(d);return result
def routing_status(r,connected):
    if r['control']!='active':return 'Removed'
    if not connected:return 'Waiting for VPN'
    if not r.get('api'):return 'Waiting for API'
    try:
        report=json.loads(read(STATE/'routing71.json'))
        if not 0<=time.time()-report['updated']<=900:return 'Sync status stale'
        if report.get('status')!='REVIEW' and time.time()>=report.get('lease_until',0):return 'Routing lease expired'
        if report.get('status')=='REVIEW' and not report.get('rows'):return 'REVIEW — '+report.get('reason','Sync unavailable')
        matches=[x for x in report.get('rows',[]) if x['slot']==r['slot'] and x.get('gen')==r['api']['gen']]
        if len(matches)==1:
            x=matches[0]
            return ('SYNCED — '+str(x['prefixes'])+' prefixes' if x['status']=='SYNCED' else x['status']+' — '+x.get('reason',''))
    except (OSError,ValueError,KeyError,TypeError):pass
    return 'Waiting for routing sync'
def status(d):
    attest();ready_secrets(d);links=live_links(d);rows=[]
    for r in d['rows']:
        a=r.get('api');connected=peer(r['slot']) in links
        api=('API verified' if a['state']=='API verified' and time.time()-a['checked']<=180 else 'API check stale' if a['state']=='API verified' else a['state']) if a else 'Not added'
        rows.append({'name':r['name'],'version':'6','ip':peer(r['slot']),'control':r['control'],'state':'Removed' if r['control']=='revoked' else 'Recent handshake' if connected else 'Waiting for VPN','api':api,'routing':routing_status(r,connected),'pilot':False,'saved':bool(a),'port':a['port'] if a else 8728})
    return {'rows':rows,'capacity':LIMIT}
def summaries(d):
    return [{'name':r['name'],'ip':peer(r['slot']),**{k:r['api'][k] for k in ('port','identity','version','board','checked','state')}} for r in d['rows'] if 'api'in r]
def monitor():
    with lock():
        d=load();links=refresh(d)
        todo=[r for r in d['rows'] if r.get('api') and time.time()-r['api']['checked']>=60]
    def one(r):
        a=r['api']
        try:
            u,p=decrypt(r)
            x=probe(r,u,p,a['port'],links)
            need(all(x[k]==a[k] for k in ('identity','version','board')),'ROUTER_IDENTITY_DRIFT')
            return r['slot'],a['gen'],'API verified'
        except Exception:return r['slot'],a['gen'],'API unavailable'
    # Separate update generation; refresh itself must not await slow fleet probes.
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:updates=list(ex.map(one,todo))
    if updates:
        with lock():
            d=load();m={r['slot']:r for r in d['rows']}
            for n,g,s in updates:
                a=m.get(n,{}).get('api',{})
                if a.get('gen')==g:a.update(checked=int(time.time()),state=s)
            dump(d)
OPTIONS="""auth
require-chap
refuse-pap
refuse-mschap
refuse-mschap-v2
refuse-eap
name genius-r70
nodefaultroute
nodefaultroute6
noproxyarp
noktune
noipv6
nomppe
noccp
nodeflate
nobsdcomp
novj
mtu 1400
mru 1400
lcp-echo-interval 15
lcp-echo-failure 4
"""
XL2TP=f"""[global]
listen-addr = {BIND}
port = 1701
ipsec saref = no
[lns default]
assign ip = no
local ip = {LOCAL}
require chap = yes
refuse pap = yes
require authentication = yes
pppoptfile = {BASE}/ppp/options
length bit = yes
exclusive = no
"""
def preflight():
    need(os.geteuid()==0 and Path('/dev/ppp').is_char_device(),'ROOT_PPP_REQUIRED')
    need(not BASE.exists() and not STATE.exists() and not RUN.exists(),'STATE_EXISTS')
    need(not cmd('ss','-H','-lunp','sport','=',':1701'),'UDP_1701_BUSY')
    need(not ok('nft','list','table','inet',TABLE),'GUARD_EXISTS')
    need(not any(x['ifname'].startswith('ppp') or x.get('link_type')=='ppp' for x in json.loads(cmd('ip','-j','link','show'))),'EXISTING_PPP_INTERFACE')
    for x in json.loads(cmd('ip','-j','-4','route','show','table','all')):
        dst=x.get('dst','default')
        if dst not in ('default','0.0.0.0/0'):need(not ip.IPv4Network(dst,strict=False).overlaps(POOL),'POOL_ROUTE_OVERLAP')
    aa=json.loads(cmd('ip','-j','-4','address','show'))
    need(any(x['ifname']=='__R81_WAN__' and any(y.get('local')==BIND for y in x.get('addr_info',[])) for x in aa),'BIND_CHANGED')
    for x in aa:
        for y in x.get('addr_info',[]):
            if y.get('family')=='inet':need(not ip.IPv4Network(y['local']+'/'+str(y['prefixlen']),strict=False).overlaps(POOL),'POOL_ADDRESS_OVERLAP')
    for line in cmd('wg','show','all','allowed-ips').splitlines():
        for token in ' '.join(line.split()[2:]).replace(',',' ').split():
            if '/' in token:
                n=ip.ip_network(token,strict=False);need(n.version!=4 or not n.overlaps(POOL),'POOL_WG_OVERLAP')
    for s in SERVICES:need(ok('systemctl','is-active','--quiet',s),'SHARED_SERVICE_INACTIVE')
    for s in ('genius-auto-vpn-r65.service','genius-r64-v6-restore.timer','genius-r61-v6.socket',UNIT,'xl2tpd.service'):
        need(cmd('systemctl','show',s,'-p','LoadState','--value')=='not-found','OLD_OR_EXISTING_UNIT')
    for package in ('ppp','xl2tpd'):
        p=subprocess.run(['dpkg-query','-W','-f=${Status}',package],text=True,capture_output=True)
        need('install ok installed' not in p.stdout,'EXISTING_PPP_PACKAGE')
    cmd('nft','-c','-f','-',stdin=GUARD)
    print('R70_PREFLIGHT=PASS',flush=True)
def init():
    os.umask(0o077);BASE.mkdir(mode=0o700);STATE.mkdir(mode=0o700);RUN.mkdir(mode=0o700)
    (BASE/'ppp').mkdir(mode=0o700);atomic(BASE/'ppp/options',OPTIONS);atomic(BASE/'ppp/pap-secrets','');atomic(BASE/'ppp/chap-secrets','')
    atomic(BASE/'xl2tpd.conf',XL2TP);dump({'schema':1,'rows':[]});atomic(STATE/'vault.key',secrets.token_bytes(32))
    p=BASE/'ppp/ip-pre-up';atomic(p,'#!/bin/sh\nexec /usr/bin/python3 -B /opt/genius-l2tp-r70/cli.py hook "$@"\n');p.chmod(0o700)
    guard_init()
    print('R70_HOST_GUARD_CLOSED=PASS',flush=True)
