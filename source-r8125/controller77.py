"""R77 root runtime: conservative one-way fastpath; normal path fallback."""
import hashlib, ipaddress, json, os, re, select, signal, subprocess, sys, time
from pathlib import Path
import fast77 as f
sys.path[:0]=['/opt/genius-auto-vpn-r55','/opt/genius-l2tp-r70']
HERE=Path(__file__).resolve().parent
EXPECTED=HERE/'production-shape.sha256'
V7UNIT='genius-auto-vpn-r55.service'
V6UNIT='genius-r70-l2tp.service'
HOOKS={'forward','prerouting','postrouting','ingress','egress'}
NETWORKS=[ipaddress.IPv4Network(x) for x in ('10.0.0.0/8','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16')]

def log(s):print(s,flush=True)
def net(value):
    return ipaddress.IPv4Network(value,strict=False)
def private(value):
    n=net(value)
    return any(n.subnet_of(p) for p in NETWORKS)
def valid_rules(rs):
    fields=[(0,'local'),(220,'220'),(32766,'main'),(32767,'default')]
    return [(r.get('priority'),str(r.get('table'))) for r in rs]==fields and all(r.get('src','all')=='all' and r.get('dst','all')=='all' and not r.get('flags',[]) and set(r)<={'priority','src','dst','table','protocol','flags'} for r in rs)
def valid_routes(rs):
    defaults=[r for r in rs if r.get('dst')=='default']
    if len(defaults)!=1:return False
    d=defaults[0]
    if d.get('dev')!='ens4' or d.get('gateway')!='10.148.0.1' or d.get('prefsrc')!='10.148.0.3' or d.get('table','main')!='main':return False
    for r in rs:
        if any(x in r for x in ('multipath','encap','nhid','via','newdst')):return False
        if r.get('dst')!='default':
            if not private(r['dst']):return False
            if r.get('type','unicast') not in ('unicast','local','broadcast'):return False
            if r.get('table','main') not in ('main','local',254,255):return False
    return True
def socket_policies_only(raw):
    lines = [' '.join(x.split()) for x in raw.splitlines()]
    return len(lines) % 2 == 0 and all(
        lines[i] in ('src 0.0.0.0/0 dst 0.0.0.0/0', 'src ::/0 dst ::/0')
        and lines[i+1] in ('socket in priority 0', 'socket out priority 0')
        for i in range(0, len(lines), 2)
    )

def topology():
    f.need(Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()=='1','R77_FORWARD_DISABLED')
    rules=json.loads(f.cmd('ip','-j','-4','rule','show'));f.need(valid_rules(rules),'R77_POLICY_RULE_DRIFT')
    rs=json.loads(f.cmd('ip','-j','-4','route','show','table','all'));f.need(valid_routes(rs),'R77_ROUTE_DRIFT')
    a=json.loads(f.cmd('ip','-j','-4','address','show'))
    f.need(all(private(x['local']) for r in a for x in r.get('addr_info',[]) if x.get('family')=='inet'),'R77_PUBLIC_LOCAL_ADDRESS')
    wan=[x['local'] for r in a if r.get('ifname')=='ens4' for x in r.get('addr_info',[]) if x.get('family')=='inet']
    f.need(wan==['10.148.0.3'],'R77_WAN_ADDRESS')
    f.need(socket_policies_only(f.cmd('ip','xfrm','policy')),'R77_XFRM_POLICY_PRESENT')

def base_snapshot(rs):
    """Remove only exact journaled extension from full ruleset."""
    out=[];by={v:[] for v in f.TABLES}
    for row in rs:
        if 'metainfo' in row:continue
        k,x=next(iter(row.items()))
        v=next((ver for ver,t in f.TABLES.items() if x.get('family')=='inet' and x.get('table')==t),None)
        if v is not None and f.split([row])[1]:by[v].append(row)
        else:out.append(row)
    for v,ext in by.items():f.ownership(v,ext,allow_detached=True)
    # Verify and project the separately journaled extension from the two
    # dedicated tables, never from any foreign table.
    for v,table in f.TABLES.items():
        own=[r for r in out if next(iter(r.values())).get('family')=='inet' and next(iter(r.values())).get('table')==table]
        f._port.project(v,own)
    return [r for r in out if not (next(iter(r.values())).get('family')=='inet' and next(iter(r.values())).get('table') in f.TABLES.values() and f._port.owned(r))]

def relevant(rs):
    chains={(x['chain']['family'],x['chain']['table'],x['chain']['name']) for x in rs if 'chain'in x and (x['chain'].get('hook') in HOOKS or not x['chain'].get('hook')) and x['chain']['family'] in ('inet','ip','ip6','netdev','bridge')}
    return chains

# Phone membership is mutable; these two foreign chains are NOT accelerated.
# Only address literals in existing, explicitly phone-scoped rules may vary.
# Keep all operators, interface selectors, owner membership, rule order,
# actions, destinations outside the phone pool and every other chain exact.
PHONE_CHAINS={('inet','genius_phone_v05','forward'):9,
              ('ip','genius_phone_v05_nat','postrouting'):4}
PHONE_OWNER='10.253.244.2'
PHONE_POOL={f'10.253.244.{i}' for i in range(6,255)}
PHONE_MARKER='R77_PHONE_MEMBER_POOL'
PHONE_TEXT=re.compile(r'\b(ip (?:saddr|daddr)(?: !=)? )\{ ([^{}]+) \}')

def phone_members(values):
    if (not isinstance(values,list) or not values
        or not all(isinstance(x,str) for x in values)
        or len(values)!=len(set(values))):
        return None
    ips=set(values)
    if not ips <= PHONE_POOL|{PHONE_OWNER} or not ips & PHONE_POOL:
        return None
    return ([PHONE_OWNER] if PHONE_OWNER in ips else [])+[PHONE_MARKER]

def phone_text(key,text):
    if key not in PHONE_CHAINS:return text,0
    count=0
    def sub(m):
        nonlocal count
        canon=phone_members(m.group(2).split(', '))
        if canon is None:return m.group(0)
        count+=1
        return m.group(1)+'{ '+', '.join(canon)+' }'
    return PHONE_TEXT.sub(sub,text),count

def phone_rule(row):
    r=row.get('rule')
    if not r or (r.get('family'),r.get('table'),r.get('chain')) not in PHONE_CHAINS:
        return 0
    matches=[e['match'] for e in r.get('expr',[]) if 'match' in e]
    if not any(m.get('op')=='==' and m.get('right')=='genius-op0'
        and m.get('left') in ({'meta':{'key':'iifname'}},{'meta':{'key':'oifname'}})
        for m in matches):
        return 0
    count=0
    for m in matches:
        right=m.get('right')
        if (m.get('left') not in ({'payload':{'protocol':'ip','field':'saddr'}},
                                  {'payload':{'protocol':'ip','field':'daddr'}})
            or m.get('op') not in ('==','!=','in')
            or not isinstance(right,dict) or set(right)!={'set'}):
            continue
        canon=phone_members(right['set'])
        if canon is not None:
            right['set']=canon
            count+=1
    return count

def fingerprint(rs):
    cs=relevant(rs);norm=[]
    for r in rs:
        k,x=next(iter(r.items()))
        if k=='metainfo' or k=='element':continue
        if k in ('chain','rule'):
            key=(x['family'],x['table'],x.get('name') if k=='chain' else x.get('chain'))
            if key not in cs:continue
        if k=='flowtable':raise ValueError('R77_FOREIGN_FLOWTABLE')
        if k not in ('table','set','map','chain','rule','counter','quota','limit'):raise ValueError('R77_UNKNOWN_NFT_OBJECT')
        z=f.normalize(r)
        phone_rule(z)
        if k in ('set','map'):z[k].pop('elem',None)
        if k=='counter':z[k].pop('packets',None);z[k].pop('bytes',None)
        norm.append(z)
    # Sort object groups but never reorder rules within a chain.
    groups={}
    for r in norm:
        k,x=next(iter(r.items()))
        name=x.get('chain') if k=='rule' else x.get('name')
        groups.setdefault((k,x.get('family',''),x.get('table',''),name or ''),[]).append(r)
    return hashlib.sha256(json.dumps([groups[k] for k in sorted(groups)],sort_keys=True,separators=(',',':')).encode()).hexdigest()

def snapshot():
    return base_snapshot(json.loads(f.nft('-j','-s','list','ruleset'))['nftables'])

def audited_initial():
    rs=snapshot()
    manifest=json.loads((HERE/'forward-baseline.json').read_text())
    wanted={(x['family'],x['table'],x['chain']) for x in manifest}
    f.need(relevant(rs)==wanted,'R77_EXTRA_PACKET_HOOK')
    for x in manifest:
        live=' '.join(f.nft('-s','list','chain',x['family'],x['table'],x['chain']).split())
        key=(x['family'],x['table'],x['chain'])
        before,n=phone_text(key,x['text'])
        after,m=phone_text(key,live)
        f.need(before==after and n==m,'R77_STATIC_CHAIN_DRIFT:'+x['table']+'/'+x['chain'])
        if key in PHONE_CHAINS:
            f.need(n==PHONE_CHAINS[key],'R77_PHONE_TEXT_SHAPE')
            jcount=sum(phone_rule(f.normalize(r)) for r in rs if
                       'rule' in r and (r['rule'].get('family'),r['rule'].get('table'),
                                         r['rule'].get('chain'))==key)
            f.need(jcount==n,'R77_PHONE_JSON_SHAPE:'+x['table']+'/'+x['chain'])
            log('R77_2_PHONE_MEMBER_SHAPE=PASS '+x['table']+'/'+x['chain'])
    return fingerprint(rs)

def active(u):
    return subprocess.run(['systemctl','is-active','--quiet',u],timeout=8).returncode==0

def v7_mapping():
    if not active(V7UNIT):return {}
    from production_host import Host
    from durable_router_stage import Store
    j=Store(Path('/var/lib/genius-auto-vpn-r55/host')).load()
    if not j or j.get('state') not in ('READY','UPDATE_INTENT'):return {}
    Host(Store(Path('/var/lib/genius-auto-vpn-r55/host'))).shape(j)
    return {'g-auto-v7':int(Path('/sys/class/net/g-auto-v7/ifindex').read_text())}

def v6_mapping():
    import fleet
    if not active(V6UNIT):return {}
    fleet.attest()
    d=fleet.load();fleet.ready_secrets(d)
    live=fleet.live_links(d)
    return {dev:int(Path('/sys/class/net',dev,'ifindex').read_text()) for dev in live.values()}

def clean_all():
    failures=[]
    for v in (7,6):
        try:f.remove(v)
        except Exception as e:
            failures.append(v);log('R77_REMOVE_REVIEW_V'+str(v)+'='+str(e))
    f.need(not failures,'R77_CLEANUP_REVIEW')

def check_main():
    f.need(os.geteuid()==0,'ROOT')
    f.ensure_run()
    topology()
    with f.lock():
        digest=audited_initial()
        for v in (7,6):f.need(not f.split(f.rows(v))[1],'R77_ALREADY_PRESENT')
        # The original runtime is still installed at preflight.
        m=v7_mapping()
        f.need(m,'R77_V7_NOT_READY')
        f.template(7,sorted(m));f.nft('-c','-f','-',stdin=f.draft(7,sorted(m)))
    import fleet
    with fleet.lock():
        m=v6_mapping()
        if m:
            port=f._port.present(6,f.rows(6));f.template(6,sorted(m),port);f.nft('-c','-f','-',stdin=f.draft(6,sorted(m),port))
    # Verify explicit multiple-device reference regardless of connected count.
    f.template(6,['ppp0','ppp1'])
    log('R77_STATIC_AND_REFERENCE_PREFLIGHT=PASS')
    return digest

def cycle(expected):
    # No broad admission. Validate complete known root topology and static
    # forwarding/postrouting chain shape before any attachment.
    topology()
    with f.lock():
        f.need(fingerprint(snapshot())==expected,'R77_FORWARDING_SHAPE_DRIFT')
        m=v7_mapping()
        if f.attach(7,m):
            f.need(fingerprint(snapshot())==expected,'R77_V7_POST_ATTACH_DRIFT')
            log('R77_V7_ATTACHED='+','.join(m))
    import fleet
    try:
        with fleet.lock():
            m=v6_mapping()
            with f.lock():
                topology()
                f.need(fingerprint(snapshot())==expected,'R77_FORWARDING_SHAPE_DRIFT')
                if f.attach(6,m):
                    f.need(fingerprint(snapshot())==expected,'R77_V6_POST_ATTACH_DRIFT')
                    log('R77_V6_ATTACHED='+','.join(sorted(m)))
    except BlockingIOError:
        # A regular engine cycle holds the fleet lock. Existing bound/ready/
        # targets gates remain authoritative; retry next iteration.
        return

def run():
    f.ensure_run()
    expected=EXPECTED.read_text().strip();f.need(len(expected)==64,'R77_BASELINE_DIGEST')
    # Monitor route/link events (best effort); also recheck all static packet
    # hook shapes every 7s. External topology changes are prohibited while
    # enabled; this is a fallback, not an atomic root-change interlock.
    monitor=subprocess.Popen(['ip','-4','monitor','route','address','link','rule'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    last=None
    try:
        while True:
            try:
                cycle(expected)
                if last!='ACTIVE':log('R77_RUNTIME=ACTIVE')
                last='ACTIVE'
            except Exception as e:
                why=str(e)[:250]
                clean_all()
                if last!=why:log('R77_RUNTIME_NORMAL_PATH='+why)
                last=why
            sel,_,_=select.select([monitor.stdout],[],[],7)
            if sel:
                if not os.read(monitor.stdout.fileno(),65536):raise RuntimeError('R77_ROUTE_MONITOR_EXITED')
                # Debounce a short burst; old live-set checks remain active.
                time.sleep(.1)
            if monitor.poll() is not None:raise RuntimeError('R77_ROUTE_MONITOR_EXITED')
    finally:
        monitor.terminate()
        try:monitor.wait(timeout=3)
        except subprocess.TimeoutExpired:monitor.kill();monitor.wait()
        clean_all()

def status():
    for v in (7,6):
        with f.lock():
            _,ext=f.split(f.rows(v));d=f.ownership(v,ext,allow_detached=True)
            if d and f.exact(ext,d['expected']):
                log('R77_V'+str(v)+'='+json.dumps({'state':'ATTACHED','devices':sorted(d['devices']),'objects':len(ext)}))
            else:log('R77_V'+str(v)+'=NORMAL_PATH')
def main():
    os.umask(0o077);f.need(os.geteuid()==0,'ROOT')
    a=sys.argv[1:]
    if a==['preflight']:
        digest=check_main()
        log('R77_BASELINE='+digest)
    elif a==['run']:run()
    elif a==['close']:clean_all()
    elif a==['status']:status()
    else:raise ValueError('COMMAND')
if __name__=='__main__':
    signal.signal(signal.SIGTERM,lambda *_:(_ for _ in ()).throw(KeyboardInterrupt()))
    try:main()
    except KeyboardInterrupt:pass
    except Exception as e:
        log('R77_REVIEW='+str(e)[:300]);raise SystemExit(1) from None
