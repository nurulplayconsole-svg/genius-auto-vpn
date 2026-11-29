#!/usr/bin/env python3
"""Read-only marked IPv4 connection and existing nft counter telemetry.

No firewall writes, connection resets, accounting sysctl, endpoint storage or
router API. Per-port counts are conntrack entries, not an app classifier.
"""
import ipaddress, json, os, grp, re, selectors, stat, subprocess, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
sys.path.insert(0, '/opt/genius-fast77')
from port_config81 import PORTS,current_ports
from r8125_port_gate import MARKS, TABLES, PORTSET, READY

REPORT=Path('/var/lib/genius-r73-telemetry/ports81.json')
INTERVAL=1
FLOW_INTERVAL=10
FLOW_MAX_AGE=25
MAX_DUMP=16*1024*1024
MAX_LINE=8192
ACTIONS=('NEW','OUT','BACK','NAT')
PROTO=('tcp','udp')
MARKER=Path('/etc/genius-r81/port-policy-enabled')

def number(x):
    return type(x) is int and 0<=x<=2**64-1

def run_read(args,consume,*,timeout=4,limit=MAX_DUMP):
    """Bound both wall time and bytes; no raw output is ever written."""
    with subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,env={**os.environ,'LC_ALL':'C'}) as p:
        try:
            deadline=time.monotonic()+timeout
            total=0
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ)
                while True:
                    remaining=deadline-time.monotonic()
                    if remaining<=0 or not sel.select(remaining):raise ValueError('READ_TIMEOUT')
                    data=os.read(p.stdout.fileno(),65536)
                    if not data:break
                    total+=len(data)
                    if total>limit:raise ValueError('READ_LIMIT')
                    consume(data)
            if p.wait(timeout=max(.01,deadline-time.monotonic())):
                raise ValueError('READ_FAILED')
        finally:
            if p.poll() is None:p.kill();p.wait()

def zero(configured=None):
    return {str(p):{'tcp':0,'udp':0} for p in (current_ports() if configured is None else configured)}

def flow(line,v,configured=None):
    parts=line.split()
    if not parts:return None
    # Extended conntrack output: original tuple precedes reply tuple.
    if len(parts)<4 or parts[0]!='ipv4' or parts[2] not in PROTO:
        raise ValueError('FLOW_FORMAT')
    proto=parts[2]
    vals={}
    marks=[]
    for part in parts[4:]:
        k,sep,val=part.partition('=')
        if not sep:continue
        if k=='mark':marks.append(val)
        elif k in ('src','dst','sport','dport') and k not in vals:vals[k]=val
    if len(marks)!=1 or int(marks[0],16 if marks[0].startswith('0x') else 10)!=int(MARKS[v],16):
        raise ValueError('FLOW_MARK')
    if set(vals)!= {'src','dst','sport','dport'}:raise ValueError('FLOW_TUPLE')
    src=ipaddress.IPv4Address(vals['src'])
    if src not in ipaddress.IPv4Network('10.253.'+str(246 if v==7 else 247)+'.0/24'):
        raise ValueError('FLOW_SOURCE')
    p=int(vals['dport'])
    if p not in (current_ports() if configured is None else configured):raise ValueError('FLOW_PORT')
    return str(p),proto

def conn_counts(v):
    configured=current_ports();counts=zero(configured);pending=b''
    def consume(data):
        nonlocal pending
        pending+=data
        lines=pending.split(b'\n');pending=lines.pop()
        if len(pending)>MAX_LINE:raise ValueError('FLOW_LINE_LIMIT')
        for line in lines:
            if len(line)>MAX_LINE:raise ValueError('FLOW_LINE_LIMIT')
            item=flow(line.decode('ascii'),v,configured)
            if item:counts[item[0]][item[1]]+=1
    run_read(['conntrack','-L','-f','ipv4','-m',MARKS[v]+'/0xffffffff','-o','extended'],consume)
    if pending:consume(b'\n')
    return counts

def set_elements(rows,table,name):
    found=[r['set'] for r in rows if r.get('set',{}).get('name')==name and r['set'].get('table')==table]
    if len(found)!=1:raise ValueError('SET')
    es=list(found[0].get('elem',[]))
    for r in rows:
        e=r.get('element',{})
        if e.get('table')==table and e.get('name')==name:es.extend(e.get('elem',[]))
    return es

def inspect_table(rows,v,include_ports=False):
    table=TABLES[v]
    es=set_elements(rows,table,PORTSET)
    vals=[x.get('elem',{}).get('val') if isinstance(x,dict) else x for x in es]
    if any(type(x) is not int for x in vals) or len(vals)!=len(set(vals)) or not set(PORTS)<=set(vals)<=set(current_ports()):raise ValueError('PORTSET')
    ready=set_elements(rows,table,READY)
    leases=0
    for x in ready:
        e=x.get('elem',{}) if isinstance(x,dict) else {}
        if number(e.get('expires')) and e['expires']>0:leases+=1
    if leases>150:raise ValueError('LEASE_COUNT')
    counters={}
    for action in ACTIONS:
        matches=[x['rule'] for x in rows if x.get('rule',{}).get('comment')=='R8125-PORT-'+action
                 and x['rule'].get('table')==table and x['rule'].get('family')=='inet']
        if len(matches)!=1:raise ValueError('COUNTER_RULE')
        rule=matches[0]
        if rule.get('chain')!=('forward' if action!='NAT' else ('r36_nat' if v==7 else 'natout')):
            raise ValueError('COUNTER_CHAIN')
        found=[x['counter'] for x in rule.get('expr',[]) if 'counter' in x]
        if len(found)!=1 or not isinstance(found[0],dict) or not all(number(found[0].get(k)) for k in ('packets','bytes')) or not number(rule.get('handle')):
            raise ValueError('COUNTER_FORMAT')
        counters[action]={**{k:found[0][k] for k in ('packets','bytes')},'handle':rule['handle']}
    return (leases,counters,sorted(vals)) if include_ports else (leases,counters)

def table_sample(v):
    raw=bytearray()
    run_read(['nft','-j','-a','list','table','inet',TABLES[v]],raw.extend,limit=4*1024*1024)
    return inspect_table(json.loads(raw)['nftables'],v,include_ports=True)

def sync_readback(v,configured,ready):
    p=Path('/var/lib/genius-auto-vpn-r55/status.json' if v==7 else '/var/lib/genius-l2tp-r70/routing71.json')
    try:
        with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'r') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_size>1024*1024:return False
            d=json.load(f)
        return (d.get('port_configured_ports')==configured and d.get('port_policy_enabled') is True
            and number(d.get('updated')) and 0<=time.time()-d['updated']<=900
            and d.get('port_synced')==ready and d.get('port_review')==0
            and d.get('status') in ('SYNCED','WAITING','PAUSED') and ready is not None)
    except (OSError,ValueError,TypeError,KeyError):return False

def marker():
    try:
        st=MARKER.lstat()
        return stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and MARKER.read_bytes()==b'R8125_PORT_POLICY_ENABLED\n'
    except FileNotFoundError:return False

def read_flows():
    """Slow conntrack reads never block the one-second counter sampler."""
    out={}
    for v in (6,7):
        try:out[v]=(time.monotonic(),conn_counts(v))
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
            out[v]=(time.monotonic(),None)
        else:out[v]=(time.monotonic(),out[v][1])
    return out

def sample(previous=None,flows=None):
    # Invalid persistent configuration is not reported as enabled.
    try:configured=list(current_ports())
    except (OSError,ValueError,KeyError):configured=list(PORTS)
    result={'schema':1,'updated':None,'enabled':None,'versions':{},'ports':configured}
    try:result['enabled']=marker()
    except (OSError,ValueError):pass
    cache={}
    for v in (6,7):
        d={'ready':None,'counters':None,'flows':None,'out_bps':None,'back_bps':None,'counter_updated':None}
        try:
            sampled=table_sample(v);ready,counters=sampled[:2]
            d['effective_ports']=sampled[2] if len(sampled)==3 else list(PORTS)
            d['ready']=ready
            d['router_sync']=d['effective_ports']==configured and sync_readback(v,configured,ready)
            ts=time.monotonic()
            old=(previous or {}).get(v)
            if old and .5<=ts-old[0]<=3.5:
                for key,field in (('OUT','out_bps'),('BACK','back_bps')):
                    n=counters[key];p=old[1][key]
                    if n['handle']==p['handle'] and n['bytes']>=p['bytes']:
                        d[field]=round(8*(n['bytes']-p['bytes'])/(ts-old[0]))
            cache[v]=(ts,counters)
            d['counter_updated']=int(time.time())
            d['counters']={k:{'packets':x['packets'],'bytes':x['bytes']} for k,x in counters.items()}
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):pass
        if flows is None: # one-shot diagnostic retains a full synchronous read
            try:d['flows']=conn_counts(v)
            except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):pass
        else:
            stamp,counts=flows.get(v,(None,None))
            if stamp is not None and 0<=time.monotonic()-stamp<=FLOW_MAX_AGE:
                d['flows']=counts
        if d['flows'] is not None and set(d['flows'])!={str(p) for p in configured}:d['flows']=None
        result['versions'][str(v)]=d
    result['updated']=int(time.time())
    return result,cache

def publish(data):
    st=REPORT.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:raise ValueError('REPORT_DIRECTORY')
    gid=grp.getgrnam('geniusautovpn5').gr_gid
    fd,tmp=tempfile.mkstemp(dir=REPORT.parent,prefix='.ports81-')
    try:
        with os.fdopen(fd,'w') as f:
            os.fchmod(f.fileno(),0o640);os.fchown(f.fileno(),0,gid)
            json.dump(data,f,separators=(',',':'),allow_nan=False)
        os.replace(tmp,REPORT)
    finally:Path(tmp).unlink(missing_ok=True)

def main():
    if os.geteuid()!=0:raise SystemExit('ROOT_REQUIRED')
    if sys.argv[1:]==['--sample']:
        print(json.dumps(sample()[0],separators=(',',':')))
        return
    if sys.argv[1:]:raise SystemExit('INVALID_MODE')
    previous=None;flows={};future=None;next_flow=0
    with ThreadPoolExecutor(max_workers=1,thread_name_prefix='conntrack-read') as pool:
        while True:
            start=time.monotonic()
            if future is not None and future.done():
                try:flows=future.result()
                except Exception:flows={}
                future=None
            if future is None and start>=next_flow:
                future=pool.submit(read_flows)
                next_flow=start+FLOW_INTERVAL
            data,previous=sample(previous,flows)
            publish(data)
            time.sleep(max(.05,INTERVAL-(time.monotonic()-start)))

if __name__=='__main__':main()
