#!/usr/bin/env python3
"""Read-only live evidence for extra ports, aggregate counts only.

No config writes, generated traffic, packet payload, address output, or
persistent flow identifiers. Marked conntrack reply evidence is not a
per-port packet capture or a test of all routers.
"""
import hashlib,hmac,json,os,re,secrets,sys,time

def emit(key,data):
    print('R81_EXTRA_PORT_'+key+'='+json.dumps(data,sort_keys=True),flush=True)
def need(ok,msg):
    if not ok:raise ValueError(msg)
def observation(line,v,configured,extra,ready,mon,key):
    item=mon.flow(line,v,configured)
    if item is None:return None
    p,proto=item
    if int(p) not in extra:return None
    fields=line.split()
    orig={}
    for word in fields:
        a,eq,b=word.partition('=')
        if eq and a in ('src','dst','sport','dport') and a not in orig:orig[a]=b
    if orig.get('src') not in ready:return None
    # Only a fully accounted reply or ASSURED conntrack state counts as
    # positive return evidence; absence of UNREPLIED alone is insufficient.
    pk=[int(x[8:]) for x in fields if re.fullmatch(r'packets=[0-9]+',x)]
    replied='[UNREPLIED]' not in fields and ('[ASSURED]' in fields or len(pk)==2 and all(n>0 for n in pk))
    # Per-process HMAC identifiers are never printed, written, or persisted.
    ident=hmac.digest(key,('\0'.join([str(v),proto,*(orig[k] for k in ('src','dst','sport','dport'))])).encode(),hashlib.sha256)
    return (p,proto),ident,replied

def snapshot(v,configured,extra,mon,host,key):
    raw=bytearray()
    mon.run_read(['nft','-j','-a','list','table','inet',mon.TABLES[v]],raw.extend,limit=4*1024*1024)
    rows=json.loads(raw)['nftables'];count,counters,ports=mon.inspect_table(rows,v,include_ports=True)
    leases=host.coverage(v,mon.set_elements(rows,mon.TABLES[v],mon.READY))
    need(len(leases)==count and ports==list(configured) and mon.sync_readback(v,list(configured),count),'PORT_SYNC_PENDING')
    flows={};pending=b''
    def consume(data):
        nonlocal pending
        pending+=data
        lines=pending.split(b'\n');pending=lines.pop()
        need(len(pending)<=mon.MAX_LINE,'FLOW_LINE_LIMIT')
        for line in lines:
            need(len(line)<=mon.MAX_LINE,'FLOW_LINE_LIMIT')
            x=observation(line.decode('ascii'),v,configured,extra,leases,mon,key)
            if x:
                pair,ident,replied=x
                flows.setdefault(pair,{})[ident]=replied
    mon.run_read(['conntrack','-L','-f','ipv4','-m',mon.MARKS[v]+'/0xffffffff','-o','extended'],consume)
    if pending:consume(b'\n')
    return count,counters,flows

def merge_observations(first,seen,new,flows,initial):
    for pair,items in flows.items():
        if initial:first.setdefault(pair,set()).update(items)
        for ident,replied in items.items():
            if replied:
                seen.setdefault(pair,set()).add(ident)
                if not initial and ident not in first.get(pair,set()):new.setdefault(pair,set()).add(ident)

def main():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(sys.argv[1:] in ([],['--sample']),'MODE')
    sys.path[:0]=['/opt/genius-fast77','/opt/genius-r81-port-monitor']
    import port_config81 as cfg
    import port_monitor81 as mon
    import port_host81 as host
    extra=tuple(cfg.read());configured=tuple(cfg.current_ports())
    emit('CONFIGURED',{'base_count':len(cfg.PORTS),'extra_ports':list(extra),'total':len(configured)})
    if not extra:
        print('RESULT=R81_DYNAMIC_PORT_TRAFFIC_NO_EXTRA_PORTS_ADDED',flush=True);return
    need(mon.marker(),'PORT_POLICY_DISABLED')
    key=secrets.token_bytes(32)
    states={v:{'first':{},'seen':{},'new':{},'samples':0,'errors':0,'start':None,'last':None,'ready':None} for v in (6,7)}
    end=time.monotonic()+(0 if sys.argv[1:]==['--sample'] else 45)
    while True:
        for v,s in states.items():
            try:
                need(tuple(cfg.current_ports())==configured,'PORT_CONFIG_CHANGED')
                ready,counters,flows=snapshot(v,configured,extra,mon,host,key)
                merge_observations(s['first'],s['seen'],s['new'],flows,s['samples']==0)
                if s['start'] is None:s['start']=counters
                s['last']=counters;s['ready']=ready;s['samples']+=1
            except (OSError,ValueError,RuntimeError,TypeError,KeyError):
                s['errors']+=1
            need(sum(len(x) for field in ('first','seen','new') for x in s[field].values())<=200000,'OBSERVATION_LIMIT')
        if time.monotonic()>=end:break
        time.sleep(min(5,max(0,end-time.monotonic())))
    need(tuple(cfg.current_ports())==configured,'PORT_CONFIG_CHANGED')
    reports={};coverage=0;new_coverage=0
    for v,s in states.items():
        pairs={}
        for p in extra:
            pairs[str(p)]={}
            for proto in ('tcp','udp'):
                pair=(str(p),proto)
                n=len(s['seen'].get(pair,set()));nn=len(s['new'].get(pair,set()))
                coverage+=int(n>0);new_coverage+=int(nn>0)
                pairs[str(p)][proto]={'reply_evidence_flows':n if s['samples'] else None,'new_reply_evidence_flows':nn if s['samples'] else None}
        delta={}
        if s['start'] is not None:
            for k,a in s['start'].items():
                b=s['last'][k]
                delta[k]=b['packets']-a['packets'] if b['handle']==a['handle'] and b['packets']>=a['packets'] else None
        reports[str(v)]={'verified_port_gate_samples':s['samples'],'unavailable_samples':s['errors'],'ready_routers':s['ready'],
                         'all_port_policy_packet_delta_not_per_port':delta,'extra_ports':pairs}
    emit('TRAFFIC',reports)
    emit('COVERAGE',{'tested_combinations':len(extra)*4,'reply_evidence_combinations':coverage,'new_reply_evidence_combinations':new_coverage})
    print('CONFIGURATION_WRITES=0; SERVICE_RESTARTS=0; CUSTOMER_PAYLOAD_CAPTURE=NO',flush=True)
    if new_coverage==len(extra)*4:
        result='ALL_EXTRA_PORT_PROTOCOL_VERSION_COMBINATIONS_OBSERVED'
    elif coverage:
        result='REAL_TRAFFIC_OBSERVED_PARTIAL_COMBINATIONS'
    elif all(s['samples'] for s in states.values()):
        result='WAITING_FOR_MATCHING_REAL_TRAFFIC'
    else:result='GATE_OR_CONNTRACK_REVIEW'
    print('RESULT=R81_DYNAMIC_PORT_TRAFFIC_'+result,flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        msg=str(e)
        print('RESULT=R81_DYNAMIC_PORT_TRAFFIC_REVIEW_'+(msg if re.fullmatch('[A-Z0-9_]{1,100}',msg) else type(e).__name__),flush=True);sys.exit(1)
