#!/usr/bin/env python3
"""RouterOS v6/v7 disabled-only no-leak and fallback overlay acceptance.

Derives selectors from the current owned prefix and port journals.
Does not touch existing routes, connection marks, FastTrack, host firewall
or VPN services. Only journal-owned disabled candidates are added/removed.
The result is RouterOS matcher/route API compatibility, NOT live activation.
"""
import contextlib,hashlib,ipaddress,json,os,re,shutil,subprocess,sys,tempfile,time
from pathlib import Path
import source_failover_cleanup_exact81 as x
from source_manual_audit81 import code
from r8125_disabled_stage import Journal,OID,equal
HERE=Path(__file__).resolve().parent
P={'FILTER':'/ip/firewall/filter/','MANGLE':'/ip/firewall/mangle/','ROUTE':'/ip/route/'}
MATCH=('in-interface','src-address','dst-address-list','dst-address-type','protocol','dst-port')
need=x.need
def emit(k,v):print('R81_FAILOVER_STAGE_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'))
def flag(v):return v in ('yes','true')
def active(row):return not flag(row.get('disabled')) and not flag(row.get('invalid'))
def eq(k,a,b):
    if k in ('disabled','passthrough'):return flag(a)==flag(b) and (a is not None or b=='false')
    if k=='blackhole':return a in ('yes','true','') if b=='true' else a in ('no','false',None)
    if k=='protocol':return a==b or a=={'tcp':'6','udp':'17'}.get(b)
    return equal(k,a,b)
def port_items(j):
    a=j.get('port81') or {}
    need(a.get('phase')=='ACTIVE' and not a.get('pending') and a.get('objects'),'PORT_JOURNAL_NOT_READY')
    return a
def prefix_items(v,j):
    if v==7:
        return [dict(kind=a['kind'],fields=a['fields'],id=a['id']) for a in j['objects'] if a['kind'] in ('MANGLE','ROUTE')]
    return [dict(kind='MANGLE' if a['path']==P['MANGLE'] else 'ROUTE',fields=a['row'],id=a['row']['.id']) for a in j['objects'].values() if a['path'] in (P['MANGLE'],P['ROUTE'])]
def plan(v,identity,j):
    need(v in (6,7) and j.get('pending') is None,'BASE_JOURNAL_PENDING')
    po=port_items(j);pi=prefix_items(v,j)
    port=[dict(kind=a['kind'],fields=a['fields'],id=a['row']['.id']) for a in po['objects'] if a['kind'] in ('MANGLE','ROUTE')]
    prefix_marks=[a for a in pi if a['kind']=='MANGLE' and a['fields'].get('action')==('mark-connection' if v==7 else 'mark-routing')]
    pl={a['fields'].get('dst-address-list') for a in prefix_marks}
    need(len(pl)==1 and None not in pl,'PREFIX_LIST_SCOPE')
    prefix_list=next(iter(pl))
    need(re.fullmatch(r'g47-[0-9a-f]{16}-dst' if v==7 else r'g71-[0-9a-f]{12}-d',prefix_list),'PREFIX_LIST_TAG')
    ptag=po['tag'];need(re.fullmatch(r'g8125-[0-9a-f]{12}',ptag),'PORT_TAG')
    lst=ptag+'-admit'
    conn=[a for a in port if a['kind']=='MANGLE' and a['fields'].get('action')=='mark-connection']
    scopes=set();sels=[]
    for a in conn:
        f=a['fields'];dev=f.get('in-interface');src=f.get('src-address');proto=f.get('protocol')
        need(isinstance(dev,str) and 0<len(dev.encode())<=128 and not dev.startswith(('!','*')) and not any(ord(c)<32 for c in dev),'LAN_SELECTOR')
        need(ipaddress.IPv4Network(src).prefixlen>0 and proto in ('tcp','udp') and f.get('dst-address-list')==lst and f.get('dst-port') and f.get('dst-address-type')=='!local','PORT_SELECTOR')
        scope=(dev,src);scopes.add(scope)
        sels.append(('port',{k:f[k] for k in MATCH if k in f}))
    need(scopes and len(scopes)<=64,'EMPTY_SCOPE')
    for dev,src in sorted(scopes):
        for proto in ('tcp','udp'):
            sels.append(('prefix',{'in-interface':dev,'src-address':src,'dst-address-list':prefix_list,'dst-address-type':'!local','protocol':proto}))
    need(len(sels)==len({canonical(s) for s in sels}),'DUPLICATE_SELECTOR')
    tag='g81f'+hashlib.sha256(identity.encode()).hexdigest()[:12]
    iface='genius-auto-vpn-r16' if v==7 else 'genius-l2tp-r70'
    allrules=[]
    for typ,s in sels:
        sig=hashlib.sha256(canonical(s).encode()).hexdigest()[:12]
        allrules.append({'kind':'FILTER','type':typ,'fields':dict(s,chain='forward',action='drop',**{'out-interface':'!'+iface,'disabled':'true','comment':tag+'-guard-'+sig})})
        allrules.append({'kind':'MANGLE','type':typ,'fields':dict(s,chain='prerouting',action='mark-routing',**{'new-routing-mark':'main','passthrough':'false','disabled':'true','comment':tag+'-wan-'+sig})})
    tablekey='routing-table' if v==7 else 'routing-mark'
    tables={a['fields'].get(tablekey) for a in pi+port if a['kind']=='ROUTE'}
    need(len(tables)==2 and all(isinstance(t,str) and t!='main' and re.fullmatch(r'(?:g47-[0-9a-f]{16}(?:-vpn)?|g71-[0-9a-f]{12}|g8125-[0-9a-f]{12})',t) for t in tables),'OWNED_TABLES')
    for t in sorted(tables):
        f={'dst-address':'0.0.0.0/0',tablekey:t,'distance':'254','disabled':'true','comment':tag+'-blackhole-'+hashlib.sha256(t.encode()).hexdigest()[:10]}
        f.update({'blackhole':'true'} if v==7 else {'type':'blackhole'})
        allrules.append({'kind':'ROUTE','type':'blackhole','fields':f})
    # Test one representative IP and one representative configured-port
    # selector in both TCP/UDP, plus both actual owned routing tables.
    first=sorted(scopes)[0]
    chosen=[]
    for typ in ('prefix','port'):
        for proto in ('tcp','udp'):
            r=next((a for a in allrules if a['kind']=='FILTER' and a['type']==typ and (a['fields']['in-interface'],a['fields']['src-address'])==first and a['fields']['protocol']==proto),None)
            need(r is not None,'REPRESENTATIVE_SELECTOR')
            sig=r['fields']['comment'].rsplit('-',1)[-1]
            chosen.extend([r,next(a for a in allrules if a['kind']=='MANGLE' and a['fields']['comment'].endswith(sig))])
    chosen.extend(a for a in allrules if a['kind']=='ROUTE')
    return {'tag':tag,'binding':identity,'version':v,'candidate_count':len(allrules),'scopes':len(scopes),'port_selectors':len(conn),'resources':chosen,'anchors':pi+port}
def read_one(reader,kind,f):
    fields=','.join(dict.fromkeys(['.id','comment','disabled','dynamic','invalid',*(['active'] if kind=='ROUTE' else []),*f.keys()]))
    return x.one(reader(P[kind],fields,['?comment='+f['comment']]),'comment',f['comment'])
def verify(row,f,kind):
    need(row is not None and OID.fullmatch(row.get('.id','')) and not flag(row.get('dynamic')),'CANDIDATE_ID')
    mismatch=[k for k,v in f.items() if not eq(k,row.get(k),v)]
    if mismatch:
        emit('MISMATCH',{'kind':kind,'fields':mismatch})
        raise ValueError('CANDIDATE_READBACK')
    need(flag(row.get('disabled')),'CANDIDATE_NOT_DISABLED')
    if kind=='ROUTE':need(not flag(row.get('active')),'DISABLED_ROUTE_ACTIVE')
def command(kind,op,f):
    need(kind in P and op in ('add','remove'),'COMMAND_SCOPE')
    return [P[kind]+op]+['='+k+'='+('yes' if v=='true' else 'no' if v=='false' else v) for k,v in f.items()]
def anchor_read(reader,a):
    f=a['fields'];fields={k:v for k,v in f.items() if k in ('comment','chain','action','new-routing-mark','dst-address-list','in-interface','src-address','protocol','dst-port','dst-address','routing-table','routing-mark','gateway')}
    row=read_one(reader,a['kind'],fields)
    need(row and row.get('.id')==a['id'] and active(row) and all(eq(k,row.get(k),v) for k,v in fields.items()),'OWNED_ANCHOR_DRIFT')
    return row
def find_anchors(d,reader):
    owned=[a for a in d['anchors'] if a['kind']=='MANGLE']
    # Read actual ordered chain and select the earliest owned prerouting entry.
    rows=reader(P['MANGLE'],'.id,comment,chain,disabled,dynamic')
    ids={a['id']:a for a in owned}
    m=next((r for r in rows if r.get('.id') in ids and r.get('chain')=='prerouting' and active(r)),None)
    need(m is not None,'MANGLE_ANCHOR')
    anchor_read(reader,ids[m['.id']])
    filters=reader(P['FILTER'],'.id,chain,action,disabled,dynamic')
    f=next((r for r in filters if r.get('chain')=='forward' and not flag(r.get('dynamic')) and OID.fullmatch(r.get('.id',''))),None)
    # Append only if no static forward rules exist.
    return m['.id'],f['.id'] if f else None
def cleanup(stage,reader,writer,identity):
    j=stage.load()
    if j is None:return 0
    need(j['binding']==identity and j['version'] in (6,7),'STAGE_JOURNAL_IDENTITY')
    count=0
    for a in reversed(j['resources']):
        k,f=a['kind'],a['fields'];r=read_one(reader,k,f)
        if r is None:continue
        need(a.get('attempted') is True,'UNATTEMPTED_CANDIDATE_PRESENT')
        # An acknowledged add had exact pre-add absence, and its first
        # disabled readback was durably recorded under the controller lock.
        # For an unacknowledged add require full expected shape instead.
        if a.get('observed_id'):
            need(r['.id']==a['observed_id'] and flag(r.get('disabled')) and not flag(r.get('dynamic')) and (k!='ROUTE' or not flag(r.get('active'))),'STAGE_CLEANUP_ID_OR_INERTNESS')
        else:
            verify(r,f,k)
        writer(command(k,'remove',{'.id':r['.id']}))
        need(read_one(reader,k,f) is None,'STAGE_REMOVE_READBACK');count+=1
    need(not any(read_one(reader,a['kind'],a['fields']) for a in j['resources']),'STAGE_CLEANUP_REMAINS')
    stage.path.unlink()
    return count
def run(v,peer,identity,healthjournal,reader,writer):
    name=x.TARGETS[v][0]
    need(healthjournal.load() is None,'HEALTH_TEST_JOURNAL_REMAINS')
    stage=Journal(healthjournal.path.parent/('r81-failover-disabled-'+str(v)+'.json'))
    if stage.load() is not None:
        n=cleanup(stage,reader,writer,identity)
        return {'router':name,'result':'REVIEW','previous_interruption_cleaned':n}
    path=healthjournal.path.parent/('r49-stage.json' if v==7 else 'route71-3.json')
    j=Journal(path).load();need(j is not None,'BASE_JOURNAL_MISSING')
    d=plan(v,identity,j);ma,fa=find_anchors(d,reader)
    # Validate current owned routes in both tables before accepting blackhole
    # candidates, and the exact selected port/prefix source scope.
    for a in [a for a in d['anchors'] if a['kind']=='ROUTE'][:1]+[a for a in d['anchors'] if a['kind']=='ROUTE' and a['fields'].get('dst-address')=='0.0.0.0/0']:
        anchor_read(reader,a)
    for a in d['resources']:need(read_one(reader,a['kind'],a['fields']) is None,'CANDIDATE_COLLISION')
    emit('PLAN',{'router':name,'version':v,'scopes':d['scopes'],'port_selectors':d['port_selectors'],'full_candidate_objects':d['candidate_count'],'representative_objects':len(d['resources'])})
    # Persist the complete disabled-only exact intent before the first add.
    journal={'binding':identity,'version':v,'resources':d['resources']}
    stage.save(journal)
    good=0;report={}
    try:
        for a in d['resources']:
            k,f=a['kind'],a['fields'];args=dict(f)
            if k=='MANGLE':args['place-before']=ma
            if k=='FILTER' and fa:args['place-before']=fa
            need(read_one(reader,k,f) is None,'CANDIDATE_COLLISION')
            a['attempted']=True;stage.save(journal)
            writer(command(k,'add',args))
            r=read_one(reader,k,f)
            if r and flag(r.get('disabled')) and not flag(r.get('dynamic')) and (k!='ROUTE' or not flag(r.get('active'))):
                a['observed_id']=r['.id'];stage.save(journal)
            verify(r,f,k)
            good+=1
            emit('READBACK',{'router':name,'kind':k,'selector':a['type'],'disabled':True})
        # Order proof for every staged mangle and forward guard.
        for k,anchor in (('MANGLE',ma),('FILTER',fa)):
            if anchor is None:continue
            rows=reader(P[k],'.id,comment,chain,disabled')
            positions={r['.id']:i for i,r in enumerate(rows) if '.id' in r}
            for a in d['resources']:
                if a['kind']!=k:continue
                r=read_one(reader,k,a['fields']);verify(r,a['fields'],k)
                need(positions[r['.id']]<positions[anchor],'STAGE_ORDER')
        report={'router':name,'version':v,'disabled_readback':good,'result':'PASS','full_candidate_objects':d['candidate_count']}
    except Exception as e:
        report={'router':name,'version':v,'disabled_readback':good,'result':'REVIEW','reason':code(e)}
        emit('REVIEW',report)
    finally:
        removed=cleanup(stage,reader,writer,identity)
        report.update(cleanup='PASS',removed=removed)
    return report
def main():
    if sys.argv[1:]==['--v7-worker']:
        emit('V7',x.run_v7(run));return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    count=0
    with tempfile.TemporaryDirectory(prefix='genius-r81-failover-stage-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for n in (Path(__file__).name,'source_failover_cleanup_exact81.py','source_manual_audit81.py','source_failover_probe81.py','source_failover_lease81.py','source_failover_counter81.py','r8125_disabled_stage.py','r8125_port_policy.py'):
            shutil.copyfile(HERE/n,stage/n);(stage/n).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=420s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--v7-worker']
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=440)
        for line in p.stdout.splitlines():
            if line.startswith(('R81_FAILOVER_STAGE_','R81_EXACT_CLEANUP_')):print(line,flush=True)
        rr=[json.loads(l.split('=',1)[1]) for l in p.stdout.splitlines() if l.startswith('R81_FAILOVER_STAGE_V7=')]
        if p.returncode==0 and len(rr)==1 and rr[0].get('result')=='PASS':count+=1
    try:
        for attempt in range(3):
            try:
                r=x.run_v6(run);break
            except (TimeoutError,ConnectionError,OSError):
                if attempt==2:raise
                emit('RECONNECT',{'version':6});time.sleep(.5)
        emit('V6',r)
        if r.get('result')=='PASS':count+=1
    except Exception as e:emit('V6_REVIEW',{'reason':code(e)})
    print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; ROUTING_SERVICE_RESTARTS=0; PRODUCTION_ACTIVATION=NO')
    print('RESULT=R81_ROUTEROS_DISABLED_FAILOVER_SHAPE_'+('PASS' if count==2 else 'REVIEW'),flush=True)
    if count!=2:sys.exit(1)
if __name__=='__main__':
    try:main()
    except Exception as e:emit('REVIEW',{'reason':code(e)});sys.exit(1)
