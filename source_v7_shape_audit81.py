#!/usr/bin/env python3
"""OPSS strict overlay shape diagnosis. Read-only, no guard relaxation.

Compare the exact existing journal to the same reduced read-back used by the
production controller. For mismatches only, query the same owned row ID for
the exact field. No values, source scripts, keys, or identities are exported.
"""
import json, os, re, shutil, stat, subprocess, sys, tempfile
from pathlib import Path
import failover_runtime81 as fo
import source_failover_cleanup_exact81 as exact
import source_wgcf_router_pilot81 as pilot
from r8125_disabled_stage import Journal, OID
from source_ddos_integration_audit81 import safe_read
from source_manual_audit81 import code

HERE=Path(__file__).resolve().parent
LIVE=Path('/opt/genius-fast77/failover_runtime81.py')
EXPECTED='12c99e6fec17cf655369cbe74ec2738d29aa21f4c257f95286a8ab86eb5467ba'
PEER='10.253.246.8'
OTHER='10.253.246.6'
MARKER='RESULT=R81_V7_SHAPE_READONLY_COMPLETE'
FIELDS={k:set(v.split(',')) for k,v in fo.FIELDS.items()}
FIELDS['SCHED'].add('on-event')
MAX_DETAILS=12

def need(ok,why):
    if not ok:raise ValueError(why)
def emit(k,v):print('R81_V7_SHAPE_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def never_write(*_):raise ValueError('READ_ONLY_WRITE_REJECTED')
def ro_exchange(sock,words):
    # Exact authentication is provided by the shared bound-session helper;
    # even an accidental mutation from a caller cannot reach the wire.
    allowed={'/login','/system/identity/print','/system/resource/print',*(p+'print' for p in fo.PATHS.values())}
    need(isinstance(words,list) and words and words[0] in allowed,'READ_ONLY_COMMAND')
    return pilot.exchange(sock,words)
def state_class(v):
    if v is None:return 'MISSING'
    if not isinstance(v,str):return 'NON_STRING'
    if v=='':return 'EMPTY'
    if v in ('true','yes'):return 'TRUE'
    if v in ('false','no'):return 'FALSE'
    return 'TEXT'
def field_detail(field,expected,observed):
    result={'expected_class':state_class(expected),'observed_class':state_class(observed)}
    # Only fixed non-secret numeric/symbolic matcher representations.
    patterns={'icmp-options':r'[0-9]{1,3}:[0-9]{1,3}(?:-[0-9]{1,3})?',
              'interval':r'(?:[0-9]{1,5}s|[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,3})?)',
              'start-time':r'[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,3})?',
              'protocol':r'(?:icmp|tcp|udp|1|6|17)',
              'disabled':r'(?:true|false|yes|no)','passthrough':r'(?:true|false|yes|no)'}
    if field in patterns:
        for k,v in (('expected_form',expected),('observed_form',observed)):
            if isinstance(v,str) and re.fullmatch(patterns[field],v):result[k]=v
    return result
def field_mismatches(a,row):
    k=a['kind'];f=a['fields'];state=k=='FILTER' and f.get('chain','').endswith('-state')
    return [field for field,v in f.items() if not (state and field in ('comment','disabled')) and
            not (k=='SCHED' and field=='comment' and row.get(field) in (None,'')) and
            not fo.comparable(field,row.get(field),v)]
def reread_field(a,row,field,call):
    k=a['kind'];oid=a.get('id')
    if field not in FIELDS[k]:return {'exact_query':'FIELD_NOT_ALLOWLISTED'}
    need(isinstance(oid,str) and OID.fullmatch(oid) and row.get('.id')==oid and not fo.flag(row.get('dynamic')),'FIELD_QUERY_IDENTITY')
    fields=','.join(dict.fromkeys(('.id','dynamic',field))) if k!='SCHED' else '.id,'+field
    w=[fo.PATHS[k]+'print','=.proplist='+fields,'?.id='+oid]
    rs=call(w)
    if len(rs)!=1 or rs[0].get('.id')!=oid or fo.flag(rs[0].get('dynamic')):
        return {'exact_query':'IDENTITY_REVIEW'}
    value=rs[0].get(field)
    return {'exact_query':'MATCH' if fo.comparable(field,value,a['fields'][field]) else 'MISMATCH',
            'exact_read':field_detail(field,a['fields'][field],value)}
def inspect(j,raw_call):
    p=fo.state(j)
    need(p and p['version']==7 and p['phase']=='ACTIVE' and not p.get('pending') and not p.get('flush_pending'),'STRICT_JOURNAL_NOT_STABLE')
    need(0<len(p['items'])<=2000,'STRICT_ITEM_LIMIT')
    # The same reduced snapshot shape that production.verify() consumes;
    # intentionally not calling verify()/resolve(), which can mutate.
    t=p['tag'];reads=[fo.read_words('FILTER'),fo.read_words('MANGLE'),fo.read_words('SCHED',t),fo.sched_script_words(t)]+[fo.read_words('LIST',t+'-'+k) for k in ('src','prefix','port')]
    def call(w):
        need(w in reads,'SNAPSHOT_QUERY_NOT_ALLOWLISTED');return raw_call(w)
    rt=fo.Runtime(j,never_write,call,lambda:None)
    ss=rt.snapshot()
    counts={'checked':0,'shape_failed':0,'fields_failed':0,'missing_or_identity':0,'details':0}
    for a in p['items']:
        k=a['kind'];need(k in FIELDS,'STRICT_KIND')
        r=rt.find(a,ss)
        if not a.get('id'):
            if r:counts['missing_or_identity']+=1
            continue
        counts['checked']+=1
        if not r or r.get('.id')!=a['id'] or not OID.fullmatch(a['id']) or fo.flag(r.get('dynamic')):
            counts['missing_or_identity']+=1
            continue
        try:fo.shape(a,r)
        except ValueError:
            counts['shape_failed']+=1
            fields=field_mismatches(a,r);counts['fields_failed']+=len(fields)
            if not fields and counts['details']<MAX_DETAILS:
                emit('MISMATCH',{'kind':k,'field':'OTHER_SHAPE_OR_PROJECTION','reduced_identity_exact':True});counts['details']+=1
            for f in fields:
                if counts['details']>=MAX_DETAILS:continue
                label=f if f in FIELDS[k] else 'OTHER_FIELD'
                detail={'kind':k,'field':label,'reduced_identity_exact':True,**field_detail(f,a['fields'][f],r.get(f))}
                try:detail.update(reread_field(a,r,f,raw_call))
                except (ValueError,TimeoutError,ConnectionError,OSError) as e:detail['exact_query']='REVIEW';detail['error_type']=type(e).__name__
                emit('MISMATCH',detail);counts['details']+=1
    emit('SUMMARY',counts)
    return True
def job(version,peer,identity,base,reader,call):
    need(version==7 and peer==PEER,'OPSS_ONLY')
    j=Journal(base.path.with_name('r49-stage.json')).load()
    need(j and j.get('ip')==peer and j.get('binding')+':'+j.get('generation')==identity,'JOURNAL_BINDING')
    return inspect(j,call)
def worker():
    exact.TARGETS[7]=('OPSS',PEER,'unused')
    exact.exchange=ro_exchange;exact.retry_lock=pilot.pilot_lock
    need(exact.run_v7(job),'SHAPE_AUDIT_REVIEW')
    print(MARKER,flush=True)
def other_port_status():
    # Root-owned sanitized completed-cycle summaries, not arbitrary logs.
    s=json.loads(safe_read(Path('/var/lib/genius-auto-vpn-r55/status.json'),root=True))
    r=json.loads(safe_read(Path('/var/lib/genius-auto-vpn-r56/status.json'),root=True))
    reasons=[x for x in s.get('port_review_reasons',[]) if isinstance(x,str) and re.fullmatch(r'[A-Z0-9_]{1,100}|[A-Za-z]{1,80}(?:Error|Exception)',x)]
    same=r.get('summary',{}).get('updated')==s.get('updated')
    out={'same_cycle':same,'port_review':s.get('port_review'),'port_review_reasons':reasons,
         'reasons_are_aggregate':True}
    for p in r.get('peers',[]):
        if p.get('ip')==OTHER:
            out['peer_status']=p.get('status') if p.get('status') in ('SYNCED','REVIEW','WAITING','PAUSED') else 'UNKNOWN'
            out['ready']=p.get('ready') is True
    emit('OTHER_PORT_STATUS',out)
def root():
    import hashlib
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(hashlib.sha256(safe_read(LIVE,root=True)).hexdigest()==EXPECTED and hashlib.sha256((HERE/LIVE.name).read_bytes()).hexdigest()==EXPECTED,'RUNTIME_DRIFT')
    try:other_port_status()
    except Exception as e:emit('OTHER_PORT_REVIEW',type(e).__name__)
    with tempfile.TemporaryDirectory(prefix='genius-v7-shape-',dir='/run') as tmp:
        d=Path(tmp);d.chmod(0o755)
        for f in HERE.glob('*.py'):shutil.copyfile(f,d/f.name);(d/f.name).chmod(0o644)
        args=['systemd-run','--quiet','--wait','--pipe','--collect',
              '--property=User=geniusautovpn5','--property=Group=geniusautovpn5',
              '--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes',
              '--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18',
              '--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key',
              '--property=RuntimeMaxSec=900s','/usr/bin/python3','-B',str(d/Path(__file__).name),'--worker']
        passed=False
        with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1) as proc:
            for l in proc.stdout:
                l=l.rstrip('\r\n')
                if l.startswith(('R81_V7_SHAPE_','R81_WARP_ROUTER_LOCK_','R81_EXACT_CLEANUP_API_CONNECTED=','R81_EXACT_CLEANUP_RECONNECT=','RESULT=')):print(l,flush=True)
                passed|=l==MARKER
            need(proc.wait(timeout=15)==0 and passed,'SHAPE_AUDIT_REVIEW')
if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:]==['--worker']:worker()
        else:
            need(sys.argv[1:]==['--audit'],'EXPLICIT_AUDIT_REQUIRED');root()
    except Exception as exc:
        emit('REVIEW',code(exc));sys.exit(1)
    finally:
        if '--worker' not in sys.argv:print('ROUTER_CONFIGURATION_WRITES=0; SERVICE_RESTARTS=0; JOURNAL_CONTENT_WRITES=0; PERMANENT_DDOS_ACTIVATION=NO',flush=True)
