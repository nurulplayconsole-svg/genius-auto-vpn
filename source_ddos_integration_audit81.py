#!/usr/bin/env python3
"""Read-only post-pilot coexistence audit for the permanent WARP controller.

No RouterOS connection, packet capture, credentials, DB writes, service
changes or routing changes. Live runtime hashes identify exact patch bases.
Only fixed allowlisted state fields and counts leave the source VPS.
"""
import ast, collections, hashlib, json, os, sqlite3, stat, subprocess, sys, time
from pathlib import Path

V7=Path('/opt/genius-auto-vpn-r55')
FAST=Path('/opt/genius-fast77')
ADMIN=Path('/opt/genius-auto-vpn-r5-admin')
STATE=Path('/var/lib/genius-auto-vpn-r18/r55-fleet')
V6STATE=Path('/var/lib/genius-l2tp-r70')
DB=Path('/var/lib/genius-auto-vpn-r5-admin/admin.sqlite3')
CAT=Path('/var/lib/genius-r81-ddos-discovery/catalog.json')
PROFILE=Path('/root/GENIUS_R81_WGCF_PILOT/wgcf-profile.conf')
OPSS='10.253.246.8'
FILES={
    **{name:V7/name for name in ('production_router.py','production_daemon.py','production_worker.py','fleet_transport.py','onboard67.py','ownership_read.py','router_executor.py')},
    **{name:FAST/name for name in ('port_runtime81.py','port_plan_live81.py','failover_runtime81.py','failover_production_plan81.py','failover_strict81.py','failover_lease_guard81.py')},
    **{name:ADMIN/name for name in ('admin_panel.py','ddos_protection81.py')},
}
UNITS=('genius-auto-vpn-r55.service','genius-r70-refresh.timer','genius-r81-health.service',
       'genius-auto-vpn-r5-backend.service','genius-r81-ddos-discovery.timer','genius-r81-github-backup.timer')
STATUSES={'ACTIVE','REVIEW','PENDING','NONE','STAGING','STAGED','OWNED','CLEAN','SYNCED','WAITING','DISABLED','WITHDRAWING','DRAINING','BLOCKED','NOT_ACTIVE','UNKNOWN','NOT_READY','ERROR'}
def need(ok,reason):
    if not ok:raise ValueError(reason)
def emit(k,d):print('R81_DDOS_INTEGRATION_'+k+'='+json.dumps(d,sort_keys=True),flush=True)
def safe_read(path,limit=16*1024*1024,root=False):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and not st.st_mode&0o022 and (not root or st.st_uid==0) and st.st_size<=limit,'UNSAFE_FILE')
        raw=f.read(limit+1);need(len(raw)<=limit,'FILE_LIMIT');return raw
def safe_json(path,root=False):return json.loads(safe_read(path,root=root))
def enum(v):return v if isinstance(v,str) and v in STATUSES else 'UNKNOWN'
def age(d,key='updated'):
    v=d.get(key);return max(0,int(time.time()-v)) if type(v) in (int,float) and 0<v<=time.time()+5 else None
def source_flags(raw):
    tree=ast.parse(raw)
    router=[n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Router']
    need(len(router)==1,'ROUTER_CLASS')
    methods={n.name:n for n in router[0].body if isinstance(n,ast.FunctionDef)}
    need('attest' in methods and '__init__' in methods,'ROUTER_METHODS')
    strings={n.value for n in ast.walk(methods['attest']) if isinstance(n,ast.Constant) and isinstance(n.value,str)}
    init=ast.dump(methods['__init__'])
    return {'new_routing_conflict_guard':'NEW_ROUTING_CONFLICT' in strings,
            'strict_projection_hook':'_fo_read' in init and '_fo' in init and 'projected' in init,
            'attest_calls_validate_rules':any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='validate_rules' for n in ast.walk(methods['attest'])),
            'has_sync':'sync' in methods,'has_retire':'retire' in methods}
def fingerprints(files=None):
    result={}
    for name,path in (FILES if files is None else files).items():
        try:
            raw=safe_read(path,limit=2*1024*1024,root=True)
            info={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
            if name=='production_router.py':info.update(source_flags(raw))
            result[name]=info
        except Exception as e:result[name]={'review':type(e).__name__}
    return result
def request_summary(path=None):
    path=DB if path is None else Path(path)
    st=path.lstat();need(stat.S_ISREG(st.st_mode) and not st.st_mode&0o077,'ADMIN_DB_MODE')
    # Query only the existing DDoS selection table. Never read admins,
    # sessions or audit contents, never CREATE or alter the database.
    with sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=5) as db:
        db.execute('PRAGMA query_only=ON')
        exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ddos81_requests'").fetchone()
        if not exists:return {'table_exists':False,'selected':0,'opss_requested':False,'v6':0,'v7':0}
        rows=db.execute('SELECT ip,name,version FROM ddos81_requests LIMIT 151').fetchall()
        need(len(rows)<=150,'REQUEST_LIMIT')
        opss=[r for r in rows if r[0]==OPSS]
        need(len(opss)<=1,'OPSS_DUPLICATE')
        return {'table_exists':True,'selected':len(rows),'opss_requested':bool(opss and opss[0][1:]==('OPSS','7')),
                'opss_identity_mismatch':bool(opss and opss[0][1:]!=('OPSS','7')),
                'v6':sum(r[2]=='6' for r in rows),'v7':sum(r[2]=='7' for r in rows)}
def journal_summary(paths,opss=False):
    counts=collections.Counter();out=None;review=0
    for path in paths:
        try:
            j=safe_json(path)
            port=j.get('port81') or {};fo=j.get('failover81') or {};report=j.get('failover81_report') or {}
            state=enum(report.get('status','PENDING'));counts[state]+=1
            if opss and j.get('ip')==OPSS:
                need(out is None,'OPSS_JOURNAL_DUPLICATE')
                out={'base_state':enum(j.get('state')),'base_pending':bool(j.get('pending')),
                    'port_phase':enum(port.get('phase')),'port_pending':bool(port.get('pending')),
                    'strict_phase':enum(fo.get('phase','NONE')),'strict_status':state,
                    'strict_pending':bool(fo.get('pending') or fo.get('flush_pending')),
                    'strict_age_seconds':age(report),'strict_object_count':sum(bool(a.get('id')) for a in fo.get('items',[]))}
        except Exception:review+=1
    return {'count':sum(counts.values()),'strict_states':dict(counts),'read_review':review,'opss':out} if opss else {'count':sum(counts.values()),'strict_states':dict(counts),'read_review':review}
def status_summary(path):
    d=safe_json(path,root=True)
    fields=('ready','synced','review','waiting','port_synced','port_review','enrolled_managed')
    return {'status':enum(d.get('status')),'age_seconds':age(d),'port_policy_enabled':d.get('port_policy_enabled') is True,
            **{k:d[k] for k in fields if type(d.get(k)) is int and 0<=d[k]<=100000}}
def profile_summary():
    st=PROFILE.lstat();parent=PROFILE.parent.lstat()
    return {'profile_present':True,'private_file_permissions':stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077 and st.st_size<=8192,
            'private_parent_permissions':stat.S_ISDIR(parent.st_mode) and parent.st_uid==0 and not parent.st_mode&0o077,
            'profile_content_read':False,'registration_performed':False}
def catalog_summary():
    d=safe_json(CAT,root=True);rows=d['rows']
    need(isinstance(rows,list) and len(rows)<=2200,'CATALOG_LIMIT')
    cats=('ip-check','webrtc-test','stun-turn','speed-test')
    return {'age_seconds':age(d),'candidate_counts':{k:sum(isinstance(r,dict) and r.get('category')==k for r in rows) for k in cats},
            'routing_authority':False}
def unit_summary():
    out={}
    for n in UNITS:
        p=subprocess.run(['systemctl','show',n,'--property=ActiveState','--value'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=6)
        v=p.stdout.strip()
        out[n]=v if v in ('active','inactive','failed','activating','deactivating','reloading') else 'UNKNOWN'
    return out
def audit():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    emit('RUNTIME',fingerprints())
    for label,fn in (
        ('UNITS',unit_summary),('REQUESTS',request_summary),
        ('V7_JOURNALS',lambda:journal_summary(sorted(STATE.glob('*/r49-stage.json')),True)),
        ('V6_JOURNALS',lambda:journal_summary(sorted(V6STATE.glob('route71-*.json')))),
        ('V7_STATUS',lambda:status_summary(Path('/var/lib/genius-auto-vpn-r55/status.json'))),
        ('V6_STATUS',lambda:status_summary(V6STATE/'routing71.json')),
        ('PROFILE',profile_summary),('CATALOG',catalog_summary),
        ('PENDING_PILOTS',lambda:{'count':len(list(STATE.glob('*/r81-warp-router-pilot.json')))}),
        ('STRICT_ENABLE_MARKER',lambda:{'present':safe_read(FAST/'failover-enabled',root=True,limit=128).strip() in (b'R81_STRICT_FAILOVER_V1',b'R81_STRICT_FAILOVER_V2')})):
        try:emit(label,fn())
        except Exception as e:emit(label,{'review':type(e).__name__})
    print('RESULT=R81_DDOS_INTEGRATION_READONLY_AUDIT_COMPLETE',flush=True)
    print('ROUTER_WRITES=0; DATABASE_WRITES=0; PROFILE_CONTENT_READ=NO; SERVICE_RESTARTS=0; PERMANENT_ACTIVATION=NO',flush=True)
if __name__=='__main__':
    try:
        need(sys.argv[1:]==['--audit'],'EXPLICIT_AUDIT_REQUIRED')
        audit()
    except Exception as e:
        emit('REVIEW',type(e).__name__);sys.exit(1)
