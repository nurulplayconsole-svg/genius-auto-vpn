#!/usr/bin/env python3
"""R81 strict failover recovery: fix canonical journal command ordering;
identify persistent guard invalidity in an unreferenced filter chain.

No customer routing, foreign firewall, FastTrack, VPN or VPS network edits.
Temporary probe rules are uniquely tagged, journaled, and read back removed.
This is not a fleet activation or a claim that the strict guard works.
"""
import concurrent.futures, contextlib, hashlib, json, os, re, shutil, socket, sqlite3, subprocess, sys, tempfile, time, uuid
from pathlib import Path
from types import SimpleNamespace
import source_port_activate81 as old
from source_manual_audit81 import retry_lock,code
from source_failover_cleanup_exact81 import read,exchange,login
import failover_runtime81 as fo

HERE=Path(__file__).resolve().parent
RUNTIME=Path('/opt/genius-fast77/failover_runtime81.py')
BACK=Path('/root/GENIUS_R81_STRICT_ORDER_REPAIR')
BEFORE='d9c3a9667d6af0ab3a45b097b1ef9ebd2e8d06006e5dcf1924485939b820ed4d'
AFTER='977427743449f371a03222ad89345afe1a2bd4877f8ecd635f9c289f0bcc394d'
FILTER='/ip/firewall/filter/'
def need(x,m):
    if not x:raise ValueError(m)
def emit(k,d):print('R81_STRICT_REPAIR_'+k+'='+json.dumps(d,sort_keys=True),flush=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def yes(v):return v in ('true','yes')
def patch():
    src,st=old.read(RUNTIME);digest=sha(src)
    if digest==AFTER:emit('ORDER_FIX','ALREADY_INSTALLED');return
    need(digest==BEFORE,'RUNTIME_BASELINE_DRIFT')
    dst=(HERE/'failover_runtime81.py').read_bytes()
    need(sha(dst)==AFTER,'CANDIDATE_HASH')
    compile(dst,str(RUNTIME),'exec')
    need(not BACK.exists(),'REPAIR_BACKUP_EXISTS')
    BACK.mkdir(mode=0o700);old.atomic(BACK/RUNTIME.name,src)
    need(old.read(RUNTIME)[0]==src,'RUNTIME_CHANGED')
    old.atomic(RUNTIME,dst,st.st_mode&0o777,st.st_uid,st.st_gid)
    need(sha(old.read(RUNTIME)[0])==AFTER,'RUNTIME_READBACK')
    emit('ORDER_FIX','PASS');emit('BACKUP',str(BACK))
def filter_rows(s):
    return read(s,FILTER,fo.FIELDS['FILTER']+',jump-target,hw-offload')
def exact_probe_row(s,chain,comment):
    rows=read(s,FILTER,fo.FIELDS['FILTER']+',jump-target,hw-offload',['?comment='+comment])
    rs=[r for r in rows if r.get('comment')==comment]
    need(len(rs)<=1,'PROBE_DUPLICATE')
    if not rs:return None
    r=rs[0]
    need(r.get('chain')==chain and r.get('action')=='drop' and not yes(r.get('dynamic')) and bool(fo.OID.fullmatch(r.get('.id',''))),'PROBE_OWNERSHIP')
    return r
def variants(fields):
    f={k:v for k,v in fields.items() if k not in ('chain','comment','disabled','action')}
    out={'exact':f,'control':{}}
    if 'out-interface' in f:
        out['without_out_interface']={k:v for k,v in f.items() if k!='out-interface'}
        out['positive_out_interface']=dict(f,**{'out-interface':f['out-interface'].lstrip('!')})
    for k in ('src-address-list','dst-address-type','in-interface','in-interface-list'):
        if k in f:out['without_'+k.replace('-','_')]={a:b for a,b in f.items() if a!=k}
    return out
def probe(s,j,path,a):
    # No jump to this random chain may exist, and all candidate rows live
    # only there. Each intent is durable before its API add.
    p=j['failover81'];need(p['phase']=='PREPARE','PROBE_PHASE')
    tag='g81p'+uuid.uuid4().hex[:12];jp=path.parent/(tag+'.json')
    need(not jp.exists(),'PROBE_JOURNAL_COLLISION')
    need(not any(r.get('chain')==tag or r.get('jump-target')==tag for r in filter_rows(s)),'PROBE_CHAIN_COLLISION')
    tests=variants(a['fields']);journal={'schema':1,'chain':tag,'items':[]}
    def save():
        b=json.dumps(journal,sort_keys=True).encode()
        fd,name=tempfile.mkstemp(prefix='.'+tag+'-',dir=jp.parent)
        try:
            with os.fdopen(fd,'wb') as fp:fp.write(b);fp.flush();os.fsync(fp.fileno())
            os.replace(name,jp)
            d=os.open(jp.parent,os.O_DIRECTORY);os.fsync(d);os.close(d)
        finally:Path(name).unlink(missing_ok=True)
    result={}
    try:
        for i,(label,match) in enumerate(tests.items()):
            comment=tag+'-'+str(i);f=dict(match,chain=tag,comment=comment,action='drop',disabled='false')
            need(not any(r.get('jump-target')==tag for r in filter_rows(s)),'PROBE_CHAIN_REFERENCED')
            journal['items'].append({'comment':comment,'fields':f});save()
            try:
                exchange(s,fo.words('FILTER','add',f))
                row=exact_probe_row(s,tag,comment)
                need(row is not None and not yes(row.get('disabled')),'PROBE_READBACK')
                need(all(fo.comparable(k,row.get(k),v) for k,v in f.items()),'PROBE_SHAPE')
                result[label]='INVALID' if yes(row.get('invalid')) else 'VALID' if row.get('invalid') in ('false','no') else 'FLAG_UNKNOWN'
            except ValueError as e:
                result[label]='REJECTED_'+code(e)
            # Snapshot exact row even on trapped add; never delete a foreign
            # rule or assume a failed response means the add did not happen.
            row=exact_probe_row(s,tag,comment)
            if row:
                need(not any(r.get('jump-target')==tag for r in filter_rows(s)),'PROBE_CHAIN_REFERENCED')
                exchange(s,[FILTER+'remove','=.id='+row['.id']])
                need(exact_probe_row(s,tag,comment) is None,'PROBE_CLEANUP')
        need(not any(r.get('chain')==tag or r.get('jump-target')==tag for r in filter_rows(s)),'PROBE_FINAL_CLEANUP')
        jp.unlink()
        return {'results':result,'cleanup':'PASS'}
    except BaseException:
        # For a closed/uncertain session, preserve the durable journal;
        # the chain is unreachable and cannot affect customer traffic.
        emit('PROBE_JOURNAL_RETAINED',{'chain':tag,'file':jp.name})
        raise
def run_peer(s,j,path,name,v,peer,do_probe):
    p=j.get('failover81') or {};out={'name':name,'version':v,'peer':peer,'phase':p.get('phase'),'report':j.get('failover81_report')}
    allf=filter_rows(s);owned=[];bad=[]
    for a in p.get('items',[]):
        if a['kind']!='FILTER':continue
        k,val=fo.key('FILTER',a['fields']).split(':',1)
        rows=[r for r in allf if r.get(k)==val]
        if len(rows)!=1:continue
        r=rows[0]
        if a.get('id') and a['id']!=r.get('.id'):continue
        if '-guard-' in a['fields'].get('comment','') or '-old-wan-fence' in a['fields'].get('comment',''):
            owned.append(r)
            if yes(r.get('invalid')) and r.get('disabled') in ('false','no'):bad.append(a)
    out['guard_counts']={'present':len(owned),'enabled':sum(not yes(r.get('disabled')) for r in owned),'enabled_invalid':len(bad)}
    out['fasttrack']=[{'connection_mark':r.get('connection-mark',''),'hw_offload':r.get('hw-offload')} for r in allf if r.get('action')=='fasttrack-connection' and not yes(r.get('disabled')) and not yes(r.get('dynamic'))]
    resource=read(s,'/system/resource/','version,board-name');out['platform']=resource[0] if len(resource)==1 else None
    interfaces=read(s,'/interface/','.id,name,type,running,disabled,slave')
    scope=set()
    if bad:
        a=bad[0];fields=a['fields']
        scope.update(str(fields.get(k,'')).lstrip('!') for k in ('in-interface','out-interface'))
        out['invalid_guard']={k:fields[k] for k in ('comment','in-interface','out-interface','in-interface-list','src-address-list','dst-address-list','dst-address-type','protocol','dst-port') if k in fields}
    scope.add('genius-auto-vpn-r16' if v==7 else 'genius-l2tp-r70')
    out['interfaces']=[{k:r[k] for k in ('name','type','running','disabled','slave') if k in r} for r in interfaces if r.get('name') in scope]
    if v==7:
        out['switch']=[{k:r[k] for k in ('type','l3-hw-offloading') if k in r} for r in read(s,'/interface/ethernet/switch/','type,l3-hw-offloading')]
        out['hw_port_fields']=sum('l3-hw-offloading' in r for r in read(s,'/interface/ethernet/switch/port/','l3-hw-offloading'))
    if bad and do_probe:
        # Only exact journal-owned invalid guard, not a new policy.
        a=bad[0];need(a.get('id') and fo.OID.fullmatch(a['id']),'INVALID_GUARD_ID')
        row=next(r for r in allf if r.get('.id')==a['id'])
        need(all(fo.comparable(k,row.get(k),value) for k,value in a['fields'].items() if k!='disabled'),'INVALID_GUARD_FIELDS')
        try:out['probe']=probe(s,j,path,a)
        except Exception as e:out['probe']={'cleanup':'REVIEW','reason':code(e)}
    return out
def v7():
    sys.path.insert(0,'/opt/genius-auto-vpn-r55')
    import fleet_transport as ft
    from reconcile import inventory,binding
    from durable_router_stage import Store
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    m,rt=ft.libraries()
    with retry_lock(rt.lock,seconds=60):
        snap=rt.snapshot();db=rt.STATE/'managed.sqlite3';m.private_file(db)
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
            c.row_factory=sqlite3.Row;rows=[dict(r) for r in c.execute('SELECT * FROM managed LIMIT 151')]
        vault=SimpleNamespace(cipher=AESGCM((Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()))
        work=[]
        for p in inventory(snap,rows,time.time()):
            if p['status']=='CANDIDATE':
                try:work.append((p,ft.prepare_saved(snap,rows,vault,p)))
                except Exception:work.append((p,None))
    def one(pair):
        p,saved=pair;bid=p['binding']
        out={'name':p['name'],'version':7,'peer':p['ip']}
        try:
            need(saved is not None,'V7_CREDENTIAL_BINDING');peer,server,u,pw,port,identity,gen=saved
            d=rt.STATE/'r55-fleet'/bid;store=Store(d)
            with retry_lock(store.lock,seconds=100):
                j=store.load();need(j and (j['binding'],j['generation'],j['ip'])==(bid,gen,p['ip']) and binding(peer)[0]==bid,'V7_IDENTITY')
                with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
                    s.settimeout(8);s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'g-auto-v7\0');s.bind(('10.253.246.1',0));s.connect((p['ip'],port));login(s,u,pw,identity,7)
                    return run_peer(s,j,d/'r49-stage.json',p['name'],7,p['ip'],True)
        except Exception as e:return dict(out,reason=code(e))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for r in pool.map(one,work):emit('ROUTER',r)
def v6():
    sys.path[:0]=['/opt/genius-l2tp-r70','/opt/genius-fast77']
    import fleet as f
    with retry_lock(f.lock,seconds=100):
        d=f.load();f.ready_secrets(d);links=f.live_links(d)
        for row in d['rows']:
            if row['control']!='active' or not row.get('api'):continue
            peer=f.peer(row['slot']);out={'name':row['name'],'version':6,'peer':peer}
            try:
                need(peer in links,'V6_LINK');a=row['api'];path=f.STATE/('route71-'+str(row['slot'])+'.json')
                j=json.loads(f.read(path,16*1024*1024))
                need(j['binding']==[row['slot'],row['name'],a['transport'],a['identity'],a['board']],'V6_IDENTITY')
                u,pw=f.decrypt(row)
                with f.api_socket(row,a['port'],links[peer]) as s:
                    login(s,u,pw,(a['identity'],a['board']),6)
                    emit('ROUTER',run_peer(s,j,path,row['name'],6,peer,True))
            except Exception as e:emit('ROUTER',dict(out,reason=code(e)))
def main():
    if sys.argv[1:]==['--v7-worker']:v7();return
    need(os.geteuid()==0 and sys.argv[1:]==['--apply'],'MODE')
    patch()
    with tempfile.TemporaryDirectory(prefix='genius-strict-repair-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        # Repository contains no credentials; copy only exact Python helpers.
        for n in (Path(__file__).name,'source_port_activate81.py','source_manual_audit81.py','source_failover_cleanup_exact81.py','source_failover_counter81.py','source_failover_lease81.py','source_failover_probe81.py','r8125_disabled_stage.py','r8125_port_policy.py','failover_runtime81.py','failover_lease_guard81.py','failover_production_plan81.py','failover_strict81.py'):
            shutil.copyfile(HERE/n,stage/n);(stage/n).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=480s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--v7-worker']
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=500)
        for line in p.stdout.splitlines():
            if line.startswith('R81_STRICT_REPAIR_'):print(line,flush=True)
        if p.returncode:emit('V7_WORKER_REVIEW',p.returncode)
    v6()
    emit('ORIGINAL_ROUTING',old.safe_summary(old.status()))
    print('PRODUCTION_CUSTOMER_RULE_WRITES=0; VPS_FIREWALL_WRITES=0; ROUTING_SERVICE_RESTARTS=0')
    print('RESULT=R81_STRICT_ORDER_FIXED_LIVE_DIAGNOSTIC_REVIEW_REQUIRED')
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except Exception as e:emit('REVIEW',code(e));sys.exit(1)
