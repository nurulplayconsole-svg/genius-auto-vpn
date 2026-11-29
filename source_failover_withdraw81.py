#!/usr/bin/env python3
"""Resume incomplete, paused R81 strict overlays without touching base routing.

An invalid flag prevents activation, but is not a reason to strand an
otherwise exactly owned row during withdrawal. Reconcile pending intent
from live identity-bound readback; never ignore shape or ID mismatches.
"""
import concurrent.futures,contextlib,copy,hashlib,json,os,re,shutil,socket,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path
from types import SimpleNamespace
import failover_runtime81 as fo
import source_port_activate81 as old
from source_manual_audit81 import retry_lock,code
from source_failover_cleanup_exact81 import read,exchange,login
HERE=Path(__file__).resolve().parent
MARK=Path('/opt/genius-fast77/failover-enabled')
PAUSED=Path('/root/GENIUS_R81_STRICT_ORDER_REPAIR/failover-enabled.paused')
def need(x,m):
    if not x:raise ValueError(m)
def emit(k,d):print('R81_STRICT_WITHDRAW_'+k+'='+json.dumps(d,sort_keys=True),flush=True)
def all_journals():
    return sorted(old.DIRS[7].glob('*/r49-stage.json'))+sorted(old.DIRS[6].glob('route71-*.json'))
def paused():
    need(not os.path.lexists(MARK),'STRICT_ACTIVATION_NOT_PAUSED')
def shape(a,r,mutable=False):
    # Only the cleanup path uses this normalized copy; actual invalid rows
    # are never counted as active and never admitted to production.
    q=dict(r) if r is not None else r
    if q is not None and fo.flag(q.get('invalid')):q['invalid']='false'
    fo.shape(a,q,mutable=mutable)
    return r
def parse_words(w):
    need(isinstance(w,list) and w and all(isinstance(x,str) and x.startswith('=') and '=' in x[1:] for x in w[1:]),'PENDING_WORD_SHAPE')
    args={}
    for x in w[1:]:
        k,v=x[1:].split('=',1);need(k not in args,'PENDING_DUPLICATE_WORD');args[k]=v
    return args
def pending_item(p,q):
    k,op=q['kind'],q['op']
    need(k in fo.PATHS and op in ('add','set','remove'),'PENDING_OPERATION')
    matches=[a for a in p['items'] if a['kind']==k and fo.key(k,a['fields'])==q['key']]
    need(len(matches)==1,'PENDING_BINDING');a=matches[0]
    w=q['words'];need(w[0]==fo.PATHS[k]+op,'PENDING_PATH');actual=parse_words(w)
    if op=='add':
        expected=parse_words(fo.words(k,'add',a['fields']))
        anchor=actual.pop('place-before',None)
        need(actual==expected and (anchor is None or (k in ('FILTER','MANGLE') and fo.OID.fullmatch(anchor))),'PENDING_ADD_SHAPE')
        need(not a.get('id'),'PENDING_ADD_ALREADY_BOUND')
    else:
        i=a.get('id');need(isinstance(i,str) and fo.OID.fullmatch(i),'PENDING_ID')
        expected={'.id':i}
        if op=='set':
            need(actual.get('disabled') in ('yes','no'),'PENDING_DISABLED');expected['disabled']=actual['disabled']
        need(actual==expected,'PENDING_WRITE_SHAPE')
    return a
class Withdraw:
    def __init__(self,j,save,call,guard=paused):
        self.j,self.save,self.call,self.guard=j,save,call,guard
        self.p=fo.state(j);need(self.p and self.p['phase'] in ('PREPARE','WITHDRAW'),'WITHDRAW_PHASE')
        self.rt=fo.Runtime(j,save,call,guard);self.removed=0;self.invalid=0
        self.deadline=time.monotonic()+390
    def guarded(self):
        self.guard();need(time.monotonic()<self.deadline,'WITHDRAW_BUDGET_YIELD')
    def resolve(self,ss):
        q=self.p.get('pending')
        if not q:return
        a=pending_item(self.p,q);r=self.rt.find(a,ss);op=q['op']
        if op=='add':
            if r:
                shape(a,r);a['id']=r['.id'];a['observed']=fo.stable(a,r)
        elif op=='set':
            shape(a,r,mutable=True)
            a['fields']['disabled']='true' if fo.flag(r.get('disabled')) else 'false'
        elif op=='remove':
            if r:shape(a,r)
            else:a['id']=None;a.pop('observed',None)
        self.p['pending']=None;self.save()
    def verify(self):
        ss=self.rt.snapshot();self.resolve(ss);ss=self.rt.snapshot()
        ids={};t=self.p['tag']
        for a in self.p['items']:
            r=self.rt.find(a,ss)
            if a.get('id'):
                shape(a,r);k=(a['kind'],r['.id']);need(k not in ids,'DUPLICATE_OWNED_ID');ids[k]=a
            else:need(not r,'UNTRACKED_ROW')
        for k,rows in ss.items():
            for r in rows:
                tag_ref=(t in r.get('comment','') or r.get('chain')==t+'-state' or r.get('name')==t or r.get('list','').startswith(t+'-'))
                # Refuse foreign dependencies on our namespaced marks/lists.
                if k in ('FILTER','MANGLE'):
                    tag_ref=tag_ref or any(t in str(r.get(f,'')) for f in ('src-address-list','dst-address-list','connection-mark','new-connection-mark','new-routing-mark','jump-target'))
                if tag_ref:need((k,r['.id']) in ids,'FOREIGN_TAG_REFERENCE')
        return len(ids)
    def run(self):
        self.guarded();initial=self.verify()
        self.p['phase']='WITHDRAW';self.save()
        for k in ('SCHED','MANGLE','FILTER','LIST'):
            for a in self.p['items']:
                if a['kind']!=k or not a.get('id'):continue
                self.guarded()
                r=self.rt.lookup(a);shape(a,r)
                if fo.flag(r.get('invalid')):self.invalid+=1
                w=fo.words(k,'remove',{'.id':a['id']})
                self.p['pending']={'kind':k,'op':'remove','key':fo.key(k,a['fields']),'words':w}
                self.save();need(fo.permit(self.j,w),'WITHDRAW_PERMIT')
                self.call(w)
                need(self.rt.lookup(a) is None,'REMOVE_READBACK')
                a['id']=None;a.pop('observed',None);self.p['pending']=None;self.save()
                self.removed+=1
        need(self.verify()==0,'OWNED_ROWS_REMAIN')
        # Scheduler is gone. Let only its short-lived dynamic WAN leases die.
        for i in range(12):
            self.guarded()
            if not self.rt.read('LIST',self.p['tag']+'-down'):break
            time.sleep(1)
        else:raise ValueError('LEASE_EXPIRY_PENDING')
        need(not any(a.get('id') for a in self.p['items']) and not self.p.get('pending'),'JOURNAL_NOT_EMPTY')
        self.j.pop('failover81')
        self.j['failover81_report']={'status':'WITHDRAWN','reason':'STRICT_ACTIVATION_PAUSED','updated':int(time.time())}
        self.save()
        return {'result':'PASS','initial':initial,'removed':self.removed,'invalid_removed':self.invalid,'remaining':0}
def cleanup(v,p,j,save,s,name):
    out={'peer':p,'name':name,'version':v}
    if not j.get('failover81'):return dict(out,result='ALREADY_CLEAR')
    w=Withdraw(j,save,lambda a:exchange(s,a))
    try:return dict(out,**w.run())
    except Exception as e:return dict(out,result='REVIEW',reason=code(e),removed=w.removed,remaining=sum(bool(a.get('id')) for a in w.p['items']),pending=bool(w.p.get('pending')))
def v7():
    sys.path.insert(0,'/opt/genius-auto-vpn-r55')
    import fleet_transport as ft
    from reconcile import inventory,binding
    from durable_router_stage import Store
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    m,rt=ft.libraries();work=[]
    with retry_lock(rt.lock,seconds=90):
        snap=rt.snapshot();db=rt.STATE/'managed.sqlite3';m.private_file(db)
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
            c.row_factory=sqlite3.Row;rows=[dict(r) for r in c.execute('SELECT * FROM managed LIMIT 151')]
        vault=SimpleNamespace(cipher=AESGCM((Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()))
        for p in inventory(snap,rows,time.time()):
            if p['status']!='CANDIDATE':continue
            store=Store(rt.STATE/'r55-fleet'/p['binding'])
            try:
                # Only target a currently journaled strict overlay.
                j=store.load()
                if j and j.get('failover81'):work.append((p,ft.prepare_saved(snap,rows,vault,p)))
            except Exception as e:emit('ROUTER',{'name':p['name'],'version':7,'result':'REVIEW','reason':code(e)})
    def one(pair):
        p,saved=pair;bid=p['binding'];peer,server,u,pw,port,identity,gen=saved
        out={'name':p['name'],'version':7,'peer':p['ip']}
        try:
            store=Store(rt.STATE/'r55-fleet'/bid)
            with retry_lock(store.lock,seconds=150):
                j=store.load();need(j and (j['binding'],j['generation'],j['ip'])==(bid,gen,p['ip']) and binding(peer)[0]==bid,'V7_IDENTITY')
                if not j.get('failover81'):return dict(out,result='ALREADY_CLEAR')
                with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
                    s.settimeout(8);s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'g-auto-v7\0');s.bind(('10.253.246.1',0));s.connect((p['ip'],port));login(s,u,pw,identity,7)
                    return cleanup(7,p['ip'],j,lambda:store.save(j),s,p['name'])
        except Exception as e:return dict(out,result='REVIEW',reason=code(e))
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        for r in pool.map(one,work):emit('ROUTER',r)
def v6():
    sys.path[:0]=['/opt/genius-l2tp-r70','/opt/genius-fast77']
    import fleet as f
    # Reacquire and re-check per peer. Do not hold the global v6 lock for
    # an entire fleet; let its normal timer run between peers.
    with retry_lock(f.lock,seconds=120):
        d=f.load();slots=[x['slot'] for x in d['rows'] if x['control']=='active' and x.get('api')]
    for slot in slots:
        out={'version':6,'peer':f.peer(slot)}
        try:
            with retry_lock(f.lock,seconds=120):
                d=f.load();f.ready_secrets(d);links=f.live_links(d)
                rr=[x for x in d['rows'] if x['slot']==slot and x['control']=='active' and x.get('api')]
                need(len(rr)==1,'V6_ROW');row=rr[0];peer=f.peer(slot);out['name']=row['name']
                path=f.STATE/('route71-'+str(slot)+'.json');j=json.loads(f.read(path,16*1024*1024));a=row['api']
                need(j['binding']==[slot,row['name'],a['transport'],a['identity'],a['board']],'V6_IDENTITY')
                if not j.get('failover81'):continue
                need(peer in links,'V6_LINK');u,pw=f.decrypt(row)
                with f.api_socket(row,a['port'],links[peer]) as s:
                    login(s,u,pw,(a['identity'],a['board']),6)
                    emit('ROUTER',cleanup(6,peer,j,lambda:f.atomic(path,json.dumps(j,separators=(',',':'),sort_keys=True)),s,row['name']))
        except Exception as e:emit('ROUTER',dict(out,result='REVIEW',reason=code(e)))
def remaining():
    out=[]
    for p in all_journals():
        j=old.getjson(p,root=False);x=j.get('failover81')
        if x:out.append({'peer':j.get('ip') or '10.253.247.'+str(j['binding'][0]),'phase':x['phase'],'remaining':sum(bool(a.get('id')) for a in x['items']),'pending':bool(x.get('pending'))})
    return out
def main():
    if sys.argv[1:]==['--v7-worker']:paused();v7();return
    need(os.geteuid()==0 and sys.argv[1:]==['--apply'],'MODE');paused()
    need(old.read(PAUSED)[0].strip()==b'R81_STRICT_FAILOVER_V1','PAUSE_BACKUP')
    need(not any(x['phase']=='ACTIVE' for x in remaining()),'ACTIVE_OVERLAY_REFUSED')
    started=int(time.time());before=old.status();expected={v:x.get('ready') for v,x in before.items()}
    need(all(type(n) is int and n>0 for n in expected.values()),'FLEET_COUNT_UNAVAILABLE')
    emit('BEFORE',remaining())
    with tempfile.TemporaryDirectory(prefix='genius-strict-withdraw-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for n in (Path(__file__).name,'source_port_activate81.py','source_manual_audit81.py','source_failover_cleanup_exact81.py','source_failover_counter81.py','source_failover_lease81.py','source_failover_probe81.py','r8125_disabled_stage.py','r8125_port_policy.py','failover_runtime81.py','failover_lease_guard81.py','failover_production_plan81.py','failover_strict81.py'):
            shutil.copyfile(HERE/n,stage/n);(stage/n).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=600s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--v7-worker']
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=620)
        for line in p.stdout.splitlines():
            if line.startswith('R81_STRICT_WITHDRAW_'):print(line,flush=True)
        if p.returncode:emit('V7_WORKER_REVIEW',p.returncode)
    v6()
    # The normal controllers may already be finishing withdrawal; no
    # restart or manual base-policy edit. Wait for actual fresh readback.
    deadline=time.monotonic()+180;out=remaining();ok=False
    while time.monotonic()<deadline:
        d=old.status();out=remaining()
        ok=not out and all(x.get('status')=='SYNCED' and x.get('ready')==x.get('synced')==x.get('port_synced')==expected[v] and x.get('review')==0 and x.get('port_review')==0 and x.get('updated',0)>=started for v,x in d.items())
        if ok:break
        time.sleep(5)
    emit('REMAINING',out);emit('ORIGINAL_ROUTING',old.safe_summary(old.status()))
    print('BASE_CUSTOMER_RULE_EDITS=0; VPS_FIREWALL_WRITES=0; VPN_SERVICE_RESTARTS=0')
    print('RESULT=R81_STRICT_WITHDRAW_'+('CLEAR_AND_ORIGINAL_ROUTING_PASS' if ok else 'PARTIAL_REVIEW' if out else 'CLEAR_ORIGINAL_SYNC_REVIEW'))
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except Exception as e:emit('REVIEW',code(e));sys.exit(1)
