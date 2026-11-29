#!/usr/bin/env python3
"""R81 health counter pilot: live RouterOS scheduler, inert sentinel only.

A confirmed, source-bound ICMP marker increments an INPUT filter counter.
A local scheduler operates ONLY an isolated unreferenced filter chain.
No customer route, conntrack, existing rule, WAN, VPN peer or host firewall
is modified. All pilot objects are journal-owned and removed afterwards.
"""
import contextlib,hashlib,json,os,pwd,re,shutil,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path
from types import SimpleNamespace
from source_manual_audit81 import retry_lock,code
from source_failover_probe81 import valid_peer,route_ok,v7 as probe_roster_v7
from source_failover_lease81 import marked_ping,root_probe_socket,root_ping_client,MARKER,sec
from r8125_disabled_stage import Journal,OID

HERE=Path(__file__).resolve().parent
FILTER='/ip/firewall/filter/'
SCHED='/system/scheduler/'
LIST='/ip/firewall/address-list/'
FF='.id,chain,action,disabled,dynamic,invalid,comment,in-interface,src-address,dst-address,protocol,icmp-options,content,jump-target'
SF='.id,name,disabled,invalid,interval,start-time,policy,on-event,comment,run-count'
LF='.id,list,address,dynamic,disabled,timeout,comment'
PERIOD=3
MISSES=3
def need(ok,why):
    if not ok:raise ValueError(why)
def words(path,op,fields):
    need(path in (FILTER,SCHED,LIST),'PILOT_PATH')
    return [path+op]+['='+k+'='+('yes' if v=='true' else 'no' if v=='false' else v) for k,v in fields.items()]
def tag_for(identity):
    return 'g81h'+hashlib.sha256(identity.encode()).hexdigest()[:12]
def scheduler_code(tag):
    # Uses the private sentinel's comment (counter:missed) as local state.
    # Never uses an arbitrary name, executes another script, or edits routes.
    return ('{:local r [/ip firewall filter find where comment="'+tag+'-rx"];'
      ':local s [/ip firewall filter find where chain="'+tag+'-state"];'
      ':if (([:len $r] != 1) || ([:len $s] != 1)) do={:error "health pilot identity"};'
      ':local memo [/ip firewall filter get $s comment];'
      ':local sep [:find $memo ":"];'
      ':local previous [:tonum [:pick $memo 0 $sep]];'
      ':local missed [:tonum [:pick $memo ($sep + 1) [:len $memo]]];'
      ':local current [:tonum [/ip firewall filter get $r packets]];'
      ':if ($current > $previous) do={/ip firewall filter set $s disabled=no comment=($current . ":0")} else={'
      ':set missed ($missed + 1);'
      ':if ($missed >= 3) do={/ip firewall filter set $s disabled=yes comment=($current . ":3")} else={'
      '/ip firewall filter set $s comment=($current . ":" . $missed)}}}')
def specs(v,peer,tag):
    gate=valid_peer(v,peer,'g-auto-v7' if v==7 else 'ppp0')
    rx={'chain':'input','action':'passthrough','in-interface':'genius-auto-vpn-r16' if v==7 else 'genius-l2tp-r70',
        'src-address':gate+'/32','dst-address':peer+'/32','protocol':'icmp','icmp-options':'8:0','content':MARKER,
        'comment':tag+'-rx','disabled':'false'}
    sentinel={'chain':tag+'-state','action':'passthrough','comment':'0:3','disabled':'true'}
    sched={'name':tag,'interval':'3s','start-time':'00:00:00','policy':'read,write','on-event':scheduler_code(tag),
           'comment':tag+'-scheduler','disabled':'true'}
    return rx,sentinel,sched
def equivalent(k,a,b):
    if a==b:return True
    if k in ('src-address','dst-address'):return a==b.removesuffix('/32')
    if k=='protocol':return a=='1' and b=='icmp'
    if k=='icmp-options':return a=='8:0-0'
    if k=='interval':
        try:return sec(a)==PERIOD
        except ValueError:return False
    if k=='policy':return isinstance(a,str) and set(a.split(','))==set(b.split(','))
    return k=='disabled' and b=='false' and a in (None,'false')
def exact(row,spec,mutable=()):
    return bool(OID.fullmatch(row.get('.id',''))) and row.get('dynamic','false')=='false' and row.get('invalid','false')=='false' and all(k in mutable or equivalent(k,row.get(k),v) for k,v in spec.items())
class CounterPilot:
    def __init__(self,v,peer,identity,journal,read,call,lock,probe,clock=None):
        self.v,self.peer,self.identity=v,peer,identity
        self.tag=tag_for(identity);self.rx,self.sentinel,self.scheduler=specs(v,peer,self.tag)
        self.journal,self.read,self.call,self.lock,self.probe=journal,read,call,lock,probe
        self.sleep=clock.sleep if clock else time.sleep;self.mono=clock.monotonic if clock else time.monotonic
        self.intent={'schema':1,'identity':identity,'rx':self.rx,'sentinel':self.sentinel,'scheduler':self.scheduler}
    def filters(self):return self.read(FILTER,FF)
    def scheds(self):return self.read(SCHED,SF,['?name='+self.tag])
    def get(self,kind):
        if kind=='sched':rows=self.scheds()
        elif kind=='rx':rows=self.read(FILTER,FF,['?comment='+self.tag+'-rx'])
        else:rows=self.read(FILTER,FF,['?chain='+self.tag+'-state'])
        need(len(rows)<=1,'COUNTER_PILOT_DUPLICATE')
        return rows[0] if rows else None
    def state(self):
        row=self.get('state');need(row is not None and exact(row,self.sentinel,('comment','disabled')),'COUNTER_SENTINEL_DRIFT')
        need(re.fullmatch(r'[0-9]+:[0-3]',row.get('comment','')),'COUNTER_SENTINEL_MEMO')
        n,m=map(int,row['comment'].split(':'))
        return {'healthy':row.get('disabled','false')=='false','count':n,'missed':m}
    def no_reference(self):
        need(not any(x.get('jump-target')==self.tag+'-state' for x in self.filters()),'COUNTER_SENTINEL_REFERENCED')
    def clear_previous_lease(self):
        old='g81-health-marker-'+hashlib.sha256((self.identity+':filter').encode()).hexdigest()[:16]
        need(not self.read(FILTER,FF,['?comment='+old]),'PREVIOUS_PILOT_RULE_REMAINS')
        entries=self.read(LIST,LF,['?list='+old]);need(len(entries)<=1,'PREVIOUS_PILOT_LIST_DUPLICATE')
        if entries:
            a=entries[0];gate='10.253.'+str(246 if self.v==7 else 247)+'.1'
            need(a.get('list')==old and a.get('address') in (gate,gate+'/32') and a.get('dynamic')=='true' and OID.fullmatch(a.get('.id','')),'PREVIOUS_PILOT_LIST_REVIEW')
            self.call(words(LIST,'remove',{'.id':a['.id']}))
            need(not self.read(LIST,LF,['?list='+old]),'PREVIOUS_PILOT_LIST_CLEANUP')
        return len(entries)
    def cleanup(self):
        with self.lock():
            j=self.journal.load()
            rows={k:self.get(k) for k in ('sched','state','rx')}
            if j is None:
                need(not any(rows.values()),'COUNTER_UNJOURNALED_OBJECT')
                return
            need(j==self.intent,'COUNTER_JOURNAL_DRIFT')
            if rows['sched']:
                r=rows['sched'];need(exact(r,self.scheduler,('disabled',)),'COUNTER_SCHEDULER_DRIFT')
                self.call(words(SCHED,'set',{'.id':r['.id'],'disabled':'true'}))
                q=self.get('sched');need(q and exact(q,self.scheduler),'COUNTER_SCHEDULER_DISABLE')
                self.call(words(SCHED,'remove',{'.id':r['.id']}))
                need(self.get('sched') is None,'COUNTER_SCHEDULER_REMOVE')
                self.sleep(.3)
            self.no_reference()
            for k in ('state','rx'):
                r=self.get(k)
                if r is None:continue
                if k=='state':self.state()
                else:need(exact(r,self.rx),'COUNTER_RECEIVER_DRIFT')
                self.call(words(FILTER,'remove',{'.id':r['.id']}))
                need(self.get(k) is None,'COUNTER_REMOVE_READBACK')
            self.journal.path.unlink(missing_ok=True)
    def install(self):
        self.cleanup()
        with self.lock():
            self.no_reference()
            need(not any(self.get(k) for k in ('sched','state','rx')),'COUNTER_COLLISION')
            old=self.clear_previous_lease()
            self.journal.save(self.intent)
            rows=self.filters();anchor=next((r['.id'] for r in rows if r.get('chain')=='input' and r.get('dynamic','false')=='false' and OID.fullmatch(r.get('.id',''))),None)
            self.call(words(FILTER,'add',dict(self.rx,**({'place-before':anchor} if anchor else {}))))
            need(exact(self.get('rx') or {},self.rx),'COUNTER_RECEIVER_READBACK')
            self.call(words(FILTER,'add',self.sentinel));need(exact(self.get('state') or {},self.sentinel),'COUNTER_SENTINEL_READBACK')
            self.call(words(SCHED,'add',self.scheduler))
            r=self.get('sched');need(r and exact(r,self.scheduler),'COUNTER_SCHEDULER_READBACK')
            self.call(words(SCHED,'set',{'.id':r['.id'],'disabled':'false'}))
            r=self.get('sched');need(r and exact(r,dict(self.scheduler,disabled='false')),'COUNTER_SCHEDULER_ENABLE')
            return old
    def wait(self,predicate,seconds,reason):
        end=self.mono()+seconds
        while True:
            state=self.state()
            if predicate(state):return state
            if self.mono()>=end:
                print('R81_COUNTER_WAIT_REVIEW='+json.dumps({'version':self.v,'state':state,'reason':reason,'run_count':(self.get('sched') or {}).get('run-count')}),flush=True)
                raise ValueError(reason)
            self.sleep(.6)
    def confirm(self):need(self.probe(56)==2 and self.probe(112)==2,'COUNTER_PROBE_FAILED')
    def run(self):
        try:
            need(self.probe(56)==2,'COUNTER_PATH')
            old=self.install()
            end=self.mono()+10
            while int((self.get('sched') or {}).get('run-count','0'))<1:
                need(self.mono()<end,'COUNTER_SCHEDULER_NOT_RUNNING');self.sleep(.6)
            need(not self.state()['healthy'],'COUNTER_BOOT_STATE')
            need(self.probe(56)==2,'COUNTER_NEGATIVE_PROBE');self.sleep(4)
            need(not self.state()['healthy'],'COUNTER_NEGATIVE_CONTROL')
            self.confirm()
            up=self.wait(lambda s:s['healthy'] and s['count']>0,8,'COUNTER_FIRST_UP')
            self.sleep(3);self.confirm()
            renewed=self.wait(lambda s:s['healthy'] and s['count']>up['count'],8,'COUNTER_RENEW')
            down=self.wait(lambda s:not s['healthy'] and s['missed']==MISSES,15,'COUNTER_EXPIRY')
            self.confirm()
            recovered=self.wait(lambda s:s['healthy'] and s['count']>renewed['count'],8,'COUNTER_RECOVERY')
            return {'negative_control':'PASS','local_scheduler':'PASS','initial_healthy':'PASS','renewal':'PASS','expiry_to_down':'PASS','recovery_to_healthy':'PASS',
                    'counter_first':up['count'],'counter_renewed':renewed['count'],'counter_recovered':recovered['count'],'previous_test_entries_removed':old}
        finally:self.cleanup()

def v7():
    sys.path.insert(0,'/opt/genius-auto-vpn-r55')
    import fleet_transport as ft,ownership_read as rd
    from reconcile import inventory,binding
    from durable_router_stage import Store
    from production_router import Router
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    m,rt=ft.libraries()
    with retry_lock(rt.lock,seconds=60):
        snap=rt.snapshot();db=rt.STATE/'managed.sqlite3';m.private_file(db)
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
            c.row_factory=sqlite3.Row;rows=[dict(r) for r in c.execute('SELECT * FROM managed LIMIT 151')]
        chosen=[p for p in inventory(snap,rows,time.time()) if p['name']=='MF-B8' and p['status']=='CANDIDATE'];need(len(chosen)==1,'V7_READY')
        p=chosen[0];key=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()
        saved=ft.prepare_saved(snap,rows,SimpleNamespace(cipher=AESGCM(key)),p)
    need((HERE/'probe-peer').read_text().strip()==p['ip'],'V7_ROOT_PEER_MISMATCH')
    bid=p['binding'];d=rt.STATE/'r55-fleet'/bid;store=Store(d)
    allowed=None;rd.QUERIES+=(('HEALTH_COUNTER_FILTER_ALL',FILTER+'print','=.proplist='+FF),)
    def permit(w,g):need(w==allowed and g==saved[-1],'COUNTER_API_SCOPE')
    with retry_lock(store.lock,seconds=90):
        with ft.bound_saved(bid,saved,permit) as(peer,server,read,call,lists,connections,gen):
            j=store.load();need(j and j.get('state')=='OWNED' and j.get('pending') is None and (j.get('port81') or {}).get('phase')=='ACTIVE','V7_OWNERSHIP')
            need((j['binding'],j['generation'],j['ip'])==(bid,gen,p['ip']) and binding(peer)[0]==bid,'V7_BINDING')
            router=Router(store,bid,p['ip'],gen,read,lambda *_:need(False,'PILOT_ROUTING_WRITE'),lists,connections,lambda:None)
            router.j=j;router.peer_row=peer;router.server_key=server;router.attest(router.routes())
    def call(w):
        nonlocal allowed
        try:
            allowed=w
            with ft.bound_saved(bid,saved,permit) as(_,_,_,call,_,_,g):
                need(g==gen,'COUNTER_GENERATION');return call(w)
        finally:allowed=None
    def read(path,fields,q=()):
        if path==FILTER and not q:
            with ft.bound_saved(bid,saved,permit) as(_,_,read,_,_,_,g):
                need(g==gen,'COUNTER_GENERATION');return read(('HEALTH_COUNTER_FILTER_ALL',))['HEALTH_COUNTER_FILTER_ALL']
        return call([path+'print','=.proplist='+fields,*q])
    pilot=CounterPilot(7,p['ip'],bid+':'+gen,Journal(d/'r81-health-counter.json'),read,call,lambda:retry_lock(store.lock,seconds=90),lambda n:root_ping_client(HERE/'probe.sock',n))
    return dict(pilot.run(),version=7,name=p['name'],cleanup='PASS')

def v6():
    sys.path[:0]=['/opt/genius-l2tp-r70','/opt/genius-fast77']
    import fleet as f,route71 as r
    with retry_lock(f.lock,seconds=60):
        d=f.load();f.ready_secrets(d);links=f.live_links(d)
        chosen=[x for x in d['rows'] if x['name']=='BARQ49' and x['control']=='active' and x.get('api')];need(len(chosen)==1,'V6_READY')
        row=chosen[0];peer=f.peer(row['slot']);need(peer in links,'V6_LINK')
        j=json.loads(f.read(f.STATE/('route71-'+str(row['slot'])+'.json'),16*1024*1024));a=row['api']
        need(j['binding']==[row['slot'],row['name'],a['transport'],a['identity'],a['board']] and j.get('pending') is None and (j.get('port81') or {}).get('phase')=='ACTIVE','V6_BINDING')
    identity=hashlib.sha256(json.dumps(j['binding'],sort_keys=True).encode()).hexdigest()
    dev=links[peer]
    def probe(size):
        need(route_ok(6,peer,dev),'V6_PROBE_ROUTE');return marked_ping(peer,dev,valid_peer(6,peer,dev),size)
    with r.Client(row,dev) as c:
        pilot=CounterPilot(6,peer,identity,Journal(f.STATE/('r81-health-counter-'+str(row['slot'])+'.json')),c.read,lambda w:r.bounded(c.s,w),lambda:retry_lock(f.lock,seconds=60),probe)
        return dict(pilot.run(),version=6,name=row['name'],cleanup='PASS')

def main():
    if sys.argv[1:]==['--v7-worker']:
        print('WORKER_JSON='+json.dumps(v7(),sort_keys=True),flush=True);return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    results=[]
    with tempfile.TemporaryDirectory(prefix='genius-r81-counter-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for n in (Path(__file__).name,'source_manual_audit81.py','source_failover_probe81.py','source_failover_lease81.py','r8125_disabled_stage.py','r8125_port_policy.py'):
            shutil.copyfile(HERE/n,stage/n);(stage/n).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=300s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--v7-worker']
        selected=[x for x in probe_roster_v7() if x[1]=='MF-B8' and x[3]=='g-auto-v7'];need(len(selected)==1,'V7_ROOT_PROBE_BINDING')
        (stage/'probe-peer').write_text(selected[0][2]+'\n');(stage/'probe-peer').chmod(0o644)
        account=pwd.getpwnam('geniusautovpn5')
        with root_probe_socket(stage/'probe.sock',selected[0][2],account.pw_uid,account.pw_gid):
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=320)
        for line in p.stdout.splitlines():
            if line.startswith(('R81_COUNTER_WAIT_REVIEW=','RESULT=R81_COUNTER_PILOT_REVIEW_')):print(line,flush=True)
        items=[s[12:] for s in p.stdout.splitlines() if s.startswith('WORKER_JSON=')]
        if p.returncode==0 and len(items)==1:
            results.append(7);print('R81_COUNTER_V7='+items[0],flush=True)
        else:print('R81_COUNTER_V7=REVIEW',flush=True)
    # Test v6 even if v7 is unsupported; independent identity and safeguards.
    try:
        result=v6();results.append(6);print('R81_COUNTER_V6='+json.dumps(result,sort_keys=True),flush=True)
    except Exception as exc:print('R81_COUNTER_V6_REVIEW='+code(exc),flush=True)
    print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; SERVICE_RESTARTS=0')
    print('RESULT=R81_COUNTER_LOCAL_STATE_PILOT_'+('PASS' if len(results)==2 else 'REVIEW'),flush=True)

if __name__=='__main__':
    try:main()
    except Exception as exc:print('RESULT=R81_COUNTER_PILOT_REVIEW_'+code(exc),flush=True);sys.exit(1)
