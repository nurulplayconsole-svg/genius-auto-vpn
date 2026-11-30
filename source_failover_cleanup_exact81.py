#!/usr/bin/env python3
"""R81 exact recovery of the two journaled health counter pilots, not routing."""
import contextlib,hashlib,json,os,re,shutil,socket,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path
from types import SimpleNamespace
from source_manual_audit81 import retry_lock,code
from source_failover_counter81 import CounterPilot,FILTER,SCHED,LIST,exact,equivalent,words
from r8125_disabled_stage import Journal,OID
HERE=Path(__file__).resolve().parent
TARGETS={7:('MF-B8','10.253.246.5','g81h3c265dda2237'),6:('BARQ49','10.253.247.3','g81hc2296e2b8ef1')}
def need(ok,reason):
    if not ok:raise ValueError(reason)
def emit(k,d):
    print('R81_EXACT_CLEANUP_'+k+'='+json.dumps(d,sort_keys=True),flush=True)
def encode(n):
    need(0<=n<16384,'API_WORD_LIMIT')
    return bytes([n]) if n<128 else bytes([128|(n>>8),n&255])
def readn(s,n,end):
    out=bytearray()
    while len(out)<n:
        left=end-time.monotonic()
        if left<=0:raise TimeoutError('API_TIMEOUT')
        s.settimeout(left)
        part=s.recv(n-len(out))
        if not part:raise ConnectionError('API_CLOSED')
        out.extend(part)
    return bytes(out)
def exchange(s,words):
    end=time.monotonic()+12
    payload=b''.join(encode(len(w.encode()))+w.encode() for w in words)+b'\0'
    s.settimeout(12);s.sendall(payload)
    rows=[];total=0;trap=False
    for _ in range(4098):
        sentence=[]
        for _ in range(128):
            a=readn(s,1,end)[0]
            n=a if a<128 else ((a&63)<<8)|readn(s,1,end)[0] if a<192 else -1
            need(0<=n<16384,'API_LENGTH')
            if n==0:break
            total+=n;need(total<=4*1024*1024,'API_RESPONSE_LIMIT')
            sentence.append(readn(s,n,end).decode())
        else:raise ValueError('API_SENTENCE_LIMIT')
        need(sentence,'API_EMPTY')
        kind=sentence[0]
        if kind=='!trap':trap=True;continue
        if kind=='!empty':continue
        if kind=='!done':
            need(not trap and not (words[0]=='/login' and any(x.startswith('=ret=') for x in sentence[1:])),'API_REJECTED')
            return rows
        need(kind=='!re' and not trap and len(rows)<4096,'API_RESPONSE')
        row={}
        for w in sentence[1:]:
            need(w.startswith('=') and '=' in w[1:],'API_FIELD')
            k,v=w[1:].split('=',1);need(k not in row,'API_FIELD');row[k]=v
        rows.append(row)
    raise ValueError('API_ROWS')
def read(s,path,fields,q=()):
    return exchange(s,[path+'print','=.proplist='+fields,*q])
def login(s,u,p,identity,version):
    exchange(s,['/login','=name='+u,'=password='+p])
    i=read(s,'/system/identity/','name');r=read(s,'/system/resource/','version,board-name')
    need(len(i)==len(r)==1 and i[0].get('name')==identity[0] and r[0].get('board-name')==identity[-1] and r[0].get('version','').startswith(str(version)+'.'),'IDENTITY_DRIFT')
    if version==7:need(r[0].get('version')==identity[1],'VERSION_DRIFT')
def one(rows,field,value):
    matched=[r for r in rows if r.get(field)==value]
    need(len(matched)<=1,'PILOT_DUPLICATE')
    if not matched:return None
    r=matched[0]
    need(bool(OID.fullmatch(r.get('.id',''))),'PILOT_OBJECT_ID')
    return r
def script_equal(a,b):
    # Ignore RouterOS line formatting only, never quoted string content.
    def tokens(x):
        if not isinstance(x,str):return None
        return re.findall(r'"(?:\\.|[^"\\])*"|[^\s"{};():=+<>!]+|[^\s]',x)
    return isinstance(a,str) and tokens(a)==tokens(b)
def cleanup(v,peer,identity,journal,reader,writer):
    name,expected_peer,tag=TARGETS[v]
    need(peer==expected_peer,'PEER_DRIFT')
    pilot=CounterPilot(v,peer,identity,journal,reader,writer,contextlib.nullcontext,lambda _:None)
    need(pilot.tag==tag,'TAG_DRIFT')
    j=journal.load()
    if j is not None:need(j==pilot.intent,'JOURNAL_DRIFT')
    # Minimal scheduler scan avoids querying large source text from every job.
    # Filter selection is done locally as well as by the API, by exact name.
    def sched():
        row=one(reader(SCHED,'.id,name,disabled,comment',['?name='+tag]),'name',tag)
        if row is not None:return row
        return one(reader(SCHED,'.id,name,disabled,comment'),'name',tag)
    def rule(kind):
        field,value=('chain',tag+'-state') if kind=='state' else ('comment',tag+'-rx')
        return one(reader(FILTER,'.id,chain,action,disabled,dynamic,invalid,comment,in-interface,src-address,dst-address,protocol,icmp-options,content,jump-target',['?'+field+'='+value]),field,value)
    def references():
        return [r for r in reader(FILTER,'.id,chain,action,jump-target') if r.get('jump-target')==tag+'-state']
    def report_scheduler(r):
        full=one(reader(SCHED,'.id,name,disabled,comment,on-event',['?name='+tag]),'name',tag)
        need(full is not None and full['.id']==r['.id'],'SCHEDULER_READBACK_CHANGED')
        cm=full.get('comment')
        script=script_equal(full.get('on-event'),pilot.scheduler['on-event'])
        ok=cm==tag+'-scheduler' or (not cm and script)
        emit('SCHEDULER_IDENTITY',{'router':name,'id_valid':True,'name_match':True,'comment_match':cm==tag+'-scheduler','comment_missing':not cm,'script_match':script})
        need(ok,'SCHEDULER_OWNERSHIP_REVIEW')
    def remove(path,r):
        writer(words(path,'remove',{'.id':r['.id']}))
    s=sched();state=rule('state');rx=rule('rx')
    emit('INITIAL',{'router':name,'journal_present':j is not None,'scheduler':bool(s),'state':bool(state),'receiver':bool(rx)})
    need(j is not None or not any((s,state,rx)),'UNJOURNALED_OBJECT')
    # Prove all present objects before any write. Chain is inert/unreferenced.
    need(not references(),'FOREIGN_CHAIN_REFERENCE')
    if s:report_scheduler(s)
    if state:
        need(exact(state,pilot.sentinel,('comment','disabled')) and re.fullmatch(r'[0-9]+:[0-3]',state.get('comment','')),'SENTINEL_OWNERSHIP_REVIEW')
    if rx:need(exact(rx,pilot.rx),'RECEIVER_OWNERSHIP_REVIEW')
    removed=0
    if s:
        if s.get('disabled') not in ('true','yes'):
            writer(words(SCHED,'set',{'.id':s['.id'],'disabled':'true'}))
        check=sched();need(check and check['.id']==s['.id'] and check.get('disabled') in ('true','yes'),'SCHEDULER_DISABLE_READBACK')
        remove(SCHED,check);need(sched() is None,'SCHEDULER_REMOVE_READBACK')
        removed+=1;emit('SCHEDULER_REMOVED',{'router':name})
    need(not references(),'FOREIGN_CHAIN_REFERENCE')
    for kind in ('state','rx'):
        r=rule(kind)
        if r is None:continue
        if kind=='state':need(exact(r,pilot.sentinel,('comment','disabled')) and re.fullmatch(r'[0-9]+:[0-3]',r.get('comment','')),'SENTINEL_CHANGED')
        else:need(exact(r,pilot.rx),'RECEIVER_CHANGED')
        remove(FILTER,r);need(rule(kind) is None,'FILTER_REMOVE_READBACK')
        removed+=1;emit('FILTER_REMOVED',{'router':name,'type':kind})
    need(sched() is None and rule('state') is None and rule('rx') is None,'FINAL_READBACK')
    # Use the original pilot's ownership checks for a prior expired marker.
    old=pilot.clear_previous_lease()
    if j is not None:journal.path.unlink()
    return {'router':name,'removed':removed,'old_lease_entries_removed':old,'remaining':0,'journal_remaining':journal.path.exists(),'result':'PASS'}
def run_v7(job=cleanup,session_factory=None):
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
        chosen=[p for p in inventory(snap,rows,time.time()) if p['name']==TARGETS[7][0] and p['status']=='CANDIDATE'];need(len(chosen)==1,'V7_READY')
        p=chosen[0];need(p['ip']==TARGETS[7][1],'PEER_DRIFT')
        key=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()
        saved=ft.prepare_saved(snap,rows,SimpleNamespace(cipher=AESGCM(key)),p)
    peer,server,u,pw,port,identity,gen=saved;bid=p['binding'];d=rt.STATE/'r55-fleet'/bid
    need(binding(peer)[0]==bid,'BINDING_DRIFT')
    store=Store(d)
    for attempt in range(2):
        try:
            with retry_lock(store.lock,seconds=75):
                j=store.load();need(j and (j['binding'],j['generation'],j['ip'])==(bid,gen,p['ip']),'JOURNAL_BINDING')
                def connect():
                    # Reconnect only through the same identity-checked
                    # management tunnel, while the same per-router lock is held.
                    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                    try:
                        sock.settimeout(8);sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'g-auto-v7\0');sock.bind(('10.253.246.1',0));sock.connect((p['ip'],port))
                        login(sock,u,pw,identity,7)
                        emit('API_CONNECTED',{'router':TARGETS[7][0]})
                        return sock
                    except BaseException:
                        sock.close();raise
                args=(7,p['ip'],bid+':'+gen,Journal(d/'r81-health-counter.json'))
                if session_factory is not None:
                    with session_factory(connect,exchange) as session:
                        return job(*args,session,session.write)
                with connect() as s:
                    return job(*args,lambda path,fields,q=():read(s,path,fields,q),lambda w:exchange(s,w))
        except (TimeoutError,ConnectionError,OSError):
            if attempt:raise
            emit('RECONNECT',{'router':TARGETS[7][0]});time.sleep(.5)
def run_v6(job=cleanup):
    sys.path[:0]=['/opt/genius-l2tp-r70','/opt/genius-fast77']
    import fleet as f
    with retry_lock(f.lock,seconds=60):
        d=f.load();f.ready_secrets(d);links=f.live_links(d)
        chosen=[x for x in d['rows'] if x['name']==TARGETS[6][0] and x['control']=='active' and x.get('api')];need(len(chosen)==1,'V6_READY')
        row=chosen[0];peer=f.peer(row['slot']);need(peer==TARGETS[6][1] and peer in links,'PEER_DRIFT')
        j=json.loads(f.read(f.STATE/('route71-'+str(row['slot'])+'.json'),16*1024*1024));a=row['api']
        need(j['binding']==[row['slot'],row['name'],a['transport'],a['identity'],a['board']],'JOURNAL_BINDING')
        identity=hashlib.sha256(json.dumps(j['binding'],sort_keys=True).encode()).hexdigest()
        u,pw=f.decrypt(row)
        with f.api_socket(row,a['port'],links[peer]) as s:
            login(s,u,pw,(a['identity'],a['board']),6)
            emit('API_CONNECTED',{'router':TARGETS[6][0]})
            return job(6,peer,identity,Journal(f.STATE/('r81-health-counter-'+str(row['slot'])+'.json')),lambda path,fields,q=():read(s,path,fields,q),lambda w:exchange(s,w))
def main():
    if sys.argv[1:]==['--v7-worker']:
        emit('V7',run_v7());return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    good=0
    with tempfile.TemporaryDirectory(prefix='genius-r81-exact-cleanup-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for n in (Path(__file__).name,'source_manual_audit81.py','source_failover_probe81.py','source_failover_lease81.py','source_failover_counter81.py','r8125_disabled_stage.py','r8125_port_policy.py'):
            shutil.copyfile(HERE/n,stage/n);(stage/n).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=330s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--v7-worker']
        try:
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=350)
            for line in p.stdout.splitlines():
                if line.startswith('R81_EXACT_CLEANUP_'):print(line,flush=True)
            if p.returncode==0 and any(line.startswith('R81_EXACT_CLEANUP_V7=') for line in p.stdout.splitlines()):good+=1
        except subprocess.TimeoutExpired:emit('V7_REVIEW',{'reason':'WORKER_TIMEOUT'})
    try:emit('V6',run_v6());good+=1
    except Exception as e:emit('V6_REVIEW',{'reason':code(e)})
    print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; ROUTING_SERVICE_RESTARTS=0',flush=True)
    print('RESULT=R81_EXACT_PILOT_CLEANUP_'+('PASS' if good==2 else 'REVIEW'),flush=True)
    if good!=2:sys.exit(1)
if __name__=='__main__':
    try:main()
    except Exception as e:emit('REVIEW',{'reason':code(e)});sys.exit(1)
