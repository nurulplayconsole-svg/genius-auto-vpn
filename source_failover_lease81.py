#!/usr/bin/env python3
"""R81: bounded router-local health lease pilot, no customer forwarding edits.

Creates one journal-owned input-only passthrough address-list receiver on
one verified v7 and one verified v6 router. A successful reverse ping
challenge precedes every confirmation. Prove first admission, renewal,
expiry, recovery, and cleanup WITHOUT interrupting the tunnel.
"""
import contextlib,hashlib,json,os,pwd,re,shutil,socket,sqlite3,struct,subprocess,sys,tempfile,threading,time
from pathlib import Path
from types import SimpleNamespace
from source_manual_audit81 import retry_lock,code
from source_failover_probe81 import valid_peer,ping,route_ok,v7 as probe_roster_v7
from r8125_disabled_stage import Journal,OID

HERE=Path(__file__).resolve().parent
RULE='/ip/firewall/filter/'
MARKER='G81HEALTHPROBE'
PROFILES={'filter':'/ip/firewall/filter/','mangle':'/ip/firewall/mangle/'}
LIST='/ip/firewall/address-list/'
FIELDS='.id,chain,action,disabled,dynamic,invalid,in-interface,src-address,dst-address,protocol,icmp-options,content,packet-size,address-list,address-list-timeout,comment'
L_FIELDS='.id,list,address,disabled,dynamic,timeout,comment'
TTL=20
def need(ok,why):
    if not ok:raise ValueError(why)
def sec(s):
    if re.fullmatch(r'\d+:\d\d:\d\d',s or ''):
        h,m,z=map(int,s.split(':'));return h*3600+m*60+z
    m=re.fullmatch(r'(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?',s or '')
    need(m and any(m.groups()),'LEASE_TIMEOUT_FORMAT')
    h,m,z=map(lambda x:int(x or '0'),m.groups());return h*3600+m*60+z
def spec(v,peer,tag,profile="filter"):
    need(profile in PROFILES,"PROFILE")
    gate='10.253.'+str(246 if v==7 else 247)+'.1'
    return {'chain':'input' if profile=='filter' else 'prerouting','action':'add-src-to-address-list','in-interface':'genius-auto-vpn-r16' if v==7 else 'genius-l2tp-r70',
            'src-address':gate+'/32','dst-address':peer+'/32','protocol':'icmp','icmp-options':'8:0',
            'content':MARKER,'address-list':tag,'address-list-timeout':str(TTL)+'s','comment':tag,'disabled':'false'}
def equivalent(k,a,b):
    if a==b:return True
    if k in ('src-address','dst-address'):return a==b.removesuffix('/32')
    if k=='packet-size':return a in ('140-140','140')
    if k=='protocol':return a=='1' and b=='icmp'
    if k=='icmp-options':return a=='8:0-0'
    if k=='address-list-timeout':
        try:return sec(a)==TTL
        except ValueError:return False
    if k=='disabled':return b=='false' and a in (None,'false')
    return False
def exact(r,f):
    return bool(OID.fullmatch(r.get('.id',''))) and r.get('dynamic','false')=='false' and r.get('invalid','false')=='false' and all(equivalent(k,r.get(k),v) for k,v in f.items())
def arguments(op,fields,path=RULE):
    need(path in PROFILES.values(),'RULE_PATH')
    return [path+op]+['='+k+'='+('no' if v=='false' else 'yes' if v=='true' else v) for k,v in fields.items()]

def marked_ping(peer,dev,source,size):
    need(size in (56,112),'PROBE_SIZE')
    args=['ping','-4','-n','-I',dev,'-I',source,'-c','2','-i','0.25','-W','1','-s',str(size)]
    if size==112:args+=['-p',MARKER.encode().hex()]
    p=subprocess.run(args+[peer],capture_output=True,text=True,timeout=5,env={**os.environ,'LC_ALL':'C'})
    m=re.search(r'2 packets transmitted, ([0-2]) received',p.stdout)
    return int(m.group(1)) if m else None

def probe_request(request,client_uid,uid,peer):
    need(client_uid==uid,'PROBE_CLIENT_UID')
    need(request in (b'56',b'112'),'PROBE_SIZE')
    need(route_ok(7,peer,'g-auto-v7'),'PROBE_ROUTE_DRIFT')
    gate=valid_peer(7,peer,'g-auto-v7')
    n=marked_ping(peer,'g-auto-v7',gate,int(request))
    return str(n if n in (0,1,2) else -1).encode()

@contextlib.contextmanager
def root_probe_socket(path,peer,uid,gid):
    """Only two ICMP sizes to one root-verified peer; no arbitrary commands.
    The private, short-lived socket is not exposed outside this test.
    """
    valid_peer(7,peer,'g-auto-v7')
    sock=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    sock.bind(str(path));os.chown(path,uid,gid);os.chmod(path,0o600)
    sock.listen(4);sock.settimeout(.25)
    stop=threading.Event()
    def serve():
        while not stop.is_set():
            try:conn,_=sock.accept()
            except socket.timeout:continue
            except OSError:break
            with conn:
                try:
                    conn.settimeout(2)
                    _,client_uid,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    request=conn.recv(16)
                    conn.sendall(probe_request(request,client_uid,uid,peer))
                except Exception:
                    try:conn.sendall(b'-1')
                    except OSError:pass
    worker=threading.Thread(target=serve,daemon=True);worker.start()
    try:yield
    finally:
        stop.set();sock.close();worker.join(7);Path(path).unlink(missing_ok=True)

def root_ping_client(path,size):
    need(size in (56,112),'PROBE_SIZE')
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as s:
        s.settimeout(8);s.connect(str(path));s.sendall(str(size).encode());reply=s.recv(16)
    return int(reply) if reply in (b'0',b'1',b'2') else None

class Pilot:
    def __init__(self,version,peer,dev,identity,journal,read,change,read_list,lock,probe=None,clock=None,profile='filter',stats=None):
        self.v,self.peer,self.dev=version,peer,dev
        self.profile=profile;self.path=PROFILES[profile]
        self.tag='g81-health-marker-'+hashlib.sha256((identity+':'+profile).encode()).hexdigest()[:16]
        self.f=spec(version,peer,self.tag,profile)
        self.stats=stats or (lambda tag:None)
        self.identity,self.journal=identity,journal
        self.read,self.change,self.read_list,self.lock=read,change,read_list,lock
        self.probe=probe or self.ping
        self.sleep=(clock.sleep if clock else time.sleep)
        self.mono=(clock.monotonic if clock else time.monotonic)
    def ping(self,size):
        gate=valid_peer(self.v,self.peer,self.dev)
        need(route_ok(self.v,self.peer,self.dev),'PROBE_ROUTE_DRIFT')
        return marked_ping(self.peer,self.dev,gate,size)
    def hit(self):
        rows=[r for r in self.read() if r.get('comment')==self.tag]
        need(len(rows)<=1,'PILOT_RULE_DUPLICATE')
        return rows[0] if rows else None
    def lease(self):
        rows=[r for r in self.read_list(self.tag) if r.get('list')==self.tag]
        need(len(rows)<=1,'PILOT_LEASE_DUPLICATE')
        if not rows:return None
        r=rows[0];gate=valid_peer(self.v,self.peer,self.dev)
        need(r.get('dynamic')=='true' and r.get('disabled','false')=='false' and r.get('address') in (gate,gate+'/32'),'PILOT_LEASE_FOREIGN')
        z=sec(r.get('timeout'))
        need(0<=z<=TTL,'PILOT_LEASE_RANGE');return z
    def cleanup(self):
        with self.lock():
            j=self.journal.load();r=self.hit()
            if j is None:
                need(r is None,'UNJOURNALED_PILOT_RULE');return
            need(j=={'schema':1,'identity':self.identity,'fields':self.f},'PILOT_JOURNAL_MISMATCH')
            if r is not None:
                need(exact(r,self.f),'PILOT_RULE_DRIFT')
                self.change(arguments('remove',{'.id':r['.id']},self.path))
                need(self.hit() is None,'PILOT_REMOVE_READBACK')
            self.journal.path.unlink(missing_ok=True)
    def install(self):
        self.cleanup()
        with self.lock():
            need(self.hit() is None and self.lease() is None,'PILOT_COLLISION')
            rows=self.read();anchor=next((r['.id'] for r in rows if r.get('chain')==self.f['chain'] and r.get('dynamic','false')=='false' and OID.fullmatch(r.get('.id',''))),None)
            self.journal.save({'schema':1,'identity':self.identity,'fields':self.f})
            self.change(arguments('add',dict(self.f,**({'place-before':anchor} if anchor else {})),self.path))
            r=self.hit();need(r is not None and exact(r,self.f),'PILOT_ADD_READBACK')
    def run(self):
        try:
            need(self.probe(56)==2,'PILOT_PROBE_PERMISSION_OR_PATH')
            self.install()
            need(self.probe(56)==2 and self.lease() is None,'PILOT_NEGATIVE_CONTROL')
            need(self.probe(112)==2,'PILOT_CONFIRMATION')
            first=self.lease();packets=self.stats(self.tag)
            print('R81_HEALTH_MARKER_STAGE='+json.dumps({'version':self.v,'profile':self.profile,'initial_ttl':first,'matched_packets':packets}),flush=True)
            need(first is not None and first>=3,'PILOT_INITIAL_LEASE')
            self.sleep(8)
            old=self.lease();need(old is not None and old<first,'PILOT_COUNTDOWN')
            # Re-confirm both directions before sending a lease-renewal signal.
            need(self.probe(56)==2 and self.probe(112)==2,'PILOT_RENEW_CONFIRMATION')
            new=self.lease();need(new is not None and new>old and new>=3,'PILOT_RENEWAL')
            self.sleep(TTL+1);need(self.lease() is None,'PILOT_EXPIRY')
            need(self.probe(56)==2 and self.probe(112)==2,'PILOT_RECOVERY_CONFIRMATION')
            need(self.lease() is not None,'PILOT_RECOVERY_LEASE')
            return {'profile':self.profile,'negative_control':'PASS','initial_lease':'PASS','renewal':'PASS','expiry':'PASS','recovery':'PASS'}
        finally:
            self.cleanup()
            # The only remaining dynamic test element naturally expires.
            end=self.mono()+TTL+3
            while self.lease() is not None and self.mono()<end:self.sleep(1)
            need(self.lease() is None,'PILOT_DYNAMIC_CLEANUP')

def v7():
    sys.path.insert(0,'/opt/genius-auto-vpn-r55')
    import fleet_transport as ft
    import ownership_read as rd
    from reconcile import inventory,binding
    from durable_router_stage import Store
    from production_router import Router
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    m,rt=ft.libraries()
    with retry_lock(rt.lock,seconds=60):
        snap=rt.snapshot();db=rt.STATE/'managed.sqlite3';m.private_file(db)
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
            c.row_factory=sqlite3.Row;rows=[dict(r) for r in c.execute('SELECT * FROM managed LIMIT 151')]
        inv=inventory(snap,rows,time.time())
        chosen=[p for p in inv if p['name']=='MF-B8' and p['status']=='CANDIDATE'];need(len(chosen)==1,'V7_PILOT_READY')
        p=chosen[0];key=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()
        saved=ft.prepare_saved(snap,rows,SimpleNamespace(cipher=AESGCM(key)),p)
    need((HERE/'probe-peer').read_text().strip()==p['ip'],'V7_ROOT_PEER_MISMATCH')
    bid=p['binding'];d=rt.STATE/'r55-fleet'/bid
    need(d.is_dir() and (d/'r49-stage.lock').is_file(),'V7_STORE_MISSING')
    store=Store(d);rd.QUERIES+=tuple(('HEALTH_'+k.upper(),path+'print','=.proplist='+FIELDS) for k,path in PROFILES.items())
    allowed=None
    def permit(words,g):
        need(g==saved[-1] and words==allowed,'PILOT_WRITE_SCOPE')
    # Use existing bound per-peer API; list queries are fixed and restricted
    # to a generated sentinel name, not any customer connection or list.
    # bound_saved.call routes through permit for every health-only command.
    with ft.bound_saved(bid,saved,permit) as (peer,server,read,call,lists,connections,gen):
        with retry_lock(store.lock,seconds=90):
            j=store.load();need(j and j.get('state')=='OWNED' and j.get('pending') is None and (j.get('port81') or {}).get('phase')=='ACTIVE','V7_OWNERSHIP')
            need((j['binding'],j['generation'],j['ip'])==(bid,gen,p['ip']) and binding(peer)[0]==bid,'V7_BINDING')
            router=Router(store,bid,p['ip'],gen,read,lambda *_:need(False,'PILOT_ROUTING_WRITE'),lists,connections,lambda:None)
            router.j=j;router.peer_row=peer;router.server_key=server;router.attest(router.routes())
    def change(w):
        nonlocal allowed
        try:
            allowed=w
            with ft.bound_saved(bid,saved,permit) as (_,_,_,call,_,_,g):
                need(g==gen,'PILOT_GENERATION')
                return call(w)
        finally:allowed=None
    def read_rows(profile):
        k='HEALTH_'+profile.upper()
        with ft.bound_saved(bid,saved,permit) as (_,_,read,_,_,_,g):
            need(g==gen,'PILOT_GENERATION');return read((k,))[k]
    def read_list(tag):
        return change([LIST+'print','=.proplist='+L_FIELDS,'?list='+tag])
    def stats(profile,tag):
        try:
            r=change([PROFILES[profile]+'print','=stats=','=.proplist=comment,packets','?comment='+tag])
            return int(r[0]['packets']) if len(r)==1 and r[0].get('comment')==tag else None
        except Exception:return None
    reviews=[]
    for profile in PROFILES:
        pilot=Pilot(7,p['ip'],'g-auto-v7',bid+':'+gen,Journal(d/('r81-health-marker-'+profile+'.json')),
                    lambda:read_rows(profile),change,read_list,lambda:retry_lock(store.lock,seconds=90),
                    probe=lambda size:root_ping_client(HERE/'probe.sock',size),profile=profile,stats=lambda tag:stats(profile,tag))
        try:return dict(pilot.run(),name=p['name'],version=7,cleanup='PASS',prior_profiles=reviews)
        except Exception as exc:
            reason=code(exc)
            if pilot.journal.load() is not None or pilot.hit() is not None or pilot.lease() is not None:raise
            reviews.append({'profile':profile,'reason':reason})
            print('R81_HEALTH_MARKER_PROFILE_REVIEW='+json.dumps(reviews[-1]),flush=True)
            if reason not in ('PILOT_INITIAL_LEASE','PILOT_RENEWAL','PILOT_NEGATIVE_CONTROL','ProbeError','API_REJECTED'):raise
    print('R81_HEALTH_MARKER_ALL_REVIEWS='+json.dumps(reviews),flush=True)
    raise ValueError('V7_MARKER_NOT_PROVEN')

def v6():
    sys.path[:0]=['/opt/genius-l2tp-r70','/opt/genius-fast77']
    import fleet as f
    import route71 as r
    with retry_lock(f.lock,seconds=60):
        d=f.load();f.ready_secrets(d);links=f.live_links(d)
        chosen=[x for x in d['rows'] if x['name']=='BARQ49' and x['control']=='active' and x.get('api')];need(len(chosen)==1,'V6_PILOT_READY')
        row=chosen[0];peer=f.peer(row['slot']);need(peer in links,'V6_LINK')
        j=json.loads(f.read(f.STATE/('route71-'+str(row['slot'])+'.json'),16*1024*1024));a=row['api']
        need(j['binding']==[row['slot'],row['name'],a['transport'],a['identity'],a['board']] and j.get('pending') is None and (j.get('port81') or {}).get('phase')=='ACTIVE','V6_BINDING')
    identity=hashlib.sha256(json.dumps(j['binding'],sort_keys=True).encode()).hexdigest()
    with r.Client(row,links[peer]) as c:
        def change(w):return r.bounded(c.s,w)
        reviews=[]
        for profile,path in PROFILES.items():
            def stats(tag):
                try:
                    rows=r.bounded(c.s,[path+'print','=stats=','=.proplist=comment,packets','?comment='+tag])
                    return int(rows[0]['packets']) if len(rows)==1 and rows[0].get('comment')==tag else None
                except Exception:return None
            pilot=Pilot(6,peer,links[peer],identity,Journal(f.STATE/('r81-health-marker-'+str(row['slot'])+'-'+profile+'.json')),
                        lambda:c.read(path,FIELDS),change,lambda tag:c.read(LIST,L_FIELDS,['?list='+tag]),lambda:retry_lock(f.lock,seconds=60),profile=profile,stats=stats)
            try:return dict(pilot.run(),name=row['name'],version=6,cleanup='PASS',prior_profiles=reviews)
            except Exception as exc:
                reason=code(exc)
                if pilot.journal.load() is not None or pilot.hit() is not None or pilot.lease() is not None:raise
                reviews.append({'profile':profile,'reason':reason})
                print('R81_HEALTH_MARKER_PROFILE_REVIEW='+json.dumps(reviews[-1]),flush=True)
                if reason not in ('PILOT_INITIAL_LEASE','PILOT_RENEWAL','PILOT_NEGATIVE_CONTROL','API_REJECTED'):raise
        raise ValueError('V6_MARKER_NOT_PROVEN')

def main():
    if sys.argv[1:]==['--v7-worker']:
        print('WORKER_JSON='+json.dumps(v7(),sort_keys=True),flush=True);return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='genius-r81-health-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for n in (Path(__file__).name,'source_manual_audit81.py','source_failover_probe81.py','r8125_disabled_stage.py','r8125_port_policy.py'):
            shutil.copyfile(HERE/n,stage/n);(stage/n).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=420s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--v7-worker']
        selected=[x for x in probe_roster_v7() if x[1]=='MF-B8' and x[3]=='g-auto-v7'];need(len(selected)==1,'V7_ROOT_PROBE_BINDING')
        (stage/'probe-peer').write_text(selected[0][2]+'\n');(stage/'probe-peer').chmod(0o644)
        account=pwd.getpwnam('geniusautovpn5')
        with root_probe_socket(stage/'probe.sock',selected[0][2],account.pw_uid,account.pw_gid):
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=440)
        for line in p.stdout.splitlines():
            if line.startswith('R81_HEALTH_MARKER_'):print(line,flush=True)
        items=[s[12:] for s in p.stdout.splitlines() if s.startswith('WORKER_JSON=')]
        if p.returncode or len(items)!=1:
            error=[s for s in p.stdout.splitlines() if s.startswith('RESULT=R81_HEALTH_PILOT_REVIEW_')]
            print('R81_HEALTH_V7_REVIEW='+json.dumps(error or ['WORKER_FAILED']),flush=True)
            raise ValueError('V7_PILOT_REVIEW')
        print('R81_HEALTH_V7='+items[0],flush=True)
    print('R81_HEALTH_V6='+json.dumps(v6(),sort_keys=True),flush=True)
    print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; SERVICE_RESTARTS=0')
    print('RESULT=R81_ROUTER_LOCAL_HEALTH_LEASE_PILOT_PASS',flush=True)

if __name__=='__main__':
    try:main()
    except Exception as e:
        print('RESULT=R81_HEALTH_PILOT_REVIEW_'+code(e),flush=True);sys.exit(1)
