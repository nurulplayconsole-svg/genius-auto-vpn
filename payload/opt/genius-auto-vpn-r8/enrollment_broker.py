"""Dedicated management-only peer broker. No general command endpoint."""
import os, pwd, socket, struct, json, sqlite3, time, stat, hashlib
from pathlib import Path
from contextlib import closing
from enrollment import Registry, public_key, name, status, plan, address
from peer_restore import desired_map, IFACE
from boot_restore import ProductionBoot, read_registry, DB
SOCK='/run/genius-auto-vpn-r15/broker.sock'
MAX=65536
REPORT=Path('/var/lib/genius-auto-vpn-r56/status.json')
def bind(ip,key):return hashlib.sha256((address(ip)+'\n'+public_key(key)).encode()).hexdigest()
def retirement_proof(ip,key,path=None):
    path=REPORT if path is None else path
    parent=path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=0 or parent.st_mode&0o022:raise ValueError('Unsafe report directory')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd) as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o027 or st.st_size>2*1024*1024:raise ValueError('Unsafe report')
        d=json.load(f)
    if d['schema']!=1 or d['summary']['status']=='REVIEW' or not 0<=time.time()-d['summary']['updated']<=180:raise ValueError('Retirement proof stale')
    r=[p for p in d['peers'] if p['binding']==bind(ip,key) and p['ip']==ip]
    if len(r)!=1 or r[0]['status']!='RETIRE_READY' or r[0]['paused'] is not True or any(r[0].get(k)!=0 for k in ('routes','admitted','draining')):raise ValueError('Retirement not verified')
class Broker:
    def __init__(self,db,runner,pilot_limit=150,proof=retirement_proof): self.db=Path(db);self.r=runner;self.pilot_limit=pilot_limit;self.proof=proof
    def tombstones(self):
        with closing(sqlite3.connect(self.db)) as c,c:
            c.execute('CREATE TABLE IF NOT EXISTS retired(name TEXT PRIMARY KEY COLLATE NOCASE,ip TEXT UNIQUE NOT NULL,public_key TEXT UNIQUE NOT NULL,created INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ("PENDING","REVOKED")))')
            return [dict(zip(('name','ip','public_key','state'),r)) for r in c.execute('SELECT name,ip,public_key,state FROM retired ORDER BY name')]
    def routes_ok(self,ips):
        if not isinstance(self.r,ProductionBoot):return all(self.r.route_ok(ip) for ip in ips)
        requested=set(ips);found={ip:[] for ip in requested}
        for r in json.loads(self.r.run('ip','-j','-4','route','show','table','all')):
            dst=r.get('dst','')
            if dst in requested:found[dst].append(r)
            elif dst.endswith('/32') and dst[:-3] in requested:found[dst[:-3]].append(r)
        return all(len(rs)==1 and rs[0].get('dev')==IFACE and rs[0].get('table','main') in ('main',254) for rs in found.values())
    def recover_retired(self,rows,key):
        pending=[r for r in self.tombstones() if r['state']=='PENDING']
        if not pending:return
        desired=desired_map(rows,key);live=self.r.current()
        # Never change a foreign peer, route, or mismatching reservation.
        allowed=dict(desired)
        for p in pending:
            k=public_key(p['public_key']);ip=address(p['ip'])
            if k in allowed or ip in allowed.values():raise ValueError('Retired binding reused')
            allowed[k]=ip
        if any(allowed.get(k)!=v for k,v in live.items()) or any(live.get(k)!=v for k,v in desired.items()) or not self.routes_ok(desired.values()):raise ValueError('Retirement baseline drift')
        for p in pending:
            k=p['public_key'];ip=p['ip']
            if self.r.routes(ip) and not self.r.route_ok(ip):raise ValueError('Retirement route drift')
            if k in self.r.current():self.r.run('wg','set',IFACE,'peer',k,'remove')
            if self.r.routes(ip):self.r.run('ip','route','del',ip+'/32','dev',IFACE)
            if k in self.r.current() or self.r.routes(ip):raise ValueError('Retirement readback failed')
            with closing(sqlite3.connect(self.db)) as c,c:c.execute('UPDATE retired SET state="REVOKED" WHERE name=? AND ip=? AND public_key=? AND state="PENDING"',(p['name'],ip,k))
        if self.r.current()!=desired or not self.routes_ok(desired.values()):raise ValueError('Retirement final drift')
    def retire(self,d,rows,key):
        n=name(d['name']);ip=address(d['ip']);k=public_key(d['public_key'])
        if d['binding']!=bind(ip,k):raise ValueError('Retirement binding')
        old=[p for p in self.tombstones() if (p['name'],p['ip'],p['public_key'])==(n,ip,k) and p['state']=='REVOKED']
        if len(old)==1:return {'retired':True}
        if len([r for r in rows if (r['name'],r['ip'],r['public_key'])==(n,ip,k)])!=1:raise ValueError('Retirement reservation mismatch')
        self.proof(ip,k)
        # Durable intent and registry absence committed together. On reboot
        # the old boot restore cannot recreate a retired peer. Broker recovery
        # reconciles an interrupted live removal from the exact tombstone.
        with closing(sqlite3.connect(self.db,timeout=5)) as c,c:
            c.execute('BEGIN IMMEDIATE')
            c.execute('INSERT INTO retired VALUES(?,?,?,?,?)',(n,ip,k,int(time.time()),'PENDING'))
            if c.execute('DELETE FROM reservations WHERE name=? AND ip=? AND public_key=?',(n,ip,k)).rowcount!=1:raise ValueError('Retirement lost reservation')
        self.recover_retired(read_registry(self.db),key)
        return {'retired':True}
    def baseline(self):
        rows=read_registry(self.db)
        if self.r.run('wg','show',IFACE,'listen-port')!='51826':raise ValueError('Wrong port')
        key=public_key(self.r.run('wg','show',IFACE,'public-key'))
        self.recover_retired(rows,key)
        if self.r.current()!=desired_map(rows,key) or not self.routes_ok(x['ip'] for x in rows):raise ValueError('Registry/live mismatch; root review required')
        return rows,key
    def handle(self,d):
        if not isinstance(d,dict):raise ValueError('Invalid request')
        rows,key=self.baseline()
        if d=={'op':'status'}:
            a=self.r.run('wg','show',IFACE,'allowed-ips');h=self.r.run('wg','show',IFACE,'latest-handshakes')
            return {'server_key':key,'rows':[dict(x,state=status(x,a,h)) for x in rows],'retired':self.tombstones()}
        if set(d)=={'op','name','public_key','ip','binding'} and d['op']=='retire':return self.retire(d,rows,key)
        if set(d)!={'op','name','public_key'} or d['op']!='enroll':raise ValueError('Invalid operation')
        n=name(d['name']); k=public_key(d['public_key'])
        if k==key:raise ValueError('Self key')
        for x in rows:
            if x['name'].casefold()==n.casefold() and x['public_key']==k:return {'row':x,'server_key':key}
        if len(rows)>=self.pilot_limit:raise ValueError('Pilot enrollment limit reached')
        # reserve first: registry represents durable intended management-only peers.
        # If a crash occurs after commit, boot recovery can restore the intended peer.
        # On a detected partial failure, remove reservation only after verified rollback.
        retired=self.tombstones()
        if any(x['name'].casefold()==n.casefold() or x['public_key']==k for x in retired):raise ValueError('Retired name or key remains quarantined')
        blocked=[x['ip'] for x in retired]
        from enrollment import POOL,GATEWAY
        import ipaddress
        used={x['ip'] for x in rows}
        for route in json.loads(self.r.run('ip','-j','-4','route','show','table','all')):
            dst=route.get('dst','default')
            if dst=='default':continue
            net=ipaddress.IPv4Network(dst,strict=False)
            if not net.overlaps(POOL):continue
            if net.prefixlen!=32:raise ValueError('Overlapping pool route')
            ip=str(net.network_address)
            if ip==GATEWAY or ip in used:continue
            try:blocked.append(address(ip))
            except ValueError:raise ValueError('Unexpected reserved pool route')
        row=Registry(self.db).reserve(n,k,blocked)
        try:self.r.restore(read_registry(self.db))
        except Exception:
            try:
                if self.r.current()==desired_map(rows,key) and not self.r.routes(row['ip']) and all(self.r.route_ok(x['ip']) for x in rows):
                    with closing(sqlite3.connect(self.db)) as c,c:c.execute('DELETE FROM reservations WHERE name=? AND public_key=?',(n,k))
                else:raise RuntimeError('Peer rollback could not be verified')
            except Exception:raise RuntimeError('Peer state requires root review') from None
            raise ValueError('Provision failed; reservation rolled back') from None
        return {'row':row,'server_key':key}

def receive(c,limit=MAX):
    buf=b''
    while b'\n' not in buf:
        chunk=c.recv(min(4096,limit+1-len(buf)))
        if not chunk:raise ValueError('Incomplete message')
        buf+=chunk
        if len(buf)>limit:raise ValueError('Message too large')
    body,tail=buf.split(b'\n',1)
    if tail:raise ValueError('Trailing data')
    return json.loads(body)
def send(c,d):
    data=json.dumps(d,separators=(',',':')).encode()+b'\n'
    if len(data)>MAX:raise ValueError('Response too large')
    c.sendall(data)
def serve():
    if os.geteuid()!=0:raise SystemExit('Root required')
    uid=pwd.getpwnam('geniusautovpn5').pw_uid;gid=pwd.getpwnam('geniusautovpn5').pw_gid
    path=Path(SOCK); parent=path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=0 or parent.st_mode&0o022:raise SystemExit('Unsafe runtime directory')
    if path.exists():
        if not stat.S_ISSOCK(path.lstat().st_mode) or path.lstat().st_uid!=0:raise SystemExit('Unsafe socket')
        path.unlink()
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.bind(SOCK);os.chown(SOCK,0,gid);os.chmod(SOCK,0o660);s.listen(4)
        b=Broker(DB,ProductionBoot(),pilot_limit=150);b.baseline()
        while True:
            c,_=s.accept()
            with c:
                c.settimeout(5)
                try:
                    _,peer_uid,_=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if peer_uid!=uid:raise PermissionError('Unauthorized service account')
                    r=b.handle(receive(c,2048));send(c,{'ok':True,'data':r})
                except Exception:
                    try:send(c,{'ok':False,'error':'Enrollment rejected or unavailable; check configuration and server status.'})
                    except OSError:pass
if __name__=='__main__':serve()
