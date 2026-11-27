"""Offline v7 enrollment registry and verified-status interpreter. No network writes."""
import base64, ipaddress, re, sqlite3, time
from contextlib import closing
POOL=ipaddress.IPv4Network('10.253.246.0/24')
GATEWAY='10.253.246.1'; ENDPOINT='bgp.geniusapps.store'; PUBLIC_IPV4='__R81_PUBLIC_IPV4__'; PORT=51826
LIMIT=150

def public_key(s):
    if not isinstance(s,str) or not re.fullmatch(r'[A-Za-z0-9+/]{43}=',s): raise ValueError('Invalid public key')
    raw=base64.b64decode(s,validate=True)
    if len(raw)!=32 or raw==bytes(32) or base64.b64encode(raw).decode()!=s: raise ValueError('Invalid public key')
    return s

def name(s):
    if not isinstance(s,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,63}',s): raise ValueError('Invalid router name')
    return s

def address(s):
    ip=ipaddress.IPv4Address(s)
    if ip not in POOL or not 2<=int(ip)%256<=254: raise ValueError('Invalid router address')
    return str(ip)

class Registry:
    def __init__(self,path):
        self.path=path
        with closing(sqlite3.connect(path)) as c, c:
            c.execute('CREATE TABLE IF NOT EXISTS reservations(name TEXT PRIMARY KEY COLLATE NOCASE, ip TEXT UNIQUE NOT NULL, public_key TEXT UNIQUE NOT NULL, created INTEGER NOT NULL)')
    def reserve(self,n,k,occupied=()):
        n=name(n); k=public_key(k); blocked={address(i) for i in occupied}
        with closing(sqlite3.connect(self.path,timeout=5)) as c,c:
            c.execute('BEGIN IMMEDIATE')
            rows=c.execute('SELECT name,ip,public_key FROM reservations').fetchall()
            if len(rows)>=LIMIT: raise ValueError('Enrollment limit reached')
            if any(r[0].lower()==n.lower() or r[2]==k for r in rows): raise ValueError('Duplicate name or public key')
            used={r[1] for r in rows}|blocked
            ip=next((str(i) for i in POOL.hosts() if str(i)!=GATEWAY and str(i) not in used),None)
            if ip is None: raise ValueError('Pool exhausted')
            c.execute('INSERT INTO reservations VALUES(?,?,?,?)',(n,ip,k,int(time.time())))
        return {'name':n,'ip':ip,'public_key':k,'state':'Reserved only'}
    def rows(self):
        with closing(sqlite3.connect(self.path)) as c:
            return [dict(zip(('name','ip','public_key'),r)) for r in c.execute('SELECT name,ip,public_key FROM reservations ORDER BY name')]

def plan(row,serverkey):
    """Structured plan only; no runnable RouterOS bootstrap until live provision + trust gates."""
    ip=address(row['ip']); k=public_key(row['public_key']); sk=public_key(serverkey)
    if k==sk: raise ValueError('Server key cannot be router key')
    return {'router':name(row['name']),'version':7,'server_endpoint':ENDPOINT,'server_port':PORT,'server_public_key':sk,'router_public_key':k,'router_address':ip+'/32','router_allowed_address':GATEWAY+'/32','server_allowed_address':ip+'/32','persistent_keepalive_seconds':25,'management_only':True,'routing_enabled':False,'state':'Reserved only'}

def status(row,allowed,handshakes,now=None):
    """Use only wg show allowed-ips and latest-handshakes outputs, never dump/private keys."""
    k=public_key(row['public_key']); ip=address(row['ip']); now=int(time.time()) if now is None else int(now)
    def parse(raw):
        out={}
        for line in raw.splitlines():
            fields=line.split()
            if len(fields)!=2: raise ValueError('Unexpected telemetry')
            key=public_key(fields[0])
            if key in out: raise ValueError('Duplicate telemetry')
            out[key]=fields[1]
        return out
    a=parse(allowed); h=parse(handshakes)
    if k not in a and k not in h:return 'Reserved only'
    if k not in a or k not in h or a[k]!=ip+'/32':return 'Mismatch'
    if not re.fullmatch(r'[0-9]{1,12}',h[k]):return 'Mismatch'
    t=int(h[k]); age=now-t
    if t==0:return 'Waiting'
    if age<0:return 'Mismatch'
    return 'Recent handshake' if age<=180 else 'Stale handshake'
