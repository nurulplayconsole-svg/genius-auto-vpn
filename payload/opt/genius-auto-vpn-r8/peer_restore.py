"""Management-only peer restore. Lab-only runner, no production service integration."""
import ipaddress, subprocess, re, sys, os
from enrollment import Registry, public_key, address, GATEWAY, LIMIT
IFACE='g-auto-v7'

def parse_allowed(raw):
    out={}; used=set()
    for line in raw.splitlines():
        f=line.split()
        if len(f)!=2: raise ValueError('Unexpected allowed-ips telemetry')
        k=public_key(f[0]); ip=address(str(ipaddress.IPv4Interface(f[1]).ip))
        if f[1]!=ip+'/32' or k in out or ip in used: raise ValueError('Invalid peer mapping')
        out[k]=ip; used.add(ip)
    return out

def desired_map(rows, serverkey):
    serverkey=public_key(serverkey); result={}; ips=set()
    if len(rows)>LIMIT: raise ValueError('Too many peers')
    for row in rows:
        key=public_key(row['public_key']); ip=address(row['ip'])
        if key==serverkey or key in result or ip in ips: raise ValueError('Duplicate or self peer')
        result[key]=ip; ips.add(ip)
    return result

def changes(desired,current):
    if any(k not in desired or desired[k]!=v for k,v in current.items()):
        raise ValueError('Unexpected live peer; refusing modification')
    return [(k,v) for k,v in desired.items() if k not in current]

class Lab:
    def __init__(self, ns):
        if os.geteuid()!=0 or not re.fullmatch(r'gav10-[0-9a-f]{12}-s',ns):
            raise ValueError('Isolated server namespace required')
        self.ns=ns
    def run(self,*args):
        return subprocess.check_output(['ip','netns','exec',self.ns,*args],text=True,stderr=subprocess.PIPE).strip()
    def current(self): return parse_allowed(self.run('wg','show',IFACE,'allowed-ips'))
    def routes(self,ip):
        import json
        return json.loads(self.run('ip','-j','-4','route','show','table','all','exact',ip+'/32'))
    def route_ok(self,ip):
        r=self.routes(ip)
        return len(r)==1 and r[0].get('dev')==IFACE and r[0].get('dst') in (ip,ip+'/32') and r[0].get('table','main') in ('main',254)
    def restore(self,rows):
        d=desired_map(rows,self.run('wg','show',IFACE,'public-key'))
        c=self.current(); todo=changes(d,c)
        for k,ip in c.items():
            if not self.route_ok(ip): raise ValueError('Existing route mismatch')
        for k,ip in todo:
            if self.routes(ip): raise ValueError('Route collision')
        peers=[]; routes=[]
        try:
            for k,ip in todo:
                self.run('wg','set',IFACE,'peer',k,'allowed-ips',ip+'/32'); peers.append(k)
                self.run('ip','route','add',ip+'/32','dev',IFACE); routes.append(ip)
            if self.current()!=d or not all(self.route_ok(ip) for ip in d.values()): raise ValueError('Readback mismatch')
        except Exception:
            errors=[]
            for ip in reversed(routes):
                try:self.run('ip','route','del',ip+'/32','dev',IFACE)
                except Exception:errors.append('route')
            for k in reversed(peers):
                try:self.run('wg','set',IFACE,'peer',k,'remove')
                except Exception:errors.append('peer')
            if errors: raise RuntimeError('Rollback incomplete; destroy isolated namespace')
            raise
        return len(todo)

if __name__=='__main__':
    if len(sys.argv)!=3: raise SystemExit('usage: peer_restore.py LAB_NAMESPACE LAB_DB')
    print('RESTORED_PEERS='+str(Lab(sys.argv[1]).restore(Registry(sys.argv[2]).rows())))
