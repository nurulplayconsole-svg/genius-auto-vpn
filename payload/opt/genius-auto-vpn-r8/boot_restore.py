"""Root-only startup recovery for the dedicated R8 interface, not a web API."""
import os, stat, sqlite3, subprocess
from pathlib import Path
from contextlib import closing
from peer_restore import Lab, IFACE
from enrollment import LIMIT, name
BASE=Path('/opt/genius-auto-vpn-r8')
DB=BASE/'peers.sqlite3'

def read_registry(path):
    p=Path(path)
    s=p.lstat(); parent=p.parent.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode & 0o077 or not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=0 or parent.st_mode & 0o077:
        raise ValueError('Registry must be a private root-owned regular file')
    with closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
        rows=c.execute('SELECT name,ip,public_key FROM reservations ORDER BY name LIMIT ?', (LIMIT+1,)).fetchall()
    if len(rows)>LIMIT: raise ValueError('Registry capacity exceeded')
    seen=set(); result=[]
    for n,ip,key in rows:
        n=name(n)
        if n.casefold() in seen: raise ValueError('Duplicate router name')
        seen.add(n.casefold()); result.append(dict(name=n,ip=ip,public_key=key))
    return result

class ProductionBoot(Lab):
    def __init__(self):
        if os.geteuid()!=0: raise ValueError('Root required')
    def run(self,*args):
        return subprocess.check_output(args,text=True,stderr=subprocess.PIPE,timeout=10).strip()
    def boot(self,rows):
        if self.run('wg','show',IFACE,'listen-port')!='51826': raise ValueError('Wrong listener')
        if self.current(): raise ValueError('Startup must have zero peers')
        return self.restore(rows)

if __name__=='__main__':
    rows=read_registry(DB)
    print('BOOT_RESTORED_PEERS='+str(ProductionBoot().boot(rows)),flush=True)
