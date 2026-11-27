"""Durable, disabled-only stage/rollback. Never admit traffic or edit a peer.
An ambiguous add is deliberately left for review, not adopted from its name.
"""
import json,os,tempfile,stat,fcntl
from contextlib import contextmanager
from pathlib import Path
from reconcile import ReviewRequired,binding,canonical
from router_executor import Executor,preflight,expected_row,identifier,PATH
from router_plan import resources
KEYS=('WG','PEER','ADDR','ROUTE','TABLE','MANGLE','NAT','FILTER','LIST','RULE')

class Store:
    def __init__(self,d):
        self.d=Path(d);self.d.mkdir(mode=0o700,exist_ok=True)
        s=self.d.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:raise ReviewRequired('STATE_DIR')
        self.p=self.d/'r49-stage.json'
    @contextmanager
    def lock(self):
        fd=os.open(self.d/'r49-stage.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
        finally:os.close(fd)
    def load(self):
        if not os.path.lexists(self.p):return None
        fd=os.open(self.p,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd) as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or s.st_size>16*1024*1024:raise ReviewRequired('STATE_FILE')
            return json.load(f)
    def save(self,data):
        fd,n=tempfile.mkstemp(prefix='r49-',dir=self.d)
        try:
            with os.fdopen(fd,'w') as f:json.dump(data,f,sort_keys=True);f.flush();os.fsync(f.fileno())
            os.replace(n,self.p)
            fd2=os.open(self.d,os.O_DIRECTORY)
            try:os.fsync(fd2)
            finally:os.close(fd2)
        finally:
            if os.path.exists(n):os.unlink(n)

def key(kind,fields):return fields.get('name') if kind=='TABLE' else fields.get('comment')
def matches(rows,kind,fields):
    k='name' if kind=='TABLE' else 'comment'
    return [r for r in rows[kind] if r.get(k)==fields[k]]

def verify_projection(j,now):
    """Verify original objects and order, ignoring only exact journaled objects."""
    remaining={k:list(v) for k,v in now.items()}
    for a in j['objects']:
        k,f=a['kind'],a['fields'];found=matches(now,k,f)
        if not found:
            if a['state']=='VERIFIED':raise ReviewRequired('VERIFIED_OBJECT_MISSING')
            continue
        if len(found)!=1 or a['state']=='ABSENT' or not a.get('id') or identifier(found[0])!=a['id'] or not expected_row(found[0],f):raise ReviewRequired('OBJECT_OWNERSHIP_UNCERTAIN')
        remaining[k].remove(found[0])
    if remaining!=j['baseline']:raise ReviewRequired('BASELINE_DRIFT')

class Stage:
    def __init__(self,store,read,call,read_list,gate):
        self.store,self.read,self.call,self.read_list,self.gate=store,read,call,read_list,gate
    def run(self,bid,p,server,generation,prefixes,*,retain=False):
        old=self.store.load()
        if old and old['state']!='CLEAN':raise ReviewRequired('RECOVERY_REQUIRED')
        self.gate();base=self.read(KEYS)
        r,ss,_,_=preflight(base,p,server,bid,canonical(prefixes))
        if self.read_list(r['list']) or self.read_list(r['list']+'-b'):raise ReviewRequired('LIST_COLLISION')
        j={'schema':1,'state':'STAGING','binding':bid,'generation':generation,'list':r['list'],'baseline':base,'objects':[]}
        self.store.save(j)
        def record(event,details):
            if event=='ADD_INTENT':
                j['objects'].append({'kind':details['kind'],'fields':details['fields'],'before':details['before'],'state':'ADD_INTENT','id':None});self.store.save(j)
            elif event=='ADD_VERIFIED':
                a=j['objects'][-1];a['id']=identifier(details['row']);a['state']='VERIFIED';self.store.save(j)
        ex=Executor(self.read,self.call,self.read_list,record)
        successful=False
        try:
            ex.stage_initial(bid,p,server,prefixes)
            verify_projection(j,self.read(KEYS));self.gate()
            j['state']='STAGED';self.store.save(j)
            print('R49_DISABLED_RESOURCES_VERIFIED='+str(len(j['objects'])),flush=True)
            successful=True
        finally:
            if not retain or not successful:self.cleanup(bid,generation)
        if retain:return 'STAGED'
        return 'STAGED_AND_CLEAN'
    def cleanup(self,bid,generation):
        j=self.store.load()
        if not j or j['binding']!=bid or j['generation']!=generation:raise ReviewRequired('JOURNAL_BINDING_MISMATCH')
        self.gate()
        if self.read_list(j['list']) or self.read_list(j['list']+'-b'):raise ReviewRequired('UNEXPECTED_ADMISSION')
        if j['state']=='CLEAN':return 'CLEAN'
        verify_projection(j,self.read(KEYS))
        j['state']='CLEANUP';self.store.save(j)
        for a in reversed(j['objects']):
            k,f=a['kind'],a['fields'];found=matches(self.read((k,)),k,f)
            if found:
                if len(found)!=1 or not a.get('id') or a['state']=='ABSENT' or identifier(found[0])!=a['id'] or not expected_row(found[0],f):raise ReviewRequired('CLEANUP_OWNERSHIP')
                if k=='TABLE':
                    full=self.read(KEYS)
                    if any(f['name'] in str(v) for kk,rs in full.items() for row in rs if not(kk=='TABLE' and row.get('name')==f['name']) for v in row.values()):raise ReviewRequired('TABLE_DEPENDENCY')
                a['state']='REMOVE_INTENT';self.store.save(j)
                self.call([PATH[k]+'remove','=.id='+a['id']])
                if matches(self.read((k,)),k,f):raise ReviewRequired('REMOVE_UNVERIFIED')
            elif a['state']=='VERIFIED':raise ReviewRequired('VERIFIED_OBJECT_MISSING')
            a['state']='ABSENT';self.store.save(j)
        if self.read(KEYS)!=j['baseline'] or self.read_list(j['list']) or self.read_list(j['list']+'-b'):raise ReviewRequired('BASELINE_NOT_RESTORED')
        self.gate();j['state']='CLEAN';self.store.save(j)
        print('R49_PROJECTED_ROUTER_BASELINE_RESTORED=PASS',flush=True)
        return 'CLEAN'
