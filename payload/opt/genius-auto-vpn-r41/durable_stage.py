"""Durable disabled-only RouterOS staging adapter; no activation or peer/FastTrack edits.
Caller supplies authenticated, ownership-checked router transport and verified empty host gate.
No automatic resume of forward writes: any interrupted transaction is cleanup-only.
"""
import os, sqlite3, json, re, fcntl, stat, time
from contextlib import contextmanager
from stage import specs, KEY, candidate, owned, ProbeError

class DurableStage:
    def __init__(self, directory):
        self.directory=os.path.abspath(directory)
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        st=os.lstat(self.directory)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode & 0o077:
            raise ProbeError('STATE_DIRECTORY_UNSAFE')
        self.path=os.path.join(self.directory,'staging.sqlite3')
        self.lockpath=os.path.join(self.directory,'staging.lock')
    @contextmanager
    def session(self):
        fd=os.open(self.lockpath,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            for p in (self.path,self.path+'-wal',self.path+'-shm'):
                if os.path.lexists(p):
                    st=os.lstat(p)
                    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ProbeError('STATE_FILE_UNSAFE')
            fd2=os.open(self.path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600);os.close(fd2)
            db=sqlite3.connect(self.path,timeout=5)
            try:
                db.execute('PRAGMA synchronous=FULL');db.execute('PRAGMA journal_mode=DELETE')
                db.executescript('''CREATE TABLE IF NOT EXISTS tx(token TEXT PRIMARY KEY,binding TEXT NOT NULL,baseline TEXT NOT NULL,state TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS objects(token TEXT NOT NULL,kind TEXT NOT NULL,object_id TEXT,state TEXT NOT NULL,PRIMARY KEY(token,kind));
                CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,token TEXT,event TEXT,at INTEGER);''')
                yield db
            finally:db.close()
        finally:os.close(fd)
    @staticmethod
    def _event(db,n,event):db.execute('INSERT INTO events(token,event,at) VALUES(?,?,?)',(n,event,int(time.time())))
    @staticmethod
    def _binding(binding):
        # Stable opaque digest of authenticated router identity + peer + credential generation.
        if not isinstance(binding,str) or not re.fullmatch('[a-f0-9]{64}',binding):raise ProbeError('INVALID_BINDING')
        return binding
    @staticmethod
    def _scan(db,n,base,now):
        ss=specs(n); found={}
        if set(now)!=set(base):raise ProbeError('PROJECTION_CHANGED')
        for s in ss:
            rows=[r for r in now[KEY[s.kind]] if candidate(r,s)]
            rec=db.execute('SELECT object_id,state FROM objects WHERE token=? AND kind=?',(n,s.kind)).fetchone()
            if len(rows)>1 or (rows and (not rec or rec[1]=='ABSENT' or not owned(rows[0],s) or (rec[0] is not None and rec[0]!=rows[0]['.id']))):raise ProbeError('OWNERSHIP_UNCERTAIN_'+s.kind)
            if rows:found[s.kind]=rows[0]
        for k,rs in now.items():
            ours=[found[s.kind] for s in ss if s.kind in found and KEY[s.kind]==k]
            if [r for r in rs if r not in ours]!=base[k]:raise ProbeError('PROJECTED_DRIFT_'+k)
        return found
    def start(self,n,binding,read,call,assert_closed):
        ss=specs(n);binding=self._binding(binding)
        with self.session() as db:
            if db.execute("SELECT 1 FROM tx WHERE state!='CLEAN' LIMIT 1").fetchone():raise ProbeError('RECOVERY_REQUIRED')
            assert_closed();base=read()
            if any(n in str(v) for rows in base.values() for r in rows for v in r.values()):raise ProbeError('NAME_COLLISION')
            with db:
                db.execute('INSERT INTO tx VALUES(?,?,?,?)',(n,binding,json.dumps(base,sort_keys=True),'STAGING'));self._event(db,n,'PREPARED')
            try:
                required=set()
                for s in ss:
                    assert_closed(); found=self._scan(db,n,base,read())
                    if not required.issubset(found):raise ProbeError('VERIFIED_OBJECT_MISSING')
                    with db:
                        db.execute('INSERT INTO objects VALUES(?,?,NULL,?)',(n,s.kind,'ADD_INTENT'));self._event(db,n,'ADD_INTENT_'+s.kind)
                    fields={k:('yes' if v=='true' else 'no' if v=='false' else v) for k,v in s.fields.items()}
                    call([s.path+'add']+['='+k+'='+v for k,v in fields.items()])
                    f=self._scan(db,n,base,read())
                    if not (required | {s.kind}).issubset(f):raise ProbeError('ADD_UNVERIFIED_'+s.kind)
                    required.add(s.kind)
                    with db:
                        db.execute('UPDATE objects SET object_id=?,state=? WHERE token=? AND kind=?',(f[s.kind]['.id'],'VERIFIED',n,s.kind));self._event(db,n,'VERIFIED_'+s.kind)
                with db:db.execute("UPDATE tx SET state='STAGED' WHERE token=?",(n,));self._event(db,n,'ALL_DISABLED_VERIFIED')
            except Exception:
                with db:db.execute("UPDATE tx SET state='RECOVERY' WHERE token=?",(n,));self._event(db,n,'RECOVERY_REQUIRED')
                raise
            return 'STAGED_DISABLED'
    def cleanup(self,n,binding,read,call,assert_closed,verify_management=None):
        ss=specs(n);binding=self._binding(binding)
        with self.session() as db:
            row=db.execute('SELECT binding,baseline,state FROM tx WHERE token=?',(n,)).fetchone()
            if not row or row[0]!=binding:raise ProbeError('BINDING_MISMATCH')
            base=json.loads(row[1]);assert_closed();self._scan(db,n,base,read())
            if row[2]=='CLEAN':return 'CLEAN'
            with db:db.execute("UPDATE tx SET state='RECOVERY' WHERE token=?",(n,));self._event(db,n,'CLEANUP_STARTED')
            for s in reversed(ss):
                assert_closed();now=read();f=self._scan(db,n,base,now)
                rec=db.execute('SELECT state FROM objects WHERE token=? AND kind=?',(n,s.kind)).fetchone()
                if not rec:continue
                if s.kind in f:
                    if s.kind=='TABLE' and any(n in str(v) for k,rows in now.items() for r in rows if not(k=='TABLE' and candidate(r,s)) for v in r.values()):raise ProbeError('TABLE_DEPENDENCY_REVIEW')
                    oid=f[s.kind]['.id']
                    with db:db.execute('UPDATE objects SET state=?,object_id=? WHERE token=? AND kind=?',('REMOVE_INTENT',oid,n,s.kind));self._event(db,n,'REMOVE_INTENT_'+s.kind)
                    call([s.path+'remove','=.id='+oid])
                if s.kind in self._scan(db,n,base,read()):raise ProbeError('REMOVE_UNVERIFIED_'+s.kind)
                with db:db.execute("UPDATE objects SET state='ABSENT' WHERE token=? AND kind=?",(n,s.kind));self._event(db,n,'ABSENT_'+s.kind)
            assert_closed()
            if read()!=base:raise ProbeError('PROJECTED_BASELINE_NOT_RESTORED')
            if verify_management is not None:verify_management()
            with db:db.execute("UPDATE tx SET state='CLEAN' WHERE token=?",(n,));self._event(db,n,'BASELINE_RESTORED')
            return 'CLEAN'
    def status(self,n):
        with self.session() as db:
            row=db.execute('SELECT state FROM tx WHERE token=?',(n,)).fetchone()
            if not row:raise ProbeError('UNKNOWN_TRANSACTION')
            return {'state':row[0],'objects':dict(db.execute('SELECT kind,state FROM objects WHERE token=?',(n,))),'activation':False}
