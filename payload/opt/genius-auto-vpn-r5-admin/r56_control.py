"""Bound, atomic pause/resume preference. Only fixed booleans, no arbitrary command."""
import hashlib,json,os,re,stat,tempfile,time
from pathlib import Path
from enrollment import address,public_key
CONTROL=Path('/var/lib/genius-auto-vpn-r18/r56-control.json')
FLEET=Path('/var/lib/genius-auto-vpn-r18/r55-fleet')
BID=re.compile(r'[0-9a-f]{64}\Z')

def binding(row):
    return hashlib.sha256((address(row['ip'])+'\n'+public_key(row['public_key'])).encode()).hexdigest()

def load(path=None):
    path=CONTROL if path is None else path
    try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:return {}
    with os.fdopen(fd) as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_size>32768:raise ValueError('Control file unsafe')
        d=json.load(f)
    if not isinstance(d,dict) or len(d)>253 or any(not isinstance(k,str) or not BID.fullmatch(k) or (type(v) is not bool and v!='retire') for k,v in d.items()):raise ValueError('Control data invalid')
    return d

def update(bid,paused,path=None):
    path=CONTROL if path is None else path
    if not BID.fullmatch(bid) or (type(paused) is not bool and paused!='retire'):raise ValueError('Invalid control')
    d=load(path)
    if d.get(bid)=='retire' and paused!='retire':raise ValueError('Retirement is irreversible after request; review required')
    d[bid]=paused
    if len(d)>253:raise ValueError('Control capacity')
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.r56-control-')
    try:
        with os.fdopen(fd,'w') as f:json.dump(d,f,sort_keys=True);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def protect_credentials(row):
    # An OWNED journal binds the API credential generation. Do not permit old
    # actions to strand the production routing controller or discard credentials.
    p=FLEET/binding(row)
    if os.path.lexists(p):raise ValueError('Active routing ownership; credential change requires controlled teardown')

def change(store,session,d):
    import monitor_runtime as rt
    with store.db() as c:
        if not c.execute('SELECT 1 FROM admins WHERE name=?',(session[0],)).fetchone():raise PermissionError('Administrator required')
    if d['action'] not in ('pause','resume','retire','finalize') or d['confirm']!='yes' or not BID.fullmatch(d['binding']):raise ValueError('Invalid control')
    with rt.lock():
        snap=rt.snapshot()
        rows=[r for r in snap['rows'] if binding(r)==d['binding']]
        if len(rows)!=1:raise ValueError('Binding changed')
        row=rows[0]
        with rt.vault().db() as c:
            hits=c.execute('SELECT ip,peer,version FROM managed WHERE name=?',(row['name'],)).fetchall()
        if len(hits)!=1 or hits[0]['ip']!=row['ip'] or hits[0]['peer']!=row['public_key'] or not hits[0]['version'].startswith('7.'):raise ValueError('Managed router required')
        action=d['action'];bid=d['binding']
        if action=='finalize':
            if load().get(bid)!='retire':raise ValueError('Retirement request required')
            # Root broker independently requires a fresh root-owned RETIRE_READY
            # report and exact binding. No arbitrary command or peer-wide action.
            import broker_client
            if broker_client.call({'op':'retire','name':row['name'],'ip':row['ip'],'public_key':row['public_key'],'binding':bid})!={'retired':True}:raise ValueError('Retirement unconfirmed')
            with rt.vault().db() as c:c.execute('DELETE FROM managed WHERE name=? AND ip=? AND peer=?',(row['name'],row['ip'],row['public_key']))
            with store.db() as c:
                if c.execute("SELECT 1 FROM sqlite_master WHERE name='enrollment_drafts' AND type='table'").fetchone():c.execute('DELETE FROM enrollment_drafts WHERE name=?',(row['name'],))
                if c.execute("SELECT 1 FROM sqlite_master WHERE name='lifecycle_meta' AND type='table'").fetchone():c.execute('DELETE FROM lifecycle_meta WHERE peer=? AND bound_name=? AND ip=?',(row['public_key'],row['name'],row['ip']))
        else:update(bid,'retire' if action=='retire' else action=='pause')
        with store.db() as c:c.execute('INSERT INTO audit VALUES(?,?,?,?)',(int(time.time()),session[0],'routing_'+d['action'],row['name']))
