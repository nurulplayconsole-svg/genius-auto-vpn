"""R18 one-router, read-only monitoring. No customer traffic or configuration writes."""
import os, stat, fcntl, time
from pathlib import Path
from contextlib import contextmanager
import management, broker_client, router_api
import r56_control
STATE=Path('/var/lib/genius-auto-vpn-r18')

def enabled():return os.environ.get('GENIUS_R18_ENABLED')=='1'

def vault():
    key=Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key'
    return management.Vault(STATE/'managed.sqlite3',key.read_bytes())

@contextmanager
def lock():
    s=STATE.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:raise ValueError('Private monitor state required')
    fd=os.open(STATE/'monitor.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:raise ValueError('Private lock required')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)

def snapshot():
    s=broker_client.call({'op':'status'})
    if len(s['rows'])>150:raise ValueError('Rollout limit')
    return s

def save(d):
    if not enabled() or d.get('confirm')!='yes':raise PermissionError('Explicit confirmation required')
    with lock():
        v=vault();s=snapshot();r56_control.protect_credentials(management.find(s,d['name']));return v.save(s,d['name'],d['username'],d['password'],d.get('port','8728'),confirmed=True,check=router_api.probe)

def forget(d):
    if not enabled() or d.get('confirm')!='yes':raise PermissionError('Explicit confirmation required')
    with lock():
        r56_control.protect_credentials(management.find(snapshot(),d['name']))
        if not vault().forget(d['name'],confirmed=True):raise ValueError('Unknown managed router')

def summaries():
    return vault().summaries()

def tick():
    if not enabled():raise ValueError('Monitoring not enabled')
    with lock():
        v=vault();snap=snapshot()
        # A root broker tombstone is the only proof for automatic vault cleanup.
        with v.db() as c:
            for row in snap.get('retired',[]):
                if row['state']=='REVOKED':c.execute('DELETE FROM managed WHERE name=? AND ip=? AND peer=?',(row['name'],row['ip'],row['public_key']))
        rows=v.summaries()
        if len(rows)>150:raise ValueError('Rollout limit')
        if not rows:return 'NO_MANAGED_ROUTER'
        if all(r['state'] in ('API unavailable','Credential unavailable') and time.time()-r['checked']<300 for r in rows):return 'BACKOFF'
    # Vault.poll generation check prevents concurrent credential overwrite.
    v.poll(snap,check=router_api.probe,workers=16,backoff=True)
    return 'POLL_COMPLETE'

if __name__=='__main__':
    os.umask(0o077)
    try:print('MONITOR='+tick())
    except BlockingIOError:print('MONITOR=BUSY_SKIP')
    except Exception:raise SystemExit('MONITOR=FAILED_REVIEW_REQUIRED')
