"""Bounded root-only real nft acceptance of the *unarmed* host gate path."""
import json,os,stat,subprocess,sys,time,signal,sqlite3,pwd
from pathlib import Path
from gate_attest import inspect_gate
from gate import wan_from
from enrollment import status,public_key,address
from reconcile import binding,ReviewRequired
from durable_router_stage import Store
from host_owned import HostReview
from policy_snapshot import load_targets

STATE='/var/lib/genius-auto-vpn-r52-host'
TIMER_FLAG=Path(STATE)/'timer-owned'
OLD=Path('/var/lib/genius-auto-vpn-r18/r49-stage/r49-stage.json')
TIMER='genius-r41-recovery.timer';SERVICE='genius-r41-recovery.service'
NFT='/usr/sbin/nft'
def cmd(*args):return subprocess.check_output(args,timeout=15,text=True)
def nft_rows(*args,stateless=False):
    return json.loads(cmd(NFT,'-j',*(['-s'] if stateless else []),'list',*args))['nftables']
def apply(text):
    for args in (['-c','-f','-'],['-f','-']):
        subprocess.run([NFT,*args],input=text,text=True,check=True,timeout=15,capture_output=True)
def closed():
    if inspect_gate()!=Path('/opt/genius-auto-vpn-r41/gate.sha256').read_text().strip():raise ReviewRequired('GATE_FINGERPRINT')
    return True
def controller(store):
    return HostReview(store,
        lambda:nft_rows('table','inet','genius_auto_vpn_r8',stateless=True),
        lambda name:nft_rows('set','inet','genius_auto_vpn_r8',name),
        lambda:cmd(NFT,'-s','list','chain','inet','genius_auto_vpn_r8','forward'),apply,closed)
def identity_from_stage():
    fd=os.open(OLD,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd) as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=pwd.getpwnam('geniusautovpn5').pw_uid or s.st_mode&0o077 or s.st_size>16*1024*1024:raise ReviewRequired('STAGE_JOURNAL_FILE')
        j=json.load(f)
    if j.get('state')!='CLEAN':raise ReviewRequired('R50_CLEANUP_REQUIRED')
    allowed=cmd('/usr/bin/wg','show','g-auto-v7','allowed-ips')
    handshakes=cmd('/usr/bin/wg','show','g-auto-v7','latest-handshakes')
    found=[]
    for line in allowed.splitlines():
        k,n=line.split()
        k=public_key(k)
        if not n.endswith('/32'):raise ReviewRequired('WG_SCOPE')
        ip=address(n[:-3]);row={'ip':ip,'public_key':k}
        bid,_=binding(row)
        if bid==j['binding'] and status(row,allowed,handshakes)=='Recent handshake':found.append((bid,ip))
    if len(found)!=1:raise ReviewRequired('STAGE_PEER_NOT_READY')
    return found[0]
def journal_idle():
    with sqlite3.connect('file:/var/lib/genius-auto-vpn-r41/staging.sqlite3?mode=ro',uri=True) as c:
        if c.execute("SELECT count(*) FROM tx WHERE state!='CLEAN'").fetchone()!=(0,):raise ReviewRequired('R41_PENDING')
def wait_idle(timeout=60,clock=time.monotonic,sleep=time.sleep):
    # Stop only the TIMER first, not the currently running recovery service.
    # A queued/starting oneshot may briefly transition through inactive; require
    # two consecutive idle observations after the timer is stopped.
    end=clock()+timeout;stable=0
    while True:
        if cmd('systemctl','show','-p','ActiveState','--value',TIMER).strip()!='inactive':raise ReviewRequired('R41_TIMER_NOT_STOPPED')
        state=cmd('systemctl','show','-p','ActiveState','--value',SERVICE).strip()
        if state in ('inactive','failed'):
            stable+=1
            if stable>=2:
                journal_idle()
                return
        elif state in ('active','activating','deactivating','reloading'):
            stable=0
        else:raise ReviewRequired('R41_RECOVERY_STATE_UNKNOWN')
        if clock()>=end:raise ReviewRequired('R41_RECOVERY_BUSY_TIMEOUT')
        sleep(min(1,max(0,end-clock())))
def pause_timer():
    fd=os.open(TIMER_FLAG,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        f.write('R52_TIMER_RESTART_REQUIRED\n');f.flush();os.fsync(f.fileno())
    d=os.open(STATE,os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
    cmd('systemctl','stop',TIMER)
    wait_idle()
    print('R41_RECOVERY_QUIESCENT=PASS',flush=True)
def restore_timer():
    if TIMER_FLAG.exists():
        if TIMER_FLAG.is_symlink() or TIMER_FLAG.read_text()!='R52_TIMER_RESTART_REQUIRED\n':raise ReviewRequired('TIMER_MARKER_DRIFT')
        cmd('systemctl','start',TIMER)
        if cmd('systemctl','is-active',TIMER).strip()!='active':raise ReviewRequired('TIMER_RESTORE')
        TIMER_FLAG.unlink()
def main():
    if os.geteuid()!=0:raise ReviewRequired('ROOT_REQUIRED')
    os.umask(0o077)
    if len(sys.argv)!=2 or sys.argv[1] not in ('review','close'):raise ReviewRequired('MODE')
    st=Store(STATE)
    with st.lock():
        h=controller(st)
        if sys.argv[1]=='close':
            # StopPost or explicit recovery: known objects only, never arm.
            try:h.close()
            finally:
                restore_timer()
            return
        closed()
        if cmd('systemctl','is-active',TIMER).strip()!='active':raise ReviewRequired('R41_TIMER_NOT_ACTIVE')
        # A recovery worker may currently be running. Its timer is paused
        # only after validating inputs; wait for natural completion below.
        if wan_from(json.loads(cmd('/usr/sbin/ip','-j','-4','route','show','default')))!='__R81_WAN__':raise ReviewRequired('WAN_CHANGED')
        bid,ip=identity_from_stage();targets=load_targets(Path(__file__).with_name('policy.json'))
        if not targets:raise ReviewRequired('EMPTY_TARGETS')
        prior=st.load()
        if TIMER_FLAG.exists() or prior and prior.get('state')!='CLEAN':raise ReviewRequired('HOST_RECOVERY_REQUIRED')
        # Timer is restarted in finally even if a kernel or parser check fails.
        try:
            pause_timer()
            # Repeat all critical read-only gates after the worker has finished.
            closed()
            if identity_from_stage()!=(bid,ip):raise ReviewRequired('STAGE_PEER_CHANGED')
            targets=load_targets(Path(__file__).with_name('policy.json'))
            if not targets:raise ReviewRequired('EMPTY_TARGETS')
            j=h.create(bid,ip)
            print('R52_REAL_HOST_OBJECTS_VERIFIED_UNARMED=PASS',flush=True)
            h.replace(j,targets,60)
            print('R52_TIMED_PREFIX_READBACK=PASS COUNT='+str(len(targets)),flush=True)
            h.replace(j,(),60)
            print('R52_ATOMIC_EMPTY_REPLACEMENT=PASS',flush=True)
        finally:
            try:h.close()
            finally:restore_timer()
        closed()
        print('RESULT=R52_HOST_GATE_BASELINE_RESTORED',flush=True)
if __name__=='__main__':
    def interrupted(*_):raise ReviewRequired('INTERRUPTED')
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    try:main()
    except Exception as e:
        print('R52_HOST_REVIEW_REQUIRED='+ (str(e) if isinstance(e,ReviewRequired) else type(e).__name__),flush=True)
        raise SystemExit(1) from None
