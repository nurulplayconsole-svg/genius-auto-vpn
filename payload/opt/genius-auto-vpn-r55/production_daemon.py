"""Run the authoritative-feed router synchronization indefinitely.
Privileged host gate and unprivileged bound router worker are separate."""
import os,sys,json,time,stat,subprocess,signal,fcntl,sqlite3,tempfile,hashlib
from pathlib import Path
from datetime import datetime,timezone
from durable_router_stage import Store
from reconcile import binding,canonical,ReviewRequired
from enrollment import address,public_key
from policy_snapshot import validate,utc
from production_host import Host,closed
import fast77 as portfast
import port_host81 as ports
from host_review_live import cmd,wait_idle,journal_idle
from gate import wan_from
import r56_report
STATE=Path('/var/lib/genius-auto-vpn-r55')
RUN=Path('/run/genius-r55')
TIMER='genius-r41-recovery.timer'
HERE=Path(__file__).resolve().parent
FEED=Path('/var/lib/genius-auto-vpn-r46/policy.json')
FLAG=STATE/'recovery-timer-paused'
STOP=False
def need(ok,msg):
    if not ok:raise ReviewRequired(msg)
def emit(x):print(x,flush=True)
def atomic(path,obj,mode=0o600):
    fd,n=tempfile.mkstemp(dir=path.parent,prefix='r55-')
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,'w') as f:json.dump(obj,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
        os.replace(n,path)
        fd=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(n):os.unlink(n)
def prepare_dirs():
    for p,mode in ((STATE,0o700),(RUN,0o755)):
        if not p.exists():
            p.mkdir(mode=mode);p.chmod(mode)
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==mode,'ROOT_STATE_DIR')
def lock():
    fd=os.open('/run/lock/genius-r43-pilot.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);return fd
def worker(mode):
    args=['systemd-run','--quiet','--wait','--pipe','--collect',
        '--property=User=geniusautovpn5','--property=Group=geniusautovpn5',
        '--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes',
        '--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18',
        '--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key',
        '--property=RuntimeMaxSec=780s','--setenv=PYTHONDONTWRITEBYTECODE=1',
        '/usr/bin/python3','-B',str(HERE/'production_worker.py'),mode]
    p=subprocess.run(args,text=True,capture_output=True,timeout=810)
    marker='INVENTORY_JSON=' if mode=='inventory' else 'SYNC_JSON='
    lines=[x for x in p.stdout.splitlines() if x.startswith(marker)]
    for x in p.stdout.splitlines():
        if x.startswith(('PEER_SYNC_PASS ','PEER_SYNC_REVIEW=','R55_WORKER_ERROR=','R8125_V7_PORT_REVIEW=')):emit(x)
    need(p.returncode==0 and len(lines)==1,'WORKER_FAILED_'+mode.upper())
    return json.loads(lines[0][len(marker):])
def eligible(rows):
    need(isinstance(rows,list) and len(rows)<=150,'INVENTORY_LIMIT')
    allowed={}
    for line in cmd('/usr/bin/wg','show','g-auto-v7','allowed-ips').splitlines():
        k,n=line.split();k=public_key(k);need(n.endswith('/32'),'WG_SCOPE')
        ip=address(n[:-3]);bid,_=binding({'ip':ip,'public_key':k});need(bid not in allowed,'WG_DUPLICATE');allowed[bid]=ip
    out=[];seen=set()
    for p in rows:
        need(set(p)=={'binding','ip','ready','paused','retire'} and type(p['ready']) is bool and type(p['paused']) is bool and type(p['retire']) is bool and (not p['retire'] or p['paused']) and allowed.get(p['binding'])==p['ip'] and p['binding'] not in seen,'HOST_WG_BINDING')
        seen.add(p['binding']);out.append(p)
    return out
def policy():
    need(FEED.is_file() and FEED.stat().st_size<=1024*1024,'POLICY_FILE')
    d=json.loads(FEED.read_text())
    need(d.get('source_semantics')=='union of all published eligible IPv4 entries; no app, PTR, ownership, age or timeline filtering','AUTHORITATIVE_COMPILER_REQUIRED')
    created=utc(d['created_utc']);now=datetime.now(timezone.utc)
    need(created<=now,'FUTURE_POLICY')
    # Failed fetch does not turn policy into empty; the old complete snapshot
    # remains authoritative until a new complete response arrives.
    targets=validate(d,created)
    return targets,int((now-created).total_seconds()),d['policy_sha256'],d
def pause():
    if not FLAG.exists():
        need(cmd('systemctl','is-active',TIMER).strip()=='active','RECOVERY_TIMER_NOT_ACTIVE')
        atomic(FLAG,{'restore':True})
    else:need(json.loads(FLAG.read_text())=={'restore':True},'TIMER_FLAG')
    cmd('systemctl','stop',TIMER);wait_idle();journal_idle()
def restore_timer():
    if FLAG.exists():
        need(json.loads(FLAG.read_text())=={'restore':True},'TIMER_FLAG')
        cmd('systemctl','start',TIMER);FLAG.unlink()
def stop(*_):
    global STOP
    STOP=True
    raise KeyboardInterrupt()
def tick(host):
    targets,age,revision,document=policy()
    need(wan_from(json.loads(cmd('/usr/sbin/ip','-j','-4','route','show','default')))=='__R81_WAN__','WAN_CHANGED')
    # Read all managed enrolled peers, not merely the old pilot binding.
    peers=eligible(worker('inventory'));ready=[p for p in peers if p['ready']];enabled=[p for p in ready if not p['paused']]
    # Both new admissions surfaces converge to the same authoritative union.
    # Host withdrawal is committed first; old established flows remain allowed.
    host.replace([p['ip'] for p in peers],[p['ip'] for p in enabled],targets)
    port_enabled=False;port_cycle_ports=None
    try:
        if ports.enabled():
            port_cycle_ports=ports.ensure(7,portfast)
            # A reallocated address must not inherit a former binding's lease.
            prev_path=RUN/'port-bindings.json'
            try:prev=json.loads(prev_path.read_text())
            except FileNotFoundError:prev={}
            ports.prune(7,portfast,{p['ip']:'g-auto-v7' for p in enabled if prev.get(p['ip'])==p['binding']})
            port_enabled=True
        elif ports.present(7,portfast.rows(7)):ports.close(7,portfast)
    except Exception as exc:
        emit('R8125_V7_HOST_REVIEW='+type(exc).__name__)
    d={'targets':list(targets),'peers':ready,'expires':time.time()+850,'revision':revision,'port_enabled':port_enabled}
    atomic(RUN/'plan.json',d,0o644)
    try:report=worker('sync') if ready else []
    finally:(RUN/'plan.json').unlink(missing_ok=True)
    need(isinstance(report,list) and len(report)<=len(ready),'SYNC_REPORT')
    need(len({r.get('binding') for r in report})==len(report) and all(r.get('binding') in {p['binding'] for p in ready} for r in report),'SYNC_REPORT_BINDING')
    expected={p['binding']:0 if p['paused'] else len(targets) for p in ready}
    passed={r['binding'] for r in report if r.get('ok') is True and r.get('admitted')==expected[r['binding']]}
    good=passed&{p['binding'] for p in enabled}
    # Paused peers are fenced from new host admissions but the management
    # tunnel and established flows remain armed for drain.
    if good!={p['binding'] for p in enabled}:
        host.replace([p['ip'] for p in peers],[p['ip'] for p in enabled if p['binding'] in good],targets)
    port_good={r['binding'] for r in report if r.get('port_ready') is True}&good
    if port_enabled:
        try:
            ports.replace(7,portfast,{p['ip']:'g-auto-v7' for p in enabled if p['binding'] in port_good},require_enabled=True)
            atomic(RUN/'port-bindings.json',{p['ip']:p['binding'] for p in enabled if p['binding'] in port_good})
        except Exception as exc:
            port_good=set();emit('R8125_V7_HOST_REVIEW='+type(exc).__name__)
    summary={'updated':int(time.time()),'prefixes':len(targets),'feed_age_seconds':age,'revision':revision,'enrolled_managed':len(peers),'ready':len(ready),'synced':len(good),'waiting':len(peers)-len(ready),'review':len(ready)-len(passed),'paused':sum(p['paused'] for p in peers),'retirement_requested':sum(p.get('retire',False) for p in peers),'draining':sum(max(0,r.get('draining',0)) for r in report if r.get('ok') is True),'unknown_drain':sum(r.get('draining')==-1 for r in report),'status':'REVIEW' if len(passed)!=len(ready) else ('WAITING' if not ready else ('SYNCED' if enabled else 'PAUSED'))}
    summary.update(port_configured_ports=ports.matched_config(port_cycle_ports),port_policy_enabled=port_enabled,port_synced=len(port_good),port_review=len(enabled)-len(port_good) if port_enabled else 0,port_review_reasons=sorted({r.get('port_review') for r in report if isinstance(r.get('port_review'),str)}))
    atomic(STATE/'status.json',summary)
    emit('R55_STATUS='+json.dumps(summary,separators=(',',':')))
    # Reporting errors never invalidate or interrupt an accepted routing tick.
    try:
        allowed={}
        for line in cmd('/usr/bin/wg','show','g-auto-v7','allowed-ips').splitlines():
            k,n=line.split();bid,_=binding({'ip':n[:-3],'public_key':k});allowed[k]=bid
        try:traffic=r56_report.transfer(cmd('/usr/bin/wg','show','g-auto-v7','transfer'),allowed)
        except Exception:traffic={}
        r56_report.publish(document,targets,summary,peers,report,good,traffic)
    except Exception as e:emit('R56_REPORT_REVIEW='+type(e).__name__)

def main():
    need(os.geteuid()==0,'ROOT_REQUIRED');os.umask(0o077);prepare_dirs()
    fd=lock()
    try:
        h=Host(Store(STATE/'host'))
        if sys.argv[1:]==['close']:
            (RUN/'plan.json').unlink(missing_ok=True)
            try:h.close()
            finally:restore_timer()
            return
        need(sys.argv[1:]==['run'],'MODE')
        # No previous pending R53 stage and no R41 recovery left behind.
        p=Path('/var/lib/genius-auto-vpn-r18/r53-stage/r49-stage.json')
        if p.exists():
            need(json.loads(p.read_text())['state']=='CLEAN','R53_RECOVERY_REQUIRED')
        else:
            q=Path('/etc/genius-r81/fresh-lineage')
            s=q.lstat()
            need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022
                 and q.read_text() in ('R81_FRESH_EMPTY\n','R81_RESTORED_VERIFIED\n'),'FRESH_LINEAGE_REQUIRED')
        pause()
        try:
            while not STOP:
                start=time.monotonic()
                try:tick(h)
                except KeyboardInterrupt:raise
                except Exception as e:
                    reason=str(e) if isinstance(e,ReviewRequired) else type(e).__name__
                    atomic(STATE/'status.json',{'updated':int(time.time()),'status':'REVIEW','reason':reason})
                    emit('R55_CYCLE_REVIEW='+reason)
                    try:r56_report.error({'updated':int(time.time()),'reason':reason,'status':'REVIEW'})
                    except Exception:pass
                time.sleep(max(1,60-(time.monotonic()-start)))
        finally:
            (RUN/'plan.json').unlink(missing_ok=True)
            try:h.close()
            finally:restore_timer()
    finally:os.close(fd)
if __name__=='__main__':
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    try:main()
    except KeyboardInterrupt:pass
    except Exception as e:
        emit('R55_ERROR='+(str(e) if isinstance(e,ReviewRequired) else type(e).__name__))
        raise SystemExit(1) from None
