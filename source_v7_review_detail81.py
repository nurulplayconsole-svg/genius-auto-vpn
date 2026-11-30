#!/usr/bin/env python3
"""Exact-base, reversible diagnostics for two V7 REVIEW peers.

Only changes error reporting of the already-running normal worker. No router
API access, no forced cycle, no routing/lease changes, no service restart.
"""
import argparse, hashlib, json, os, re, stat, subprocess, tempfile, time
from pathlib import Path

HERE=Path(__file__).resolve().parent
LIVE=Path('/opt/genius-auto-vpn-r55/production_worker.py')
DAEMON=LIVE.with_name('production_daemon.py')
BASE=HERE/'payload/opt/genius-auto-vpn-r55/production_worker.py'
BACK=Path('/root/GENIUS_R81_V7_REVIEW_DIAGNOSTIC')
EXPECTED='3af433e2c3b9635f2a9090b8c9566c0809e3c7ecf8f9817808aff169fc92f740'
DAEMON_EXPECTED='7a586183441990a85ad0b3a6ea505ae0cbd2cce227589888ca4507cbce9e5d85'
TARGETS=('10.253.246.6','10.253.246.8')
ERROR_TYPES={'ValueError','TimeoutError','BlockingIOError','ReviewRequired','ConnectionError','ConnectionResetError','OSError','PermissionError','KeyError','TypeError','RuntimeError','FileNotFoundError','OTHER'}
FRAME_FILES={'production_worker.py','production_router.py','failover_runtime81.py','failover_strict81.py','failover_production_plan81.py','failover_lease_guard81.py','fleet_transport.py','durable_router_stage.py','router_executor.py','stage_transport.py','ownership_read.py','onboard67.py','port_runtime81.py','port_plan_live81.py','reconcile.py','monitor.py','fleet_scheduler.py','r8125_router_intent.py','r8125_port_gate.py','r8125_port_policy.py'}
ANCHOR='    report,cursor=fleet_scheduler.run(d[\'peers\'],work,read_cursor());save_cursor(cursor)\n'
DETAIL_HELPER='''
def r81_review_detail(peer, exc=None, result=None):
    # Never include exception messages, source text, variables, binding
    # digests, remote replies, credentials or API command arguments.
    try:
        ip=peer.get('ip')
        if ip not in ('10.253.246.6','10.253.246.8'):return
        info={'ip':ip,'result':'ERROR' if exc is not None else 'RETURNED'}
        if exc is not None:
            name=type(exc).__name__
            info['error_type']=name if name in ('ValueError','TimeoutError','BlockingIOError','ReviewRequired','ConnectionError','ConnectionResetError','OSError','PermissionError','KeyError','TypeError','RuntimeError','FileNotFoundError') else 'OTHER'
            frames=[];tb=exc.__traceback__
            allowed={'production_worker.py','production_router.py','failover_runtime81.py','failover_strict81.py','failover_production_plan81.py','failover_lease_guard81.py','fleet_transport.py','durable_router_stage.py','router_executor.py','stage_transport.py','ownership_read.py','onboard67.py','port_runtime81.py','port_plan_live81.py','reconcile.py','monitor.py','fleet_scheduler.py','r8125_router_intent.py','r8125_port_gate.py','r8125_port_policy.py'}
            while tb is not None:
                co=tb.tb_frame.f_code;filename=os.path.basename(co.co_filename)
                if filename in allowed:
                    function=co.co_name
                    if function.isascii() and function.replace('_','').isalnum() and len(function)<=80:
                        frames.append({'file':filename,'line':tb.tb_lineno,'function':function})
                tb=tb.tb_next
            info['frames']=frames[-8:]
        else:
            info['port_ready']=result.get('port_ready') is True
        print('PEER_SYNC_REVIEW=R81_DETAIL '+json.dumps(info,sort_keys=True,separators=(',',':')),flush=True)
    except Exception:
        # Logging must never alter the worker's success, exception or decision.
        pass
'''
WRAPPER='''    def r81_traced_work(p,deadline):
        try:
            result=work(p,deadline)
        except Exception as exc:
            r81_review_detail(p,exc=exc)
            raise
        r81_review_detail(p,result=result)
        return result
    report,cursor=fleet_scheduler.run(d['peers'],r81_traced_work,read_cursor());save_cursor(cursor)
'''
def need(ok,reason):
    if not ok:raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def emit(k,v):print('R81_V7_REVIEW_DETAIL_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def patch(raw):
    need(sha(raw)==EXPECTED,'WORKER_BASE_HASH')
    s=raw.decode()
    need(s.count(ANCHOR)==1 and s.count('\ndef main():\n')==1,'WORKER_ANCHOR')
    s=s.replace('\ndef main():\n',DETAIL_HELPER+'\ndef main():\n',1).replace(ANCHOR,WRAPPER,1)
    compile(s,str(LIVE),'exec')
    return s.encode()
def read(p,limit=1024*1024):
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=limit,'UNSAFE_FILE')
        raw=f.read(limit+1);need(len(raw)<=limit,'FILE_LIMIT');return raw,st
def directory(p,private=False):
    st=p.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&(0o077 if private else 0o022),'UNSAFE_DIRECTORY')
def atomic(p,raw,mode,uid,gid):
    fd,n=tempfile.mkstemp(prefix='.r81-review-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),mode)
            f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(n,p)
        d=os.open(p.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
    finally:Path(n).unlink(missing_ok=True)
def install(restore=False):
    need(os.geteuid()==0,'ROOT_REQUIRED')
    directory(LIVE.parent)
    need(sha(read(DAEMON)[0])==DAEMON_EXPECTED,'DAEMON_BASE_HASH')
    original=BASE.read_bytes();new=patch(original);current,st=read(LIVE)
    need(current in (original,new),'LIVE_WORKER_DRIFT')
    backup=BACK/'production_worker.py'
    if not BACK.exists():
        need(not restore and current==original,'BACKUP_REQUIRED')
        BACK.mkdir(mode=0o700);atomic(backup,original,0o600,0,0)
    directory(BACK,private=True)
    need(read(backup)[0]==original,'BACKUP_DRIFT')
    target=original if restore else new
    if current!=target:
        need(read(LIVE)[0]==current,'LIVE_WORKER_CHANGED')
        atomic(LIVE,target,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
    need(read(LIVE)[0]==target,'WORKER_READBACK')
    emit('CODE',{'restored':restore,'sha256':sha(target),'backup':str(BACK),'changed':current!=target})
    print('DIAGNOSTIC_CODE_WRITES_ONLY; FORCED_CYCLES=0; ROUTER_WRITES_BY_DIAGNOSTIC=0; SERVICE_RESTARTS=0',flush=True)
PREFIX='PEER_SYNC_REVIEW=R81_DETAIL '
def parse_rows(raw):
    result={}
    for line in raw.splitlines():
        if not line.startswith(PREFIX):continue
        try:
            d=json.loads(line[len(PREFIX):])
            if d.get('ip') in TARGETS and d.get('result') in ('ERROR','RETURNED'):
                # Rebuild the allowlisted record rather than echo arbitrary
                # journal fields. No raw exceptions or arguments are output.
                row={'ip':d['ip'],'result':d['result']}
                if row['result']=='RETURNED':
                    row['port_ready']=d.get('port_ready') is True
                else:
                    kind=d.get('error_type')
                    row['error_type']=kind if isinstance(kind,str) and kind in ERROR_TYPES else 'OTHER'
                    frames=[]
                    if isinstance(d.get('frames'),list):
                        for f in d['frames'][-8:]:
                            if not isinstance(f,dict):continue
                            name,num,func=f.get('file'),f.get('line'),f.get('function')
                            if isinstance(name,str) and name in FRAME_FILES and type(num) is int and 0<num<100000 and isinstance(func,str) and re.fullmatch('[A-Za-z0-9_]{1,80}',func):
                                frames.append({'file':name,'line':num,'function':func})
                    row['frames']=frames
                result[row['ip']]=row
        except (ValueError,AttributeError):continue
    return result
def observe(wait):
    start=int(time.time());end=time.monotonic()+wait;seen={}
    while True:
        p=subprocess.run(['journalctl','-u','genius-auto-vpn-r55.service','--since','@'+str(start),'-n','2000','--no-pager','-o','cat'],capture_output=True,text=True,timeout=20)
        need(p.returncode==0,'JOURNAL_READ')
        rows=parse_rows(p.stdout)
        for ip,d in rows.items():
            if d!=seen.get(ip):emit('PEER',d);seen[ip]=d
        if set(seen)==set(TARGETS):break
        if time.monotonic()>=end:break
        time.sleep(min(10,max(0,end-time.monotonic())))
    emit('OBSERVED',{'peers':sorted(seen),'pending':sorted(set(TARGETS)-set(seen))})
    print('RESULT=R81_V7_REVIEW_DETAIL_OBSERVED' if set(seen)==set(TARGETS) else 'RESULT=R81_V7_REVIEW_DETAIL_WAITING_FOR_NATURAL_CYCLE',flush=True)
def main():
    p=argparse.ArgumentParser()
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--apply',action='store_true');mode.add_argument('--restore',action='store_true');mode.add_argument('--observe',action='store_true')
    p.add_argument('--wait',type=int,default=600);a=p.parse_args()
    need(0<=a.wait<=900,'WAIT_BOUND')
    if a.restore:install(restore=True);return
    if a.apply:install()
    else:need(os.geteuid()==0 and read(LIVE)[0]==patch(BASE.read_bytes()),'DIAGNOSTIC_NOT_INSTALLED')
    observe(a.wait)
if __name__=='__main__':
    try:main()
    except Exception as exc:
        msg=str(exc)
        emit('REVIEW',msg if isinstance(exc,ValueError) and re.fullmatch('[A-Z0-9_]{1,100}',msg) else type(exc).__name__)
        raise SystemExit(1) from None
