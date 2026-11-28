"""Fixed inventory and bounded parallel reconciliation; existing monitor UID."""
import os,sys,time,json,stat,tempfile
from pathlib import Path
from fleet_transport import libraries,prepare_saved,bound_saved
from reconcile import binding,inventory,canonical,ReviewRequired
from production_router import Router,permit
from durable_router_stage import Store
from r56_control import load as controls
import fleet_scheduler
PLAN=Path('/run/genius-r55/plan.json')
STATE=Path('/var/lib/genius-auto-vpn-r18/r55-fleet')

def snapshot(d=None):
    _,rt=libraries()
    with rt.lock():
        snap=rt.snapshot();v=rt.vault()
        retired=[p for p in snap.get('retired',[]) if p['state']=='REVOKED']
        with v.db() as c:
            # Cleanup only exact broker-attested tombstones, not unknown rows.
            for p in retired:c.execute('DELETE FROM managed WHERE name=? AND ip=? AND peer=?',(p['name'],p['ip'],p['public_key']))
            managed=[dict(r) for r in c.execute('SELECT * FROM managed LIMIT 151')]
        rows=inventory(snap,managed,time.time());by_name={r['name'].casefold():r for r in managed};by_bid={binding(r)[0]:r for r in snap['rows']}
        out=[];saved={};paused=controls()
        for r in rows:
            p=by_bid[r['binding']];m=by_name.get(r['name'].casefold())
            if not (m and m['peer']==p['public_key'] and m['ip']==r['ip'] and m['version'].startswith('7.')):continue
            intent=paused.get(r['binding'],False)
            q={'binding':r['binding'],'ip':r['ip'],'ready':r['status']=='CANDIDATE','paused':bool(intent),'retire':intent=='retire'}
            out.append(q)
            if d is not None and q in d['peers'] and q['ready']:
                try:
                    # Mark the binding as protected BEFORE releasing the
                    # monitor lock; panel credential changes then fail closed.
                    store=Store(STATE/q['binding'])
                    saved[q['binding']]=(store,prepare_saved(snap,managed,v,q))
                except Exception:pass
        return out,saved

def plan():
    st=PLAN.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_size>1024*1024:raise ReviewRequired('ROOT_PLAN')
    with PLAN.open() as f:d=json.load(f)
    if time.time()>d['expires']:raise ReviewRequired('ROOT_PLAN_EXPIRED')
    if not isinstance(d['peers'],list):raise ReviewRequired('ROOT_PLAN')
    return d

def read_cursor():
    p=STATE/'r57-cursor'
    try:
        with p.open() as f:return f.read(65).strip()
    except FileNotFoundError:return ''
def save_cursor(cursor):
    fd,n=tempfile.mkstemp(prefix='.cursor-',dir=STATE)
    try:
        with os.fdopen(fd,'w') as f:f.write(cursor);f.flush();os.fsync(f.fileno())
        os.replace(n,STATE/'r57-cursor')
    finally:
        if os.path.exists(n):os.unlink(n)

def main():
    os.umask(0o077)
    if sys.argv[1:]==['inventory']:
        print('INVENTORY_JSON='+json.dumps(snapshot()[0],separators=(',',':')),flush=True);return
    if sys.argv[1:]!=['sync']:raise ReviewRequired('MODE')
    d=plan();target=canonical(d['targets'])
    STATE.mkdir(mode=0o700,exist_ok=True)
    live,saved=snapshot(d)
    def work(p,deadline):
        bid=p['binding']
        if p not in live or bid not in saved:raise ReviewRequired('PEER_CHANGED_OR_NOT_READY')
        store,creds=saved[bid]
        def guard_plan():
            if plan()!=d:raise ReviewRequired('ROOT_PLAN_CHANGED')
            intent=controls().get(bid,False)
            if (bool(intent),intent=='retire')!=(p['paused'],p['retire']):raise ReviewRequired('CONTROL_CHANGED')
        def guard():
            guard_plan()
            if time.monotonic()>=deadline:raise ReviewRequired('BUDGET_YIELD')
        with store.lock():
            guard()
            with bound_saved(bid,creds,lambda w,g:permit(store,w,g,guard_plan)) as (row,server,read,call,lists,connections,gen):
                if row['ip']!=p['ip']:raise ReviewRequired('PEER_IP_CHANGED')
                router=Router(store,bid,row['ip'],gen,read,call,lists,connections,guard)
                rr=router.retire(row,server) if p['retire'] else router.sync(row,server,() if p['paused'] else target,port_enabled=d.get('port_enabled') is True and not p['paused'])
        return {'binding':bid,'ok':True,**rr}
    report,cursor=fleet_scheduler.run(d['peers'],work,read_cursor());save_cursor(cursor)
    for r in report:
        if r['ok']:print('PEER_SYNC_PASS ROUTES=%d ADMITTED=%d DRAINING=%d'%(r['routes'],r['admitted'],r['draining']),flush=True)
        else:print('PEER_SYNC_REVIEW='+r['reason'],flush=True)
        if r.get('port_ready') is False:print('R8125_V7_PORT_REVIEW='+str(r.get('port_review','UNKNOWN')),flush=True)
    print('SYNC_JSON='+json.dumps(report,separators=(',',':')),flush=True)

if __name__=='__main__':
    try:main()
    except Exception as e:
        print('R55_WORKER_ERROR='+(str(e) if isinstance(e,ReviewRequired) else type(e).__name__),flush=True)
        raise SystemExit(1) from None
