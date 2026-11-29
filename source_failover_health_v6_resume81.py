#!/usr/bin/env python3
"""Resume the journaled v6 health test after RENEWED=4.

No pilot installation. Earlier v7 and v6 first-up/renewal evidence is not
repeated. Short independent identity-checked API sessions avoid keeping
a stale RouterOS v6 connection open through the expiry wait.
"""
import contextlib,os,sys,time
import source_failover_cleanup_exact81 as x
from source_failover_health_v6_81 import V6Pilot,disabled
from source_failover_health_accept81 import emit,need
from source_failover_counter81 import exact
from source_failover_probe81 import route_ok,valid_peer
from source_failover_lease81 import marked_ping
from source_manual_audit81 import code
PREVIOUS_COUNT=4
def reconnect(job,attempts=3):
    for i in range(attempts):
        try:return x.run_v6(job)
        except (TimeoutError,ConnectionError,OSError) as e:
            emit('V6_RECONNECT',{'attempt':i+1,'reason':code(e)})
            if i+1==attempts:raise
            time.sleep(.8)
def pilot(v,peer,identity,journal,reader,writer):
    need(v==6 and peer==x.TARGETS[6][1],'TARGET')
    p=V6Pilot(v,peer,identity,journal,reader,writer,contextlib.nullcontext,lambda _:None)
    need(p.tag==x.TARGETS[6][2] and journal.load()==p.intent,'PRIOR_PILOT_JOURNAL')
    return p
def attest(p):
    sched=p.get('sched')
    need(sched and sched.get('comment')==p.scheduler_spec['comment'] and disabled(sched) is False,'SCHEDULER_NOT_ACTIVE')
    script=p.scheduler_row('.id,name,on-event')
    need(script and script['.id']==sched['.id'] and x.script_equal(script.get('on-event'),p.scheduler_spec['on-event']),'SCHEDULER_SCRIPT_DRIFT')
    need(exact(p.get('rx') or {},p.rx),'RECEIVER_DRIFT')
    p.no_reference()
def expiry_job(*args):
    p=pilot(*args);attest(p)
    state=p.state()
    need(state['count']==PREVIOUS_COUNT,'PREVIOUS_COUNTER_MISMATCH')
    return state
def recovery_ping_job(*args):
    p=pilot(*args);attest(p)
    before=p.state()
    need(not before['healthy'] and before['missed']==3 and before['count']>=PREVIOUS_COUNT,'NOT_EXPIRED')
    import fleet as f
    dev=f.live_links(f.load()).get(p.peer)
    need(dev and route_ok(6,p.peer,dev),'PROBE_ROUTE_DRIFT')
    source=valid_peer(6,p.peer,dev)
    need(marked_ping(p.peer,dev,source,56)==2,'TUNNEL_CONTINUITY')
    need(route_ok(6,p.peer,dev),'PROBE_ROUTE_DRIFT')
    need(marked_ping(p.peer,dev,source,112)==2,'RECOVERY_PROBE')
    # No subsequent API command in this session: a timeout must not result
    # in a blind repeat of the same mutating marker request.
    return before['count']
def state_job(*args):
    p=pilot(*args)
    return p.state()
def prove_resume():
    # Previous log already records first-up count=2 and renewal count=4.
    # Wait with no API session held; no health packets sent in this period.
    time.sleep(10)
    expired=reconnect(expiry_job)
    need(not expired['healthy'] and expired['missed']==3,'EXPIRY_NOT_OBSERVED')
    emit('V6_RESUMED_EXPIRY',expired)
    before=reconnect(recovery_ping_job)
    emit('V6_RECOVERY_MARKER',{'previous_count':before,'tunnel_continuity':'PASS'})
    # Separate sessions for each poll; no writes except the marked ping.
    # A delayed API reply may miss the live window: report REVIEW instead
    # of assuming a later counter value is proof of recovery.
    end=time.monotonic()+16
    while True:
        s=reconnect(state_job,attempts=2)
        if s['healthy'] and s['count']>before:
            emit('V6_RESUMED_RECOVERED',s)
            return {'expiry':'PASS','recovery':'PASS','tunnel_continuity':'PASS','initial_up_and_renewal':'PREVIOUS_LIVE_PASS'}
        if time.monotonic()>=end:raise ValueError('RECOVERY_NOT_OBSERVED')
        time.sleep(.7)
def main():
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    print('R81_V7_HEALTH=NOT_REPEATED_PREVIOUS_LIVE_PASS_REQUIRED')
    print('R81_V6_INSTALL_FIRST_UP_RENEWAL=NOT_REPEATED_PREVIOUS_LIVE_PASS_REQUIRED',flush=True)
    report={'router':x.TARGETS[6][0],'version':6}
    try:
        report.update(prove_resume());report['result']='PASS'
    except Exception as e:
        report.update(result='REVIEW',reason=code(e));emit('V6_RESUME_REVIEW',report)
    finally:
        # Clean using a fresh bound API session regardless of test outcome.
        # Exact ownership, no customer-routing changes; interrupted removes
        # can be replayed only against the same durable pilot journal.
        try:
            q=reconnect(x.cleanup)
            report['cleanup']='PASS' if q['remaining']==0 and not q['journal_remaining'] else 'REVIEW'
        except Exception as e:
            report['cleanup']='REVIEW';report['cleanup_reason']=code(e)
    emit('V6_RESUME_FINAL',report)
    print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; ROUTING_SERVICE_RESTARTS=0')
    ok=report.get('result')=='PASS' and report.get('cleanup')=='PASS'
    print('RESULT=R81_V6_HEALTH_RESUME_'+('PASS' if ok else 'REVIEW'),flush=True)
    if not ok:sys.exit(1)
if __name__=='__main__':
    try:main()
    except Exception as e:emit('V6_RESUME_REVIEW',{'reason':code(e)});sys.exit(1)
