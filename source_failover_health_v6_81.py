#!/usr/bin/env python3
"""Retry ONLY the remaining RouterOS v6 test, with split scheduler reads.

v7 was verified on MF-B8 at commit 4a223db... and is not contacted here.
"""
import contextlib,os,re,sys
import source_failover_cleanup_exact81 as x
from source_failover_health_accept81 import Pilot,emit,need
from source_failover_counter81 import FILTER,SCHED,exact,words
from source_failover_lease81 import sec,marked_ping
from source_failover_probe81 import route_ok,valid_peer
from source_manual_audit81 import code
from r8125_disabled_stage import OID
def disabled(row):
    value=row.get('disabled')
    if value in ('true','yes'):return True
    if value in ('false','no'):return False
    return None
class V6Pilot(Pilot):
    def get(self,kind):
        if kind=='sched':
            # Use the narrow projection proven by the successful v6 cleanup.
            row=self.scheduler_row('.id,name,disabled,comment')
            if row is None:row=x.one(self.read(SCHED,'.id,name,disabled,comment'),'name',self.tag)
            return row
        return super().get(kind)
    def install(self):
        need(self.journal.load() is None,'PILOT_JOURNAL_REMAINS')
        self.no_reference();need(not any(self.get(k) for k in ('sched','state','rx')),'PILOT_COLLISION')
        self.journal.save(self.intent)
        rows=self.filters()
        anchor=next((r['.id'] for r in rows if r.get('chain')=='input' and r.get('dynamic','false')=='false' and OID.fullmatch(r.get('.id',''))),None)
        self.call(words(FILTER,'add',dict(self.rx,**({'place-before':anchor} if anchor else {}))))
        need(exact(self.get('rx') or {},self.rx),'RECEIVER_READBACK')
        self.call(words(FILTER,'add',self.sentinel))
        need(exact(self.get('state') or {},self.sentinel),'SENTINEL_READBACK')
        self.call(words(SCHED,'add',self.scheduler_spec))
        r=self.get('sched');need(r and r.get('comment')==self.scheduler_spec['comment'],'SCHEDULER_IDENTITY')
        # Force an explicit disabled readback; ROS v6 can normalize flags or
        # omit a field from an oversized scheduler projection.
        self.call(words(SCHED,'set',{'.id':r['.id'],'disabled':'true'}))
        r2=self.get('sched');need(r2 and r2['.id']==r['.id'] and disabled(r2) is True,'SCHEDULER_DISABLED_READBACK')
        script=self.scheduler_row('.id,name,on-event')
        params=self.scheduler_row('.id,name,interval,policy')
        sm=bool(script and script['.id']==r['.id'] and x.script_equal(script.get('on-event'),self.scheduler_spec['on-event']))
        iv=bool(params and params['.id']==r['.id'] and sec(params.get('interval'))==3)
        pol=bool(params and {p for p in params.get('policy','').split(',') if p and not p.startswith('!')}=={'read','write'})
        emit('V6_SCHEDULER_FIELDS',{'disabled':disabled(r2),'script_match':sm,'interval_match':iv,'policy_match':pol})
        need(sm and iv and pol,'SCHEDULER_FIELDS')
        self.call(words(SCHED,'set',{'.id':r['.id'],'disabled':'false'}))
        r3=self.get('sched');need(r3 and r3['.id']==r['.id'] and disabled(r3) is False,'SCHEDULER_ENABLE_READBACK')
        emit('INSTALLED',{'version':6,'tag':self.tag})
    def __init__(self,*a,**kw):
        super().__init__(*a,**kw)
        # CounterPilot defines a dict attribute named scheduler; keep it
        # unchanged for the journal and use a different name for method calls.
        self.scheduler_spec=self.scheduler
    # Do not override the stored scheduler spec with a method.
    def scheduler_row(self,props):
        return x.one(self.read(SCHED,props,['?name='+self.tag]),'name',self.tag)

def job(v,peer,identity,journal,reader,writer):
    need(v==6 and peer==x.TARGETS[6][1],'TARGET')
    import fleet as f
    dev=f.live_links(f.load()).get(peer)
    need(dev and route_ok(v,peer,dev),'PROBE_ROUTE')
    def ping(size):
        need(route_ok(v,peer,dev),'PROBE_ROUTE_DRIFT')
        return marked_ping(peer,dev,valid_peer(v,peer,dev),size)
    p=V6Pilot(v,peer,identity,journal,reader,writer,contextlib.nullcontext,ping)
    need(p.tag==x.TARGETS[6][2],'TAG_DRIFT')
    if journal.load() is not None:
        q=x.cleanup(v,peer,identity,journal,reader,writer)
        return {'result':'REVIEW','reason':'INTERRUPTED_TEST_CLEANED','cleanup':q}
    report={'router':x.TARGETS[6][0],'version':6}
    try:report.update(p.exercise());report['result']='PASS'
    except Exception as e:
        report.update(result='REVIEW',reason=code(e));emit('TEST_REVIEW',report)
    finally:
        q=x.cleanup(v,peer,identity,journal,reader,writer)
        report['cleanup']='PASS' if q['remaining']==0 and not q['journal_remaining'] else 'REVIEW'
    return report
def main():
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    print('R81_V7_HEALTH=NOT_REPEATED_PREVIOUS_LIVE_PASS_REQUIRED',flush=True)
    r=x.run_v6(job);emit('V6',r)
    ok=r.get('result')=='PASS' and r.get('cleanup')=='PASS'
    print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; ROUTING_SERVICE_RESTARTS=0')
    print('RESULT=R81_V6_LOCAL_HEALTH_ACCEPTANCE_'+('PASS' if ok else 'REVIEW'))
    if not ok:sys.exit(1)
if __name__=='__main__':
    try:main()
    except Exception as e:emit('REVIEW',{'reason':code(e)});sys.exit(1)
