#!/usr/bin/env python3
"""Rehearse local UP/expiry/recovery with the now-proven exact API transport.

Only the two known inert pilot journals/objects. A lost health signal is
simulated by withholding marked pings, NOT by disconnecting customer VPNs.
The scheduler is not linked to forwarding, FastTrack or routing.
"""
import contextlib,json,os,pwd,shutil,subprocess,sys,tempfile,time
from pathlib import Path
import source_failover_cleanup_exact81 as x
from source_failover_counter81 import CounterPilot,FILTER,SCHED,FF,SF,exact,words,MISSES
from source_failover_lease81 import root_probe_socket,root_ping_client,marked_ping,sec
from source_failover_probe81 import route_ok,valid_peer,v7 as roster_v7
from source_manual_audit81 import code
from r8125_disabled_stage import OID
HERE=Path(__file__).resolve().parent
need=x.need
def emit(k,d):
    print('R81_HEALTH_ACCEPT_'+k+'='+json.dumps(d,sort_keys=True),flush=True)
class Pilot(CounterPilot):
    def get(self,kind):
        if kind=='sched':
            return x.one(self.read(SCHED,SF,['?name='+self.tag]),'name',self.tag)
        key,val=('chain',self.tag+'-state') if kind=='state' else ('comment',self.tag+'-rx')
        return x.one(self.read(FILTER,FF,['?'+key+'='+val]),key,val)
    def install(self):
        # Never create over a previous incomplete test.
        need(self.journal.load() is None,'PILOT_JOURNAL_REMAINS')
        self.no_reference();need(not any(self.get(k) for k in ('sched','state','rx')),'PILOT_COLLISION')
        self.journal.save(self.intent)
        rows=self.filters()
        anchor=next((r['.id'] for r in rows if r.get('chain')=='input' and r.get('dynamic','false')=='false' and OID.fullmatch(r.get('.id',''))),None)
        self.call(words(FILTER,'add',dict(self.rx,**({'place-before':anchor} if anchor else {}))))
        need(exact(self.get('rx') or {},self.rx),'RECEIVER_READBACK')
        self.call(words(FILTER,'add',self.sentinel))
        need(exact(self.get('state') or {},self.sentinel),'SENTINEL_READBACK')
        self.call(words(SCHED,'add',self.scheduler))
        r=self.get('sched')
        need(r and r.get('comment')==self.scheduler['comment'] and x.script_equal(r.get('on-event'),self.scheduler['on-event']) and r.get('disabled')=='true','SCHEDULER_DISABLED_READBACK')
        need(sec(r.get('interval'))==3 and set(r.get('policy','').split(','))=={'read','write'},'SCHEDULER_FIELDS')
        self.call(words(SCHED,'set',{'.id':r['.id'],'disabled':'false'}))
        q=self.get('sched')
        need(q and q.get('.id')==r['.id'] and q.get('disabled','false')=='false','SCHEDULER_ENABLE_READBACK')
        emit('INSTALLED',{'version':self.v,'tag':self.tag})
    def stage(self,name,pred,timeout):
        got=self.wait(pred,timeout,name)
        emit('STAGE',dict(got,version=self.v,stage=name))
        return got
    def exercise(self):
        need(self.probe(56)==2,'TUNNEL_PATH')
        self.install()
        self.stage('INITIAL_DOWN',lambda s:not s['healthy'] and s['missed']==MISSES,12)
        # An ordinary ping must never open the marked health state.
        need(self.probe(56)==2,'NEGATIVE_PROBE')
        self.sleep(4)
        down=self.state();need(not down['healthy'] and down['count']==0,'NEGATIVE_CONTROL')
        emit('NEGATIVE_CONTROL',{'version':self.v,'result':'PASS'})
        self.confirm()
        up=self.stage('FIRST_UP',lambda s:s['healthy'] and s['count']>0,12)
        self.sleep(3);self.confirm()
        renewed=self.stage('RENEWED',lambda s:s['healthy'] and s['count']>up['count'],12)
        # Stop emitting markers. Underlying real tunnel remains online.
        self.stage('SIGNAL_EXPIRED',lambda s:not s['healthy'] and s['missed']==MISSES,18)
        need(self.probe(56)==2,'TUNNEL_CONTINUITY')
        self.confirm()
        self.stage('RECOVERED',lambda s:s['healthy'] and s['count']>renewed['count'],12)
        return {'initial_down':'PASS','normal_ping_excluded':'PASS','first_up':'PASS','renewal':'PASS','signal_expiry':'PASS','tunnel_continuity':'PASS','recovery':'PASS'}
def pilot_job(v,peer,identity,journal,reader,writer):
    name,expected_peer,tag=x.TARGETS[v]
    need(peer==expected_peer,'PEER_DRIFT')
    if v==7:
        need((HERE/'probe-peer').read_text().strip()==peer,'PROBE_PEER_DRIFT')
        probe=lambda size:root_ping_client(HERE/'probe.sock',size)
    else:
        import fleet as f
        dev=f.live_links(f.load()).get(peer)
        need(dev and route_ok(v,peer,dev),'PROBE_ROUTE')
        def probe(size):
            need(route_ok(v,peer,dev),'PROBE_ROUTE_DRIFT')
            return marked_ping(peer,dev,valid_peer(v,peer,dev),size)
    p=Pilot(v,peer,identity,journal,reader,writer,contextlib.nullcontext,probe)
    need(p.tag==tag,'TAG_DRIFT')
    # If a previous interrupted run left this exact journal, safely clean it
    # without starting another test. No automatic repeat of live mutations.
    if journal.load() is not None:
        q=x.cleanup(v,peer,identity,journal,reader,writer)
        return {'router':name,'result':'REVIEW','reason':'INTERRUPTED_TEST_CLEANED','cleanup':q}
    report={'router':name,'version':v}
    try:report.update(p.exercise());report['result']='PASS'
    except Exception as e:
        report.update(result='REVIEW',reason=code(e))
        emit('TEST_REVIEW',report)
    finally:
        # Only the durable exact pilot cleanup can remove objects. If a
        # socket died, the caller may reconnect and run the recovery path.
        q=x.cleanup(v,peer,identity,journal,reader,writer)
        report['cleanup']='PASS' if q['remaining']==0 and not q['journal_remaining'] else 'REVIEW'
    return report
def main():
    if sys.argv[1:]==['--v7-worker']:
        emit('V7',x.run_v7(pilot_job));return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    passed=0
    with tempfile.TemporaryDirectory(prefix='genius-r81-health-accept-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for n in (Path(__file__).name,'source_failover_cleanup_exact81.py','source_manual_audit81.py','source_failover_probe81.py','source_failover_lease81.py','source_failover_counter81.py','r8125_disabled_stage.py','r8125_port_policy.py'):
            shutil.copyfile(HERE/n,stage/n);(stage/n).chmod(0o644)
        selected=[r for r in roster_v7() if r[1]==x.TARGETS[7][0] and r[2]==x.TARGETS[7][1] and r[3]=='g-auto-v7']
        need(len(selected)==1,'V7_ROOT_PROBE_BINDING')
        (stage/'probe-peer').write_text(selected[0][2]+'\n');(stage/'probe-peer').chmod(0o644)
        account=pwd.getpwnam('geniusautovpn5')
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=350s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--v7-worker']
        with root_probe_socket(stage/'probe.sock',selected[0][2],account.pw_uid,account.pw_gid):
            try:
                p=subprocess.run(cmd,capture_output=True,text=True,timeout=370)
                for line in p.stdout.splitlines():
                    if line.startswith(('R81_HEALTH_ACCEPT_','R81_EXACT_CLEANUP_','R81_COUNTER_WAIT_REVIEW=')):print(line,flush=True)
                rows=[json.loads(l.split('=',1)[1]) for l in p.stdout.splitlines() if l.startswith('R81_HEALTH_ACCEPT_V7=')]
                if p.returncode==0 and len(rows)==1 and rows[0].get('result')=='PASS' and rows[0].get('cleanup')=='PASS':passed+=1
            except subprocess.TimeoutExpired:emit('V7_REVIEW',{'reason':'WORKER_TIMEOUT'})
    try:
        r=x.run_v6(pilot_job);emit('V6',r)
        if r.get('result')=='PASS' and r.get('cleanup')=='PASS':passed+=1
    except Exception as e:emit('V6_REVIEW',{'reason':code(e)})
    print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; ROUTING_SERVICE_RESTARTS=0')
    print('RESULT=R81_LOCAL_HEALTH_ACCEPTANCE_'+('PASS' if passed==2 else 'REVIEW'),flush=True)
    if passed!=2:sys.exit(1)
if __name__=='__main__':
    try:main()
    except Exception as e:emit('REVIEW',{'reason':code(e)});sys.exit(1)
