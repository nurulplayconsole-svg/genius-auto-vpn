#!/usr/bin/env python3
"""Resume only MF-B8's lease guard pilot with exact reduced v7 API reads.

BARQ49 completed UP/DOWN/renewal/recovery and cleanup. Its test is not
repeated. RouterOS v7 unbounded full-print rows can contain non-projectable
fields. Restrict to the exact expected candidate shape and identity, never
relaxing duplicate/foreign/active cleanup checks.
"""
import json,os,shutil,subprocess,sys,tempfile,time
from pathlib import Path
import source_failover_lease_guard_accept81 as old
import source_failover_cleanup_exact81 as x
from source_manual_audit81 import code
from source_failover_lease_guard_accept81 import need,emit
HERE=Path(__file__).resolve().parent

DEFAULT={
    'FILTER':'.id,chain,comment,disabled,dynamic',
    'MANGLE':'.id,chain,comment,disabled,dynamic',
    'LIST':'.id,list,address,comment,disabled,dynamic,timeout',
    'SCHED':'.id,name,disabled,comment',
}
class V7Pilot(old.Pilot):
    def rows(self,k,props=None,q=()):
        # Never issue a full print on RouterOS v7 in this narrowly scoped
        # acceptance. The complete intended fields are explicitly requested
        # for each owned object; anchor and lease scans use fixed projections.
        need(k in DEFAULT,'V7_QUERY_SCOPE')
        return self.read(old.P[k],props or DEFAULT[k],q)
    def item(self,a):
        k,f=a['kind'],a['fields']
        if k=='SCHED':return super().item(a)
        field,value=('chain',self.tag+'-state') if a['type']=='state' else ('comment',f['comment'])
        props=','.join(dict.fromkeys(['.id','comment','disabled','dynamic','invalid',*f.keys()]))
        if k=='LIST':
            props+=',timeout'
            rows=self.rows(k,props,['?list='+f['list']])
        else:
            rows=self.rows(k,props,['?'+field+'='+value])
            # A reduced exact query returning no match is checked again
            # against the same projection without the server query.
            if not any(r.get(field)==value for r in rows):
                rows=self.rows(k,props)
        return x.one(rows,field,value)

def exercise():
    def action(method,*args):
        for attempt in range(3):
            try:return x.run_v7(lambda *a:getattr(V7Pilot(a),method)(*args))
            except (TimeoutError,ConnectionError,OSError):
                if attempt==2:raise
                time.sleep(.5)
    def wait(pred,limit=45):
        end=time.monotonic()+limit
        while time.monotonic()<end:
            r=action('observe')
            if pred(r):return r
            time.sleep(1)
        raise ValueError('LEASE_TRANSITION_TIMEOUT')
    out={'version':7,'router':x.TARGETS[7][0]}
    try:
        prior=action('cleanup')
        need(prior.get('cleanup')=='PASS','PRIOR_CLEANUP')
        emit('V7_PREVIOUS_CLEANUP',prior)
        emit('INSTALLED',dict(action('install'),version=7))
        up=wait(lambda r:r['healthy'] and r['wan_leases']==0 and r['counter']>0)
        emit('UP',dict(up,version=7))
        action('receiver',False)
        down=wait(lambda r:r['missed']==3 and not r['healthy'] and r['wan_leases']==1 and r['lease_dynamic'])
        emit('DOWN_DYNAMIC_PERMISSION',dict(down,version=7))
        time.sleep(old.g.LEASE+1)
        renewed=wait(lambda r:r['missed']==3 and r['wan_leases']==1 and r['lease_dynamic'])
        emit('RENEWED',dict(renewed,version=7))
        action('receiver',True)
        restored=wait(lambda r:r['healthy'] and r['counter']>down['counter'] and r['wan_leases']==0)
        emit('RECOVERED_NO_WAN_PERMISSION',dict(restored,version=7))
        out['result']='PASS'
    except Exception as e:
        out.update(result='REVIEW',reason=code(e));emit('TEST_REVIEW',out)
    finally:
        try:out.update(action('cleanup'))
        except Exception as e:out.update(cleanup='REVIEW',cleanup_reason=code(e))
    return out

def main():
    if sys.argv[1:]==['--worker']:
        emit('V7',exercise());return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    print('R81_V6_LEASE_GUARD=NOT_REPEATED_PREVIOUS_PASS_REQUIRED',flush=True)
    with tempfile.TemporaryDirectory(prefix='genius-r81-lease-guard-v7-',dir='/run') as tmp:
        d=Path(tmp);d.chmod(0o755)
        for n in (Path(__file__).name,'source_failover_lease_guard_accept81.py','failover_lease_guard81.py','source_failover_router_stage81.py','source_failover_cleanup_exact81.py','source_manual_audit81.py','source_failover_probe81.py','source_failover_lease81.py','source_failover_counter81.py','r8125_disabled_stage.py','r8125_port_policy.py'):
            shutil.copyfile(HERE/n,d/n);(d/n).chmod(0o644)
        p=subprocess.run(['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=420s','/usr/bin/python3','-B',str(d/Path(__file__).name),'--worker'],capture_output=True,text=True,timeout=440)
        for line in p.stdout.splitlines():
            if line.startswith(('R81_LEASE_GUARD_','R81_EXACT_CLEANUP_')):print(line,flush=True)
        reports=[json.loads(l.split('=',1)[1]) for l in p.stdout.splitlines() if l.startswith('R81_LEASE_GUARD_V7=')]
    ok=p.returncode==0 and len(reports)==1 and reports[0].get('result')=='PASS' and reports[0].get('cleanup')=='PASS'
    print('CUSTOMER_ROUTING_WRITES=0; PRODUCTION_FIREWALL_WRITES=0; EXISTING_SERVICE_RESTARTS=0; PRODUCTION_ACTIVATION=NO',flush=True)
    print('RESULT=R81_V7_LOCAL_WAN_PERMISSION_LEASE_'+('PASS' if ok else 'REVIEW'),flush=True)
    if not ok:sys.exit(1)

if __name__=='__main__':
    try:main()
    except Exception as e:emit('V7_REVIEW',code(e));sys.exit(1)
