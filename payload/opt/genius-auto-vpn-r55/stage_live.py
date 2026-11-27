"""Only a manually approved disabled stage + cleanup on exactly one candidate."""
import os,sys,time
from reconcile import inventory,ReviewRequired
from fleet_transport import libraries,bound_stager
from durable_router_stage import Store,Stage
from gate_attest import assert_closed
from policy_snapshot import load_targets

def checked_targets(path):
    targets=load_targets(path)
    if not targets:raise ReviewRequired('EMPTY_POLICY_STAGE_NOT_APPLICABLE')
    return targets

def main():
    os.umask(0o077)
    if len(sys.argv)!=3 or sys.argv[1] not in ('stage','recover','check-stage','check-recover'):raise ReviewRequired('ARGUMENTS')
    store=Store('/var/lib/genius-auto-vpn-r18/r49-stage')
    with store.lock():
        old=store.load()
        if sys.argv[1].startswith('check-'):
            assert_closed()
            if sys.argv[1]=='check-stage':
                if old and old['state']!='CLEAN':raise ReviewRequired('RECOVERY_REQUIRED')
                checked_targets(sys.argv[2])
            elif not old:raise ReviewRequired('NO_JOURNAL')
            print('R50_RUNTIME_PREFLIGHT_PASS',flush=True)
            return
        if sys.argv[1]=='recover':
            if not old:raise ReviewRequired('NO_JOURNAL')
            bid=old['binding']
        else:
            if old and old['state']!='CLEAN':raise ReviewRequired('RECOVERY_REQUIRED')
            m,rt=libraries()
            with rt.lock():
                candidates=inventory(rt.snapshot(),rt.vault().summaries(),time.time())
            if len(candidates)!=1 or candidates[0]['status']!='CANDIDATE':raise ReviewRequired('EXACTLY_ONE_READY_ROUTER_REQUIRED')
            bid=candidates[0]['binding'];targets=checked_targets(sys.argv[2])
        with bound_stager(bid) as (p,server,read,call,read_list,generation):
            stage=Stage(store,read,call,read_list,assert_closed)
            if sys.argv[1]=='recover':stage.cleanup(bid,generation)
            else:stage.run(bid,p,server,generation,targets)
    print('RESULT=R50_DISABLED_STAGE_AND_BASELINE_RESTORED',flush=True)
if __name__=='__main__':
    raise SystemExit('R51_REVIEW_ONLY_NO_LIVE_STAGE')
