"""Read-only fleet readiness using real, bound API transport. No credentials printed."""
import sys,time,json
from pathlib import Path
from reconcile import inventory
from policy_snapshot import load_targets
from fleet_transport import libraries,bound_reader
from router_executor import preflight

def main():
    targets=load_targets(sys.argv[1]);m,rt=libraries()
    with rt.lock():
        snap=rt.snapshot(); rows=rt.vault().summaries(); c=inventory(snap,rows,time.time())
    print('ENROLLED='+str(len(c)),flush=True)
    ready=0;blocked=0
    for i,r in enumerate(c,1):
        if r['status']!='CANDIDATE':
            print(f'PEER_{i}_STATUS='+r['status'],flush=True);blocked+=1;continue
        try:
            with bound_reader(r['binding']) as (p,server,read):
                keys=('WG','PEER','ADDR','ROUTE','TABLE','MANGLE','NAT','FILTER','LIST','RULE')
                rows=read(keys);_,specs,ft,nat=preflight(rows,p,server,r['binding'],targets)
                print(f'PEER_{i}_INITIAL_PRECHECK=PASS PREFIXES={len(targets)} STAGING_RESOURCES={len(specs)}',flush=True)
                ready+=1
        except Exception as e:
            from reconcile import ReviewRequired
            print(f'PEER_{i}_PRECHECK=BLOCKED '+(str(e) if isinstance(e,ReviewRequired) else 'TRANSPORT_OR_READBACK'),flush=True);blocked+=1
    print(f'READY_CANDIDATES={ready} BLOCKED_OR_WAITING={blocked}');print('ROUTER_CONFIGURATION_WRITES=0');print('RESULT=R48_FLEET_READ_ONLY_COMPLETE')
    if not ready:raise SystemExit(1)
if __name__=='__main__':main()
