"""Read-only live probe. No admission, router or host configuration writes."""
import os,time
from pathlib import Path
from durable_router_stage import Store
from gate_attest import assert_closed
from fleet_transport import libraries,bound_drain_reader
from reconcile import inventory,ReviewRequired

def main():
    os.umask(0o077)
    assert_closed()
    directory=Path('/var/lib/genius-auto-vpn-r18/r49-stage')
    if not directory.is_dir():raise ReviewRequired('R50_JOURNAL_MISSING')
    store=Store(directory)
    with store.lock():
        j=store.load()
        if not j or j.get('state')!='CLEAN':raise ReviewRequired('R50_CLEANUP_REQUIRED')
        print('R50_DURABLE_JOURNAL_CLEAN=PASS',flush=True)
        _,rt=libraries()
        with rt.lock():rows=inventory(rt.snapshot(),rt.vault().summaries(),time.time())
        ready=[r for r in rows if r['status']=='CANDIDATE']
        if not ready:raise ReviewRequired('NO_READY_PEERS')
        print('ENROLLED='+str(len(rows)),flush=True)
        print('READY_CANDIDATES='+str(len(ready)),flush=True)
        print('OFFLINE_OR_REVIEW='+str(len(rows)-len(ready)),flush=True)
        for i,r in enumerate(ready,1):
            with bound_drain_reader(r['binding']) as (_,read):
                found=read()
            if found:raise ReviewRequired('UNEXPECTED_EXISTING_MANAGED_CONNECTIONS')
            print('PEER_'+str(i)+'_MANAGED_CONNECTION_QUERY=PASS COUNT=0',flush=True)
        assert_closed()
    print('ROUTER_CONFIGURATION_WRITES=0',flush=True)
    print('RESULT=R51_READ_ONLY_DRAIN_PROBE_PASS',flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('R51_PROBE_REVIEW='+ (str(e) if isinstance(e,ReviewRequired) else 'TRANSPORT_OR_STATE'),flush=True)
        raise SystemExit(1) from None
