import os,sys
from pathlib import Path
from durable_router_stage import Store
from reconcile import ReviewRequired
from gate_attest import assert_closed
from fleet_transport import bound_active_review
from policy_snapshot import load_targets
from active_review import Review

def main():
    os.umask(0o077)
    if len(sys.argv)!=2:raise ReviewRequired('ARGUMENTS')
    assert_closed()
    prior=Path('/var/lib/genius-auto-vpn-r18/r49-stage')
    if not prior.is_dir():raise ReviewRequired('R50_JOURNAL_MISSING')
    previous=Store(prior)
    store=Store('/var/lib/genius-auto-vpn-r18/r53-stage')
    with previous.lock(),store.lock():
        old=previous.load()
        if not old or old['state']!='CLEAN':raise ReviewRequired('R50_CLEANUP_REQUIRED')
        existing=store.load()
        if existing:raise ReviewRequired('R53_PREVIOUS_JOURNAL_EXISTS_DO_NOT_REPEAT')
        targets=load_targets(sys.argv[1])
        if len(targets)<2:raise ReviewRequired('R53_INSUFFICIENT_PREFIXES')
        bid=old['binding']
        with bound_active_review(bid,store) as (p,server,read,call,lists,connections,generation):
            if generation!=old['generation']:raise ReviewRequired('R53_R50_BINDING_GENERATION_CHANGED')
            tag='g47-'+bid[:16]
            def side_fence():
                if any(tag in str(v) for r in read(('RAW',))['RAW'] for v in r.values()):
                    raise ReviewRequired('R53_RAW_REFERENCE_COLLISION')
            Review(store,read,call,lists,connections,assert_closed,side_fence).run(bid,p,server,generation,targets[:2])
    print('RESULT=R53_ACTIVE_EMPTY_ROUTER_AND_TIMED_LIST_PASS',flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('R53_REVIEW_REQUIRED='+ (str(e) if isinstance(e,ReviewRequired) else type(e).__name__),flush=True)
        raise SystemExit(1) from None
