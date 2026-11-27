import os,sys
from durable_stage import DurableStage,ProbeError
from gate_attest import assert_closed
STATE='/var/lib/genius-auto-vpn-r41'

def tick(stage,gate,router,emit=print):
    gate()
    with stage.session() as db:
        rows=db.execute("SELECT token FROM tx WHERE state!='CLEAN'").fetchall()
    if not rows:
        emit('RECOVERY=IDLE_NO_PENDING');return 'IDLE'
    if len(rows)!=1:raise ProbeError('MULTIPLE_PENDING_REVIEW')
    token=rows[0][0]
    with router() as (binding,read,call,verify):
        stage.cleanup(token,binding,read,call,gate,verify_management=verify)
    emit('RECOVERY=CLEAN_AND_MANAGEMENT_VERIFIED');return 'CLEAN'

def main():
    from live_transport import bound_router
    os.umask(0o077)
    try:tick(DurableStage(STATE),assert_closed,bound_router)
    except BlockingIOError:print('RECOVERY=BUSY_RETRY')
    except Exception:raise SystemExit('RECOVERY=REVIEW_REQUIRED_OR_TEMPORARY_UNAVAILABLE') from None
if __name__=='__main__':main()
