"""Bounded worker pool, fair scheduling and pre-mutation yield gate."""
import time
from concurrent.futures import ThreadPoolExecutor
from reconcile import ReviewRequired
MAX_WORKERS=12
CYCLE_BUDGET=450
PEER_BUDGET=40

def order(peers,cursor):
    p=sorted(peers,key=lambda x:x['binding'])
    after=[x for x in p if x['binding']>cursor]
    return after+[x for x in p if x['binding']<=cursor]

def run(peers,fn,cursor='',clock=time.monotonic,workers=MAX_WORKERS,budget=CYCLE_BUDGET):
    if not 1<=workers<=MAX_WORKERS or len(peers)>150 or len({p['binding'] for p in peers})!=len(peers):raise ValueError('FLEET_BOUNDS')
    end=clock()+budget;out=[];last=cursor
    peer_budget=budget if len(peers)<=10 else PEER_BUDGET
    with ThreadPoolExecutor(max_workers=workers) as pool:
        # Batches avoid unconstrained queued starts. Each task inherits a
        # separate per-peer deadline; yield occurs before the next mutation.
        peers=order(peers,cursor)
        for i in range(0,len(peers),workers):
            if clock()>=end:
                out.extend({'binding':p['binding'],'ok':False,'reason':'SCHEDULER_DEFERRED'} for p in peers[i:]);break
            batch=peers[i:i+workers]
            def work(p):
                try:return fn(p,min(end,clock()+peer_budget))
                except Exception as e:return {'binding':p['binding'],'ok':False,'reason':str(e) if isinstance(e,ReviewRequired) else type(e).__name__}
            out.extend(pool.map(work,batch))
            last=batch[-1]['binding']
    return out,last
