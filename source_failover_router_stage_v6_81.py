#!/usr/bin/env python3
"""Resume only the RouterOS v6 disabled shape stage after a v7 PASS.

The v6 production controller proves ownership using complete API rows,
not a comment-filtered .proplist response. Reuse the same stable-row
comparison on a complete authenticated snapshot before staging. Query
locally by exact comment rather than trusting v6 reduced projections.
No existing router resources are changed.
"""
import json,os,sys,time
from r8125_disabled_stage import Journal,OID
import source_failover_router_stage81 as s
import source_failover_cleanup_exact81 as x
from source_manual_audit81 import code

def need(ok,reason):
    if not ok:raise ValueError(reason)

def full_reader(writer):
    def read(path,fields,q=()):
        need(path in s.P.values(),'V6_READ_SCOPE')
        rows=writer([path+'print'])
        need(isinstance(rows,list) and len(rows)<=4096,'V6_READ_ROWS')
        for query in q:
            need(query.startswith('?comment='),'V6_READ_QUERY_SCOPE')
            comment=query[len('?comment='):]
            rows=[r for r in rows if r.get('comment')==comment]
        return rows
    return read

def prove_base(j,reader,prefix_stable,port_stable):
    """Use the actual v6 controller's full-row ownership contract."""
    need(j.get('pending') is None,'BASE_JOURNAL_PENDING')
    p=s.port_items(j)
    rows={kind:reader(s.P[kind],None) for kind in ('MANGLE','ROUTE')}
    checked={'prefix':0,'port':0}
    for origin,items in (
        ('prefix',[(a['kind'],a['fields']) for a in s.prefix_items(6,j)]),
        ('port',[(a['kind'],a['row']) for a in p['objects'] if a['kind'] in ('MANGLE','ROUTE')])
    ):
        for kind,old in items:
            need(isinstance(old,dict) and OID.fullmatch(old.get('.id','')) and old.get('comment'),'V6_BASE_JOURNAL_ROW')
            matches=[r for r in rows[kind] if r.get('comment')==old['comment']]
            need(len(matches)==1,'V6_BASE_ABSENT_OR_DUPLICATE')
            row=matches[0]
            stable=prefix_stable(s.P[kind],row) if origin=='prefix' else port_stable(kind,row)
            if stable!=old:
                # Field names only; no network or credential values printed.
                s.emit('V6_EXACT_DRIFT',{'origin':origin,'kind':kind,'fields':sorted(k for k in (set(stable)|set(old)) if stable.get(k)!=old.get(k)),'id_match':row.get('.id')==old.get('.id')})
                raise ValueError('V6_FULL_ROW_DRIFT')
            need(s.active(row) and not s.flag(row.get('dynamic')),'V6_BASE_INACTIVE')
            if kind=='ROUTE':need(s.flag(row.get('active')),'V6_ROUTE_INACTIVE')
            checked[origin]+=1
    need(all(checked.values()),'V6_BASE_EMPTY')
    s.emit('V6_FULL_ROW_OWNERSHIP',checked)

def job(v,peer,identity,hj,unused_reader,writer):
    need(v==6,'V6_ONLY')
    read=full_reader(writer)
    # On an interrupted run perform only the existing exact disabled cleanup.
    candidate=Journal(hj.path.parent/'r81-failover-disabled-6.json')
    if candidate.load() is None:
        import route71
        import port_runtime81
        j=Journal(hj.path.parent/'route71-3.json').load()
        need(j is not None,'BASE_JOURNAL_MISSING')
        prove_base(j,read,route71.stable,port_runtime81.stable)
    return s.run(v,peer,identity,hj,read,writer)

def main():
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    print('R81_V7_DISABLED_STAGE=NOT_REPEATED_PREVIOUS_PASS_REQUIRED',flush=True)
    for attempt in range(3):
        try:
            report=x.run_v6(job);break
        except (TimeoutError,ConnectionError,OSError):
            if attempt==2:raise
            s.emit('V6_RECONNECT',{'attempt':attempt+2});time.sleep(.5)
    s.emit('V6',report)
    print('CUSTOMER_ROUTING_WRITES=0; VPS_FIREWALL_WRITES=0; ROUTING_SERVICE_RESTARTS=0; PRODUCTION_ACTIVATION=NO',flush=True)
    ok=report.get('result')=='PASS' and report.get('cleanup')=='PASS' and report.get('disabled_readback')==10
    print('RESULT=R81_V6_DISABLED_FAILOVER_SHAPE_'+('PASS' if ok else 'REVIEW'),flush=True)
    return 0 if ok else 1

if __name__=='__main__':
    try:sys.exit(main())
    except Exception as e:s.emit('V6_REVIEW',{'reason':code(e)});sys.exit(1)
