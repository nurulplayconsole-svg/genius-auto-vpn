"""Resolve the exact R53 pending route edit and restore the prior baseline.
No new admission, no target policy lookup, no retry of the R53 pilot.
"""
from copy import deepcopy
import json,os
from pathlib import Path
from durable_router_stage import Store,Stage,KEYS,verify_projection
from router_activation import Activation,one,without
from router_executor import expected_row,identifier
from reconcile import ReviewRequired
from fleet_transport import bound_active_review
from gate_attest import assert_closed

# Printer exposes additional runtime fields when a previously disabled static
# route becomes active. They are not a change in the static route's ownership.
ROUTE_RUNTIME={'disabled','active','inactive','immediate-gw','scope','target-scope','connect','dynamic'}

def require(ok,reason):
    if not ok:raise ReviewRequired(reason)

def route_shape(a,b,fields):
    return (without(a,ROUTE_RUNTIME)==without(b,ROUTE_RUNTIME)
            and expected_row(b,fields) and b.get('dynamic','false')=='false')

def recover(store,read,call,lists,connections,gate,bid,generation,emit=print):
    j=store.load()
    require(j and (j['binding'],j['generation'])==(bid,generation),'R53_BINDING')
    act=Activation(store,read,call,lists,connections,gate)
    stage=Stage(store,read,call,lists,gate)
    act.fenced(j)
    if j['state']=='CLEAN':
        require(j.get('recovery_origin'),'NOT_R53_RECOVERY')
        require(read(KEYS)==j['baseline'],'BASELINE_DRIFT')
        return
    if j['state']=='ACTIVATING':
        i=j.get('intent')
        require(i and (i['kind'],i['field'],i['after'])==('ROUTE','disabled','false'),'UNEXPECTED_ORIGINAL_INTENT')
        require(not j.get('recovery_origin'),'ORIGIN_ALREADY_PRESENT')
        require('active_base' in j,'ACTIVE_BASE_MISSING')
        a=[a for a in j['objects'] if a['kind']=='ROUTE' and a['id']==i['id'] and a['state']=='VERIFIED']
        require(len(a)==1,'ROUTE_JOURNAL_ID')
        a=a[0];require(a['fields']['disabled']=='true','ROUTE_JOURNAL_DISABLED')
        before=i['before'];require(identifier(before)==a['id'] and expected_row(before,a['fields']),'BEFORE_MISMATCH')
        current=one(read(('ROUTE',)),'ROUTE',a['id'])
        enabled=current.get('disabled','false')
        require(enabled in ('false','true'),'ROUTE_DISABLED_UNKNOWN')
        fields=dict(a['fields'],disabled=enabled)
        require(route_shape(before,current,fields),'ROUTE_CONFIG_DRIFT')
        # This is actual current readback; never infer the attempted set succeeded.
        emit('R53_ROUTE_CURRENT='+json.dumps({k:current.get(k) for k in sorted(ROUTE_RUNTIME)},sort_keys=True))
        a['fields']=fields
        act.attest(j)
        require(all(x['fields'].get('disabled')=='true' for x in j['objects'] if x['kind'] in ('MANGLE','NAT')),'PACKET_RULE_ALREADY_ENABLED')
        j['recovery_origin']=deepcopy(i);j['intent']=None;j['state']='RESTORING';store.save(j)
    elif j['state'] in ('RESTORING','STAGED','CLEANUP'):
        require(j.get('recovery_origin'),'UNRELATED_RECOVERY')
    else:raise ReviewRequired('R53_STATE_UNSUPPORTED')
    if j['state']=='RESTORING':
        # An interrupted corrective edit is not replayed automatically. Exact
        # known current state is first examined; unresolved other changes stop.
        i=j.get('intent')
        if i:
            k,oid,f,v=(i[x] for x in ('kind','id','field','after'))
            now=one(read((k,)),k,oid);before=i['before']
            if k=='ROUTE' and f=='disabled' and v=='true':
                a=[a for a in j['objects'] if a['kind']==k and a['id']==oid and a['state']=='VERIFIED']
                require(len(a)==1,'RECOVERY_ID');a=a[0]
                if now!=before:
                    candidate=dict(a['fields'],disabled='true')
                    require(route_shape(before,now,candidate),'RECOVERY_ROUTE_DRIFT')
                    a['fields']=candidate
            elif k in ('PEER','FILTER') and f==('allowed-address' if k=='PEER' else 'connection-mark'):
                base=one(j['baseline'],k,oid)
                require(v==base.get(f),'RECOVERY_BASE_VALUE')
                require(now==before or now==base,'RECOVERY_BASE_DRIFT')
                if now==base:
                    rr=j['active_base'][k];rr[rr.index(before)]=now
            else:raise ReviewRequired('RECOVERY_INTENT_UNSUPPORTED')
            act.attest(j);j['intent']=None;store.save(j)
        act.fenced(j);act.attest(j)
        for a in j['objects']:
            if a['kind']=='ROUTE' and a['fields'].get('disabled')=='false':
                row=one(act.attest(j),'ROUTE',a['id'])
                after=dict(a['fields'],disabled='true')
                def accept(old,new):return route_shape(old,new,after)
                def commit(_):a['fields']=after
                act.edit(j,'ROUTE',row,'disabled','true',accept,commit)
        require(all(a['fields'].get('disabled')=='true' for a in j['objects'] if a['kind']!='TABLE'),'OWNED_OBJECT_NOT_DISABLED')
        for kind,oid,field in (('FILTER',j.get('fasttrack_id'),'connection-mark'),('PEER',j['peer_id'],'allowed-address')):
            if oid is None:continue
            base=one(j['baseline'],kind,oid);now=one(j['active_base'],kind,oid)
            if now!=base:
                act.base_edit(j,kind,now,field,base.get(field))
                require(one(j['active_base'],kind,oid)==base,'BASE_RESTORE_MISMATCH')
        act.fenced(j);act.attest(j)
        require(j['active_base']==j['baseline'],'BASE_RESTORE_MISMATCH')
        j.pop('active_base');j['state']='STAGED';store.save(j)
    act.fenced(j)
    stage.cleanup(bid,generation)
    require(store.load()['state']=='CLEAN','R53_CLEANUP')
    act.fenced(store.load())
    emit('R53_PENDING_ROUTE_AND_ROUTER_BASELINE_RESTORED=PASS')

def main():
    os.umask(0o077)
    path=Path('/var/lib/genius-auto-vpn-r18/r53-stage')
    require((path/'r49-stage.json').is_file(),'R53_JOURNAL_MISSING')
    store=Store(path)
    with store.lock():
        j=store.load();require(j is not None,'R53_JOURNAL_MISSING')
        with bound_active_review(j['binding'],store) as (_,__,read,call,lists,connections,generation):
            recover(store,read,call,lists,connections,assert_closed,j['binding'],generation,lambda x:print(x,flush=True))
    print('RESULT=R54_R53_RECOVERY_PASS',flush=True)

if __name__=='__main__':
    try:main()
    except Exception as e:
        print('R54_RECOVERY_REQUIRED='+ (str(e) if isinstance(e,ReviewRequired) else type(e).__name__),flush=True)
        raise SystemExit(1) from None
