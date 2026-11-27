"""R53 test-only mutations: exact durable journal intent and binding required."""
from reconcile import ReviewRequired,canonical,GATEWAY
from router_executor import PATH,words,identifier
from stage_transport import allowed_command
from router_lease import LIST_PATH,TTL
def require(ok):
    if not ok:raise ReviewRequired('R53_COMMAND_NOT_JOURNALED')
def same(actual,expected):
    return len(actual)==len(expected) and actual[0]==expected[0] and sorted(actual[1:])==sorted(expected[1:])
def permit(w,j,bid,generation,tag):
    require(j and (j.get('binding'),j.get('generation'),j.get('list'))==(bid,generation,tag+'-dst'))
    state=j['state']
    if state=='STAGING':
        a=j['objects'][-1];require(a['state']=='ADD_INTENT')
        f=dict(a['fields'])
        if a.get('before'):f['place-before']=a['before']
        require(same(w,words(a['kind'],'add',f)));allowed_command(w,tag);return
    if state=='CLEANUP':
        a=[x for x in j['objects'] if x['state']=='REMOVE_INTENT']
        require(len(a)==1 and w==[PATH[a[0]['kind']]+'remove','=.id='+a[0]['id']]);allowed_command(w,tag);return
    if state in ('ACTIVATING','RESTORING'):
        it=j.get('intent');require(bool(it))
        k,oid,f,v=(it[x] for x in ('kind','id','field','after'))
        require(identifier(it['before'])==oid)
        if k=='PEER':
            require(oid==j['peer_id'] and f=='allowed-address')
            if state=='ACTIVATING':
                routes=canonical(a['fields']['dst-address'] for a in j['objects'] if a['kind']=='ROUTE')
                require(v==','.join((GATEWAY,*routes)))
            else:require(any(r['.id']==oid and r.get(f)==v for r in j['baseline'][k]))
        elif k=='FILTER':
            require(oid==j['fasttrack_id'] and f=='connection-mark')
            require(v=='!'+tag if state=='ACTIVATING' else any(r['.id']==oid and r.get(f)==v for r in j['baseline'][k]))
        else:
            require(k in ('ROUTE','MANGLE','NAT') and f=='disabled' and v==('false' if state=='ACTIVATING' else 'true'))
            require(any(a['kind']==k and a['id']==oid and a['state']=='VERIFIED' for a in j['objects']))
        expect=[PATH[k]+'unset','=.id='+oid,'=value-name='+f] if v is None else words(k,'set',{'.id':oid,f:v})
        require(same(w,expect));return
    if state=='TIMED_PROBE':
        it=j.get('list_intent');require(bool(it))
        slot=j['list']+'-b';p=it['prefix']
        require(p in [a['fields']['dst-address'] for a in j['objects'] if a['kind']=='ROUTE'])
        if it['op']=='add':
            require(w==[LIST_PATH+'add','=list='+slot,'=address='+p,'=timeout='+TTL,'=comment='+slot]);return
        if it['op']=='remove':
            require(j['list_entries'].get(it['id'])==p and w==[LIST_PATH+'remove','=.id='+it['id']]);return
    raise ReviewRequired('R53_COMMAND_NOT_JOURNALED')
