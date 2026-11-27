"""Fixed, inert same-tunnel API staging acceptance. No enable or existing-object edits."""
from dataclasses import dataclass
import re
from write_probe import ProbeError
SRC='192.0.2.251/32'; DST='198.51.100.251/32'; WG='genius-auto-vpn-r16'; GW='10.253.246.1@main'
@dataclass(frozen=True)
class Spec:
    kind:str
    path:str
    fields:dict
    tag:str

def specs(n):
    if not re.fullmatch(r'g39-[a-f0-9]{10}',n):raise ProbeError('INVALID_TOKEN')
    def spec(kind,path,**fields):return Spec(kind,path,fields,n+'-'+kind)
    def rule(kind,path,**fields):return spec(kind,path,**fields,comment=n+'-'+kind,disabled='true')
    match={'src-address':SRC,'dst-address':DST,'protocol':'tcp','dst-port':'18443'}
    return [spec('TABLE','/routing/table/',name=n,fib='true'),
      rule('ROUTE','/ip/route/',**{'dst-address':DST,'gateway':GW,'routing-table':n}),
      rule('CONN','/ip/firewall/mangle/',chain='prerouting',action='mark-connection',**match,**{'connection-state':'new','connection-mark':'no-mark','new-connection-mark':n,'passthrough':'true'}),
      rule('MARK','/ip/firewall/mangle/',chain='prerouting',action='mark-routing',**match,**{'connection-mark':n,'new-routing-mark':n,'passthrough':'false'}),
      rule('NAT','/ip/firewall/nat/',chain='srcnat',action='src-nat',**match,**{'out-interface':WG,'to-addresses':'10.253.246.2'})]

KEY={'TABLE':'TABLE','ROUTE':'ROUTE','CONN':'MANGLE','MARK':'MANGLE','NAT':'NAT'}
def candidate(row,s):return row.get('name')==s.fields.get('name') if s.kind=='TABLE' else row.get('comment')==s.tag

def owned(row,s):
    if not re.fullmatch(r'\*[0-9A-Fa-f]+',row.get('.id','')):return False
    for k,v in s.fields.items():
        actual=row.get(k)
        if s.kind!='ROUTE' and k in ('src-address','dst-address') and v.endswith('/32') and actual==v[:-3]:continue
        if k=='gateway' and v==GW and actual=='10.253.246.1':continue
        # RouterOS 7.20.8 observed presence-only FIB flag. Missing is not true.
        if s.kind=='TABLE' and k=='fib' and v=='true' and actual=='':continue
        if actual!=v:return False
    if s.kind=='TABLE':return row.get('disabled','false')=='false' and row.get('dynamic','false')=='false'
    return row.get('disabled')=='true' and row.get('dynamic','false')=='false'

def run(read,call,n,emit=print):
    ss=specs(n);before=read();attempted=set();ids={};error=None
    # Reject all pre-existing references to our generated name, even outside owned fields.
    if any(n in str(v) for rows in before.values() for r in rows for v in r.values()):raise ProbeError('NAME_COLLISION')
    def scan(now):
        found={}
        for s in ss:
            rows=[r for r in now[KEY[s.kind]] if candidate(r,s)]
            if len(rows)>1 or (rows and (s.kind not in attempted or not owned(rows[0],s) or ids.get(s.kind,rows[0]['.id'])!=rows[0]['.id'])):
                if len(rows)==1 and s.kind in attempted:
                    import json
                    emit('STAGING_READBACK_'+s.kind+'='+json.dumps({k:rows[0][k] for k in (*s.fields,'.id','dynamic','disabled') if k in rows[0]},sort_keys=True))
                raise ProbeError('OWNERSHIP_UNCERTAIN_'+s.kind)
            if rows:found[s.kind]=rows[0];ids[s.kind]=rows[0]['.id']
        return found
    def baseline(now,found):
        for k,rows in now.items():
            own=[found[s.kind] for s in ss if s.kind in found and KEY[s.kind]==k]
            if [r for r in rows if r not in own]!=before[k]:raise ProbeError('PROJECTED_DRIFT_'+k)
    try:
        for s in ss:
            now=read();baseline(now,scan(now));attempted.add(s.kind)
            fields={k:('yes' if v=='true' else 'no' if v=='false' else v) for k,v in s.fields.items()}
            call([s.path+'add']+['='+k+'='+v for k,v in fields.items()]);now=read();f=scan(now);baseline(now,f)
            if s.kind not in f:raise ProbeError('ADD_UNVERIFIED_'+s.kind)
            emit(s.kind+('_EMPTY_TABLE_ADD=PASS' if s.kind=='TABLE' else '_DISABLED_ADD=PASS'))
    except Exception as e:error=e
    finally:
        if attempted:
            try:
                for s in reversed(ss):
                    if s.kind not in attempted:continue
                    now=read();f=scan(now)
                    if s.kind in f:
                        # A table with an unexpected reference must never be removed.
                        if s.kind=='TABLE' and any(n in str(v) for k,rows in now.items() for r in rows if not (k=='TABLE' and candidate(r,s)) for v in r.values()):raise ProbeError('TABLE_DEPENDENCY_REVIEW')
                        call([s.path+'remove','=.id='+f[s.kind]['.id']])
                    now=read();f=scan(now)
                    if s.kind in f:raise ProbeError('REMOVE_UNVERIFIED_'+s.kind)
                    emit(s.kind+'_ABSENT=PASS')
                now=read();baseline(now,scan(now));emit('PROJECTED_BASELINE_RESTORED=PASS')
            except Exception as e:
                emit('CLEANUP_REVIEW_REQUIRED='+ (str(e) if isinstance(e,ProbeError) else 'TRANSPORT'));raise ProbeError('CLEANUP_UNVERIFIED') from None
    if error:raise error
    emit('DISABLED_POLICY_STAGING=PASS')
