"""Root-only exact host admission for the shared three-feed union.
Original R36 protections/NAT retained; no default route or broad port rule."""
from pathlib import Path
import sys
sys.path.append('/opt/genius-fast77')
import fast77 as _fast77
import port_host81 as ports
import json,ipaddress,subprocess
from copy import deepcopy
from durable_router_stage import Store
from gate_attest import inspect_gate,normalize
from host_owned import contents,timed_coverage
from reconcile import canonical,ReviewRequired
from host_review_live import apply,nft_rows,cmd
from gate import wan_from
TABLE='inet genius_auto_vpn_r8'
SOURCE='r55_sources';DEST='r55_destinations';COMMENTS=('GENIUS-R55-NEW','GENIUS-R55-RETRY')
LEASE=900
MARK='0x47333601'
def need(ok,msg):
    if not ok:raise ReviewRequired(msg)
def set_lines():
    return [f'add set {TABLE} {x} {{ type ipv4_addr; flags interval,timeout; }}' for x in (SOURCE,DEST)]
def rule_lines():
    common=f'iifname "g-auto-v7" oifname "__R81_WAN__" ip saddr @{SOURCE} ip saddr @r36_armed ip daddr @{DEST} meta l4proto {{ tcp, udp }} ct direction original ct state new '
    return [common+'ct mark 0 ct mark set '+MARK+' return comment "'+COMMENTS[0]+'"',common+'ct mark '+MARK+' return comment "'+COMMENTS[1]+'"']
def create_batch():return '\n'.join(set_lines()+[f'insert rule {TABLE} forward '+r for r in rule_lines()])+'\n'
def closed():
    need(inspect_gate()==Path('/opt/genius-auto-vpn-r41/gate.sha256').read_text().strip(),'BASE_GATE_FINGERPRINT')
def collapse(values):return tuple(str(n) for n in ipaddress.collapse_addresses(ipaddress.IPv4Network(v) for v in values))
def iplist(values):return sorted({str(ipaddress.IPv4Address(v)) for v in values})
def strip_elements(row):
    row=deepcopy(row)
    if 'set' in row:row['set'].pop('elem',None)
    return row
def partition(rows):
    b=[];owned=[]
    for row in rows:
        if 'metainfo' in row:continue
        name=row.get('set',{}).get('name')
        if name in (SOURCE,DEST):
            s=row['set'];need(s.get('family')=='inet' and s.get('table')=='genius_auto_vpn_r8' and s.get('type')=='ipv4_addr' and set(s.get('flags',[]))=={'interval','timeout'},'HOST_SET_DRIFT')
            owned.append(strip_elements(row))
        elif row.get('rule',{}).get('comment') in COMMENTS:
            r=row['rule'];need(r.get('family')=='inet' and r.get('table')=='genius_auto_vpn_r8' and r.get('chain')=='forward' and type(r.get('handle')) is int,'HOST_RULE_DRIFT')
            owned.append(deepcopy(row))
        elif row.get('element',{}).get('name') in (SOURCE,DEST,'r36_armed'):continue
        else:b.append(strip_elements(row) if name=='r36_armed' else deepcopy(row))
    return b,owned
def replace_batch(armed,ready,targets):
    armed=iplist(armed);ready=iplist(ready);targets=collapse(canonical(targets))
    need(set(ready)<=set(armed),'SOURCE_NOT_ARMED')
    lines=[f'flush set {TABLE} {n}' for n in ('r36_armed',SOURCE,DEST)]
    if armed:lines.append(f'add element {TABLE} r36_armed {{ '+', '.join(armed)+' }')
    if ready:lines.append(f'add element {TABLE} {SOURCE} {{ '+', '.join(f'{ip} timeout {LEASE}s' for ip in ready)+' }')
    if targets:lines.append(f'add element {TABLE} {DEST} {{ '+', '.join(f'{v} timeout {LEASE}s' for v in targets)+' }')
    return '\n'.join(lines)+'\n'

class Host:
    def __init__(self,store,read=None,read_set=None,read_rules=None,mutate=apply,check_closed=closed):
        self.store=store
        self.runtime=read is None
        self.read=read or (lambda:_fast77.base_rows(7,lambda:nft_rows('table','inet','genius_auto_vpn_r8',stateless=True)))
        self.read_set=read_set or (lambda name:nft_rows('set','inet','genius_auto_vpn_r8',name))
        self.read_rules=read_rules or (lambda:cmd('/usr/sbin/nft','-s','list','chain','inet','genius_auto_vpn_r8','forward'))
        self.mutate,self.closed=mutate,check_closed
    def shape(self,j,known=True):
        b,own=partition(self.read())
        need(b==j['baseline'],'HOST_BASELINE_DRIFT')
        need(len(own)==4 and {r['set']['name'] for r in own if 'set' in r}=={SOURCE,DEST} and {r['rule']['comment'] for r in own if 'rule' in r}==set(COMMENTS),'HOST_OWNED_SHAPE')
        lines=[normalize(x) for x in self.read_rules().splitlines() if any('comment "'+c+'"' in x for c in COMMENTS)]
        expected=[normalize(x.replace('ct mark 0 ','ct mark 0x00000000 ')) for x in rule_lines()]
        need(sorted(lines)==sorted(expected),'HOST_OWNED_RULE_TEXT')
        if known:need(own==j['owned'],'HOST_OWNERSHIP_DRIFT')
        for n in ('r36_tcp','r36_udp'):need(not contents(self.read_set(n),n),'LEGACY_ADMISSION_PRESENT')
        return own
    def ensure(self):
        j=self.store.load();base,owned=partition(self.read())
        if owned:
            need(j and j.get('state') in ('CREATE_INTENT','READY','UPDATE_INTENT','REMOVE_INTENT'),'HOST_UNREGISTERED_OBJECTS')
            actual=self.shape(j,known=bool(j.get('owned')))
            if not j.get('owned'):
                # Complete atomic create known by exact baseline/text/shapes; no
                # guessed partial objects. Lease sets must still be empty.
                need(all(not contents(self.read_set(n),n) for n in (SOURCE,DEST,'r36_armed')),'AMBIGUOUS_ACTIVE_CREATE')
                j['owned']=actual
            j['state']='READY';self.store.save(j);return j
        # Runtime host table may have reset after reboot. Only recreate when the
        # independent installed guard and whole live closed baseline attest.
        self.closed()
        j={'schema':1,'state':'CREATE_INTENT','baseline':base,'owned':[]};self.store.save(j)
        self.mutate(create_batch())
        j['owned']=self.shape(j,known=False);j['state']='READY';self.store.save(j)
        return j
    def replace(self,armed,ready,targets):
        j=self.ensure();self.shape(j)
        j['state']='UPDATE_INTENT';self.store.save(j)
        self.mutate(replace_batch(armed,ready,targets))
        self.shape(j)
        expected_armed=set(iplist(armed));actual_armed=set(iplist(x if isinstance(x,str) else x['elem']['val'] for x in contents(self.read_set('r36_armed'),'r36_armed')))
        need(actual_armed==expected_armed,'ARMED_READBACK')
        need(timed_coverage(contents(self.read_set(SOURCE),SOURCE),LEASE)==collapse(str(x)+'/32' for x in iplist(ready)),'HOST_SOURCE_COVERAGE')
        need(timed_coverage(contents(self.read_set(DEST),DEST),LEASE)==collapse(canonical(targets)),'HOST_DEST_COVERAGE')
        j['state']='READY';self.store.save(j)
    def close(self):
        if not self.runtime:return self._close()
        # Runtime fast extension references admission sets. Remove it first,
        # under the same lock used by the controller.
        with _fast77.lock():
            _fast77.remove(7)
            if ports.present(7,_fast77.rows(7)):ports.close(7,_fast77)
            return self._close()
    def _close(self):
        j=self.store.load();base,owned=partition(self.read())
        if not owned:
            self.closed()
            if j:j['state']='CLEAN';self.store.save(j)
            return
        need(j and j.get('owned'),'HOST_CLOSE_OWNERSHIP_UNKNOWN')
        own=self.shape(j)
        # Atomic fence before deleting only exact owned rules/sets. No router
        # route removals here; timed router list admissions naturally expire.
        j['state']='REMOVE_INTENT';self.store.save(j)
        buf=replace_batch([],[],[])
        buf+=''.join(f'delete rule {TABLE} forward handle {r["rule"]["handle"]}\n' for r in own if 'rule' in r)
        buf+=''.join(f'delete set {TABLE} {n}\n' for n in (SOURCE,DEST))
        self.mutate(buf);self.closed();j['state']='CLEAN';self.store.save(j)
