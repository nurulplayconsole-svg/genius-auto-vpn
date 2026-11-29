"""Identity-bound, disabled-only resource qualification.

Never changes peer, FastTrack, host nft, existing route, or existing rule.
A journal is fsynced before every add/remove. No unknown or active object
may be removed, even when an API response was lost.
"""
from copy import deepcopy
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

from r8125_port_policy import PORTS
from port_config81 import current_ports

PATHS={'TABLE':'/routing/table/','ROUTE':'/ip/route/','MANGLE':'/ip/firewall/mangle/','NAT':'/ip/firewall/nat/'}
TAG=re.compile(r'g8125-[0-9a-f]{12}')
OID=re.compile(r'\*[0-9a-fA-F]+')

def need(ok,code):
    if not ok:raise ValueError(code)

def objkey(kind,fields):
    return fields['name' if kind=='TABLE' else 'comment']

def exact_ports(s):
    seen=set()
    for part in s.split(','):
        need(bool(re.fullmatch(r'[0-9]{1,5}(?:-[0-9]{1,5})?',part)),'PORT_READBACK')
        a,*b=map(int,part.split('-'));z=b[0] if b else a
        need(1<=a<=z<=65535 and z-a<100,'PORT_READBACK')
        seen.update(range(a,z+1))
        need(len(seen)<=71,'PORT_READBACK')
    return seen

def equal(k,a,b):
    if a==b:return True
    if k=='fib' and b=='true':return a in ('','yes')
    if k=='dst-port':
        try:return exact_ports(a)==exact_ports(b)
        except (ValueError,AttributeError):return False
    if k in ('src-address','dst-address','to-addresses'):
        try:return ipaddress.IPv4Network(a)==ipaddress.IPv4Network(b)
        except (ValueError,TypeError):return False
    return False

def mismatch(kind,row,fields):
    out=[k for k,v in fields.items() if not equal(k,row.get(k),v)]
    # No implicit "disabled" default. Prove inertness from the router.
    if kind!='TABLE' and row.get('disabled')!='true':out.append('disabled')
    if row.get('dynamic','false')!='false':out.append('dynamic')
    if kind=='ROUTE' and row.get('active','false')=='true':out.append('active')
    if not OID.fullmatch(row.get('.id','')):out.append('id')
    return sorted(set(out))

def stable(kind,row):
    omit={'bytes','packets'}
    if kind=='ROUTE':omit|={'active','inactive','gateway-status','immediate-gw','age','scope','target-scope'}
    return {k:v for k,v in row.items() if k not in omit}

def command(kind,op,fields):
    need(kind in PATHS and op in ('add','remove'),'STAGE_COMMAND')
    return [PATHS[kind]+op]+['='+k+'='+('yes' if v=='true' else 'no' if v=='false' else v) for k,v in sorted(fields.items())]

class Journal:
    def __init__(self,path):
        self.path=Path(path)
        s=self.path.parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,'STAGE_DIR')
    def load(self):
        try:fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW)
        except FileNotFoundError:return None
        with os.fdopen(fd) as f:
            s=os.fstat(f.fileno())
            need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_size<=4*1024*1024,'STAGE_FILE')
            return json.load(f)
    def save(self,d):
        fd,n=tempfile.mkstemp(prefix='.r8125-',dir=self.path.parent)
        try:
            with os.fdopen(fd,'w') as f:
                json.dump(d,f,sort_keys=True,separators=(',',':'));f.flush();os.fsync(f.fileno())
            os.replace(n,self.path)
            fd=os.open(self.path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        finally:Path(n).unlink(missing_ok=True)

def validate_draft(version,tag,resources):
    need(version in (6,7) and TAG.fullmatch(tag) and 0<len(resources)<=1024,'STAGE_DRAFT')
    for kind,f in resources:
        need(kind in PATHS and isinstance(f,dict),'STAGE_KIND')
        need(all(isinstance(k,str) and isinstance(v,str) and not any(ord(c)<32 for c in v) for k,v in f.items()),'STAGE_FIELDS')
        if kind=='TABLE':need(version==7 and f=={'name':tag,'fib':'true'},'STAGE_TABLE')
        else:need(f.get('disabled')=='true' and f.get('comment','').startswith(tag+'-'),'STAGE_NOT_DISABLED')
        if kind=='ROUTE':
            want={'dst-address':'0.0.0.0/0','gateway':'genius-auto-vpn-r16' if version==7 else 'genius-l2tp-r70',
                'routing-table' if version==7 else 'routing-mark':tag,'comment':tag+'-route','disabled':'true'}
            need(f==want,'STAGE_ROUTE')
        if kind=='MANGLE':
            need(f.get('chain')=='prerouting' and f.get('protocol') in ('tcp','udp') and f.get('in-interface') and f.get('src-address') and f.get('dst-address-type')=='!local','STAGE_MANGLE')
            common={'chain','action','protocol','in-interface','src-address','dst-address-type','disabled','comment','connection-mark','passthrough'}
            need(ipaddress.IPv4Network(f['src-address']).prefixlen>0,'STAGE_SOURCE')
            if f.get('action')=='mark-connection':
                need(set(f)==common|{'new-connection-mark','connection-state','dst-address-list','dst-port'} and exact_ports(f['dst-port'])<=set(current_ports()),'STAGE_PORT_FIELDS')
                need(f.get('new-connection-mark')==tag and f.get('connection-mark')=='no-mark' and f.get('connection-state')=='new' and f.get('dst-address-list')==tag+'-admit' and f.get('passthrough')=='true' and f.get('dst-port'),'STAGE_CONNECTION')
            else:need(set(f)==common|{'new-routing-mark'} and f.get('action')=='mark-routing' and f.get('connection-mark')==tag and f.get('new-routing-mark')==tag and f.get('passthrough')=='false','STAGE_ROUTING')
        if kind=='NAT':
            need(set(f)=={'chain','action','out-interface','connection-mark','protocol','to-addresses','comment','disabled'} and version==7 and ipaddress.IPv4Address(f['to-addresses']) in ipaddress.IPv4Network('10.253.246.0/24') and f.get('chain')=='srcnat' and f.get('action')=='src-nat' and f.get('out-interface')=='genius-auto-vpn-r16' and f.get('connection-mark')==tag and f.get('protocol') in ('tcp','udp'),'STAGE_NAT')
    need(len({(k,objkey(k,f)) for k,f in resources})==len(resources),'STAGE_DUPLICATE')

def dangling_table_references(tables,rules):
    """A newly allocated table ID must not reactivate a dangling user rule."""
    known={v for t in tables for v in (t.get('.id'),t.get('name')) if v}
    # The main table is built in. Do not treat an absent/unknown custom
    # reference, even a disabled one, as proof that it will stay inert.
    return sum(bool(r.get('table') and r['table'] not in known and r['table']!='main') for r in rules)

class Stage:
    def __init__(self,journal,version,binding,generation,read,call,guard=lambda:None,rules=None):
        self.s,self.version,self.binding,self.generation=journal,version,binding,generation
        self.read,self.call,self.guard,self.rules=read,call,guard,rules
        self.reused=False
    def journal(self):
        j=self.s.load()
        if j:
            need((j.get('schema'),j.get('version'),j.get('binding'),j.get('generation'))==(1,self.version,self.binding,self.generation),'STAGE_BINDING')
            need(j.get('state') in ('STAGING','CLEAN') and isinstance(j.get('objects'),list),'STAGE_STATE')
            if j.get('pending'):
                p=j['pending'];need(type(p.get('index')) is int and 0<=p['index']<len(j['objects']) and p.get('op') in ('add','remove'),'STAGE_PENDING')
            validate_draft(self.version,j['tag'],[(x['kind'],x['fields']) for x in j['objects']])
        return j
    def authorize(self,words):
        j=self.journal();need(j and j.get('pending') and j['pending']['words']==words,'STAGE_UNJOURNALED_WRITE')
        p=j['pending'];a=j['objects'][p['index']]
        need(p['op'] in ('add','remove'),'STAGE_PENDING_OP')
        f=a['fields'] if p['op']=='add' else {'.id':a['row']['.id']}
        need(words==command(a['kind'],p['op'],f),'STAGE_COMMAND_MISMATCH')
        self.guard()
    def matches(self,kind,f):
        key='name' if kind=='TABLE' else 'comment'
        out=[r for r in self.read(kind) if r.get(key)==f[key]]
        need(len(out)<=1,'STAGE_NAME_COLLISION')
        return out
    def snapshot(self,kind,f):
        found=self.matches(kind,f)
        need(len(found)==1,'STAGE_ADD_MISSING')
        errors=mismatch(kind,found[0],f)
        need(not errors,'STAGE_FIELD_'+kind+'_'+'_'.join(x.upper().replace('-','_') for x in errors))
        return stable(kind,found[0])
    def mutate(self,j,a,op,fields):
        w=command(a['kind'],op,fields)
        j['pending']={'op':op,'index':j['objects'].index(a),'words':w}
        self.s.save(j);self.guard();ack=self.call(w)
        if op=='add' and isinstance(ack,str) and OID.fullmatch(ack):
            j['pending']['ack_id']=ack;self.s.save(j)
    def cleanup_snapshot(self,k,f,expected):
        found=self.matches(k,f)
        need(len(found)==1 and found[0].get('.id')==expected.get('.id'),'STAGE_CLEANUP_ID')
        r=found[0]
        need(r.get('dynamic','false')=='false' and (k=='TABLE' or r.get('disabled')=='true') and (k!='ROUTE' or r.get('active','false')!='true'),'STAGE_NOT_INERT')
        return stable(k,r)
    def resolve(self,j):
        p=j.get('pending')
        if not p:return
        a=j['objects'][p['index']];k,f=a['kind'],a['fields']
        found=self.matches(k,f)
        if p['op']=='add':
            if found:
                # A pending ADD was durably recorded after exact absence.
                # For cleanup only, require two matching disabled snapshots
                # of the complete expected shape. Never adopt it for use.
                if p.get('ack_id'):
                    first=self.cleanup_snapshot(k,f,{'.id':p['ack_id']});time.sleep(.15)
                    need(first==self.cleanup_snapshot(k,f,first),'STAGE_PENDING_DRIFT')
                else:
                    first=self.snapshot(k,f);time.sleep(.15)
                    need(first==self.snapshot(k,f),'STAGE_PENDING_DRIFT')
                a['row']=first
            else:
                time.sleep(.2);need(not self.matches(k,f),'STAGE_PENDING_DRIFT');a['row']=None
        else:
            need(p['op']=='remove','STAGE_PENDING_OP')
            if found:need(a.get('row')==self.cleanup_snapshot(k,f,a['row']),'STAGE_PENDING_REMOVE_DRIFT')
            else:a['row']=None
        j['pending']=None;self.s.save(j)
    def cleanup(self):
        j=self.journal()
        if not j or j['state']=='CLEAN':return
        self.resolve(j)
        for a in reversed(j['objects']):
            k,f=a['kind'],a['fields']
            if a.get('row') is None:
                need(not self.matches(k,f),'STAGE_UNKNOWN_OBJECT')
                continue
            need(self.cleanup_snapshot(k,f,a['row'])==a['row'],'STAGE_CLEANUP_DRIFT')
            if k=='TABLE':
                # Table must not be removed if an external policy now
                # references its exact name or RouterOS ID.
                refs={f['name'],a['row']['.id']}
                need(not any(r.get('table') in refs for r in self.rules()),'STAGE_TABLE_RULE_DEPENDENCY')
                need(not any(r.get('routing-table') in refs for r in self.read('ROUTE')),'STAGE_TABLE_ROUTE_DEPENDENCY')
                need(not any(r.get(v) in refs for r in self.read('MANGLE') for v in ('routing-mark','new-routing-mark')),'STAGE_TABLE_MANGLE_DEPENDENCY')
            self.mutate(j,a,'remove',{'.id':a['row']['.id']})
            need(not self.matches(k,f),'STAGE_REMOVE_READBACK')
            a['row']=None;j['pending']=None;self.s.save(j)
        j['state']='CLEAN';self.s.save(j)
    def run(self,draft):
        # Only a fully reconciled prior stage can be replaced.
        old=self.journal();need(not old or old['state']=='CLEAN','STAGE_RECOVERY_REQUIRED')
        tag=draft['separate_mark'];resources=draft['resources']
        validate_draft(self.version,tag,resources)
        need(draft.get('execute') is False,'STAGE_PLAN')
        # Put default route last, so its short-lived disabled presence
        # cannot outlast rule cleanup on the success path.
        order={'TABLE':0,'MANGLE':1,'NAT':2,'ROUTE':3}
        resources=sorted(resources,key=lambda x:order[x[0]])
        if old and old.get('qualified') is True and old['tag']==tag and [(a['kind'],a['fields']) for a in old['objects']]==resources and all(a.get('row') is None for a in old['objects']):
            # This exact bound resource set was already verified and cleaned.
            # No need to repeat successful live writes on a retry.
            current={k:self.read(k) for k in {k for k,_ in resources}}
            need(all(not any(r.get('name' if k=='TABLE' else 'comment')==objkey(k,f) for r in current[k]) for k,f in resources),'STAGE_REUSE_COLLISION')
            self.reused=True
            return len(resources)
        if self.version==7:
            need(self.rules is not None,'STAGE_ROUTING_RULE_READBACK')
            need(not dangling_table_references(self.read('TABLE'),self.rules()),'STAGE_DANGLING_TABLE_REFERENCE')
        initial={k:self.read(k) for k in {k for k,_ in resources}}
        for k,f in resources:
            key='name' if k=='TABLE' else 'comment'
            need(not any(r.get(key)==f[key] for r in initial[k]),'STAGE_EXISTING_OBJECT')
        j={'schema':1,'version':self.version,'binding':self.binding,'generation':self.generation,'tag':tag,'state':'STAGING','pending':None,'qualified':False,
           'objects':[{'kind':k,'fields':deepcopy(f),'row':None} for k,f in resources]}
        self.s.save(j)
        for a in j['objects']:
            k,f=a['kind'],a['fields']
            need(not self.matches(k,f),'STAGE_ADD_COLLISION')
            self.mutate(j,a,'add',f)
            for delay in (0,.15,.35,.75):
                if delay:time.sleep(delay)
                try:row=self.snapshot(k,f);break
                except ValueError:
                    if delay==.75:raise
            need(not j['pending'].get('ack_id') or row['.id']==j['pending']['ack_id'],'STAGE_ADD_ID_MISMATCH')
            a['row']=row;j['pending']=None;self.s.save(j)
            if k=='TABLE':
                refs={f['name'],row['.id']}
                need(not any(r.get('table') in refs for r in self.rules()),'STAGE_TABLE_RULE_REBOUND')
        # Verify the entire staged set again, then remove only its exact IDs.
        final={k:self.read(k) for k in {a['kind'] for a in j['objects']}}
        for a in j['objects']:
            k,f=a['kind'],a['fields'];key='name' if k=='TABLE' else 'comment'
            hits=[r for r in final[k] if r.get(key)==f[key]]
            need(len(hits)==1 and not mismatch(k,hits[0],f) and stable(k,hits[0])==a['row'],'STAGE_FINAL_DRIFT')
        j['qualified']=True;self.s.save(j)
        n=len(j['objects']);self.cleanup()
        return n
