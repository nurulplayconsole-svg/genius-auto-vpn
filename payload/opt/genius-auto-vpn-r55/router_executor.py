"""Actual RouterOS command executor for an injected, identity-bound API adapter.
No production entrypoint. Every mutation is journaled BEFORE the call; ambiguous
writes fail closed, never silently adopt a same-name object. Initial stage only.
"""
import re, ipaddress, json
from reconcile import canonical, ReviewRequired, GATEWAY, binding
from router_plan import resources, WG
from ownership import inspect

PATH={'TABLE':'/routing/table/','ROUTE':'/ip/route/','MANGLE':'/ip/firewall/mangle/','NAT':'/ip/firewall/nat/','PEER':'/interface/wireguard/peers/','FILTER':'/ip/firewall/filter/'}

def identifier(row):
    v=row.get('.id','')
    if not re.fullmatch(r'\*[0-9a-fA-F]+',v):raise ReviewRequired('OBJECT_ID')
    return v

def active(row):return row.get('disabled','false')=='false' and row.get('dynamic','false')=='false'
def words(kind,op,fields):
    if kind not in PATH or op not in ('add','set'):raise ReviewRequired('OPERATION')
    return [PATH[kind]+op]+['='+k+'='+('yes' if v=='true' else 'no' if v=='false' else v) for k,v in fields.items()]

def expected_row(row,fields):
    identifier(row)
    if row.get('dynamic','false')!='false':return False
    for k,v in fields.items():
        a=row.get(k)
        if k=='fib' and v=='true' and a=='':continue
        if k=='disabled' and v=='false' and a is None:continue
        if a!=v:return False
    return True

def resource_specs(bid,ip,prefixes):
    r=resources(bid,ip,prefixes)
    route=[{k.replace('_','-'):v for k,v in x.items()} for x in r['routes']]
    return r, [('TABLE',r['table'])]+[('ROUTE',dict(x,disabled='false')) for x in route]+[(k,dict(x,disabled='false')) for k,rows in [('MANGLE',r['mangle']),('NAT',r['nat'])] for x in rows]

def preflight(rows,p,server,bid,prefixes):
    if binding(p)[0]!=bid:raise ReviewRequired('BINDING_MISMATCH')
    r,ss=resource_specs(bid,p['ip'],prefixes)
    if any(v!='MATCH' for v in inspect(rows,p,server).values()):raise ReviewRequired('MANAGEMENT_OWNERSHIP')
    tag=r['tag']
    if any(tag in str(v) for rs in rows.values() for x in rs for v in x.values()):raise ReviewRequired('TAG_COLLISION')
    if not any(x.get('list')=='LAN' and x.get('interface') not in ('',WG,None) for x in rows['LIST']) or any(x.get('list')=='LAN' and x.get('interface')==WG for x in rows['LIST']):raise ReviewRequired('LAN_REVIEW')
    if rows['RULE'] or any(active(x) and x.get('action') in ('mark-routing','route','fasttrack-connection') for x in rows['MANGLE']):raise ReviewRequired('ROUTING_CONFLICT')
    f=[x for x in rows['FILTER'] if active(x) and x.get('action')=='fasttrack-connection']
    if len(f)>1 or any(x.get('chain')!='forward' or x.get('connection-mark','') not in ('','no-mark') for x in f):raise ReviewRequired('FASTTRACK_REVIEW')
    nat=[x for x in rows['NAT'] if active(x) and x.get('chain')=='srcnat']
    if not nat:raise ReviewRequired('NAT_ORDER_REVIEW')
    for x in rows['ADDR']:
        if x.get('disabled')=='true':continue
        local=ipaddress.ip_interface(x['address']).network
        if local.version==4 and any(local.overlaps(ipaddress.IPv4Network(y)) for y in prefixes):raise ReviewRequired('LOCAL_OVERLAP')
    # R47 established-mark rule differs from R46; ensure our mark is unused
    # and verify the initial owned destination list is empty separately.
    return r,ss,f[0] if f else None,nat[0]

class Executor:
    def __init__(self,read,call,read_list,record):
        if not all(callable(x) for x in (read,call,read_list,record)):raise ValueError('DRIVER_REQUIRED')
        self.read,self.call,self.read_list,self.record=read,call,read_list,record
    def current(self,kind,fields):
        key='name' if kind=='TABLE' else 'comment'
        return [x for x in self.read((kind,))[kind] if x.get(key)==fields[key]]
    def add(self,kind,fields,*,before=None):
        if self.current(kind,fields):raise ReviewRequired('OBJECT_COLLISION')
        self.record('ADD_INTENT',{'kind':kind,'fields':fields,'before':before})
        args=dict(fields)
        if before:args['place-before']=before
        self.call(words(kind,'add',args))
        found=self.current(kind,fields)
        if len(found)!=1 or not expected_row(found[0],fields):raise ReviewRequired('ADD_READBACK')
        row=found[0]
        if before:
            ids=[identifier(x) for x in self.read((kind,))[kind]]
            if ids.index(identifier(row))>=ids.index(before):raise ReviewRequired('NAT_ORDER')
        self.record('ADD_VERIFIED',{'kind':kind,'row':row})
        return row
    def stage_initial(self,bid,p,server,prefixes):
        """Inert stage: create table and disabled routes/rules, no peer/FT edit.
        No traffic admission even if interrupted. Never automatically remove
        uncertain objects. Existing enabled rules remain unchanged.
        """
        prefixes=canonical(prefixes)
        if not prefixes:raise ReviewRequired('EMPTY_POLICY')
        keys=('WG','PEER','ADDR','ROUTE','TABLE','MANGLE','NAT','FILTER','LIST','RULE')
        rows=self.read(keys)
        r,ss,ft,nat=preflight(rows,p,server,bid,prefixes)
        if self.read_list(r['list']):raise ReviewRequired('LIST_COLLISION')
        self.record('PREPARED',{'binding':bid,'ip':p['ip'],'resources':r,'fasttrack':ft,'nat_anchor':identifier(nat)})
        for kind,fields in ss:
            f=dict(fields)
            if kind!='TABLE':f['disabled']='true'
            self.add(kind,f,before=identifier(nat) if kind=='NAT' else None)
        if self.read_list(r['list']):raise ReviewRequired('UNEXPECTED_ADMISSION')
        self.record('STAGED_DISABLED',{'binding':bid})
        return True
