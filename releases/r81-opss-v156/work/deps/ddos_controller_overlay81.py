"""OPSS-only exact prepared overlay ownership integration.

This revision is an inert, read-only controller integration. It never grants
leases or authorizes a router write. A traffic-capable state is not accepted.
All other peers use their original controller paths unchanged.
"""
import hashlib, json, os, stat, ipaddress
from pathlib import Path
import source_ddos_lan_pilot81 as l
from source_ddos_permanent_prepare81 import c,p,s,need
from r8125_disabled_stage import Journal

PEER=c.PEER
ROOT=Path(__file__).resolve().parent
SEAL=ROOT/'prepared-intent.json'
MARK='PEER_SYNC_PASS R81_DDOS_CONTROLLER_PREPARED'
KINDS={c.MANGLE:'MANGLE',c.ROUTE:'ROUTE'}
def digest(j):
    # Do not store credentials or expose the bound IP plan in output.
    return hashlib.sha256(json.dumps({k:j[k] for k in ('schema','route_mode','peer','binding','tag','args','items','foreign_order')},sort_keys=True,separators=(',',':')).encode()).hexdigest()

def sealed_read(path=SEAL):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<4096,'DDOS_OVERLAY_SEAL_FILE')
        d=json.load(f)
    need(set(d)=={'schema','peer','binding','digest'} and d['schema']==1 and d['peer']==PEER,'DDOS_OVERLAY_SEAL')
    return d

def validate_prepared(j,base,seal):
    need(base and base.get('ip')==PEER,'DDOS_OVERLAY_PEER')
    binding=base['binding']+':'+base['generation']
    need(seal['binding']==binding and j and j.get('production_prepared') is True,'DDOS_OVERLAY_BINDING')
    l.validate(j,binding)
    need(j.get('route_mode')==l.MODE and len(j['items'])==16 and not j.get('lease_attempted') and not j.get('admitted') and j.get('lease_id') is None and not j.get('toggle'),'DDOS_OVERLAY_NOT_INERT')
    need(all(a['attempted'] and a['id'] for a in j['items']) and len({(a['path'],a['id']) for a in j['items']})==16,'DDOS_OVERLAY_IDS')
    need(digest(j)==seal['digest'],'DDOS_OVERLAY_SEAL_DRIFT')
    return j

def load(store,base):
    if not base or base.get('ip')!=PEER:return None
    if not SEAL.exists():return None
    journal=Journal(store.d/'r81-warp-router-pilot.json')
    return validate_prepared(journal.load(),base,sealed_read())

def query_words(path,fields,q=()):
    return [path+'print','=.proplist='+fields,*q]

def read_queries(j):
    # Only derive the existing exact projections for the two conflicting
    # menus. No broad print, private-key field, write, or arbitrary query.
    queries=[]
    def collector(path,fields,q=()):
        queries.append(query_words(path,fields,q));return []
    for a in j['items']:
        if a['path'] in KINDS:s.row(collector,a)
    l.lease_rows(collector,j)
    return queries

def is_read(store,base,w):
    if not w or not w[0].endswith('/print') or not base or base.get('ip')!=PEER:return False
    if not w[0] in (c.MANGLE+'print',c.ROUTE+'print',l.AL+'print'):return False
    try:
        j=load(store,base)
        return bool(j and w in read_queries(j))
    except (ValueError,OSError,KeyError,TypeError):return False

class Overlay:
    def __init__(self,store,base,call):
        self.j=load(store,base);self.call=call;self.rows={}
        if not self.j:return
        def reader(path,fields,q=()):
            return call(query_words(path,fields,q))
        l.no_admission(reader,self.j)
        for a in self.j['items']:
            k=KINDS.get(a['path'])
            if k is None:continue
            r=l.checked(reader,a,True)
            need(a['id']==r['.id'] and not (k=='ROUTE' and p.switch_set(r,'active')),'DDOS_OVERLAY_ID_STATE')
            self.rows.setdefault(k,{})[a['id']]=r
        need(len(self.rows.get('MANGLE',{}))==2 and len(self.rows.get('ROUTE',{}))==2,'DDOS_OVERLAY_PROJECTION_COUNT')
    def project(self,k,rows):
        # A failed overlay read must never loosen the original controller.
        # For this disabled-only revision the original raw view is safe.
        try:return self._project(k,rows)
        except (ValueError,KeyError,TypeError):
            self.rows={};self.j=None
            print('PEER_SYNC_REVIEW=R81_DDOS_OVERLAY_PROJECTION_DRIFT',flush=True)
            return rows
    def _project(self,k,rows):
        expected=self.rows.get(k,{})
        if not expected:return rows
        actual={r.get('.id'):r for r in rows if r.get('.id') in expected}
        need(set(actual)==set(expected) and sum(r.get('.id') in expected for r in rows)==len(expected),'DDOS_OVERLAY_MISSING')
        for i,r in actual.items():
            q=expected[i]
            need(c.disabled_flag(r)[0] is True and not p.switch_set(r,'dynamic') and not (k=='ROUTE' and p.switch_set(r,'active')),'DDOS_OVERLAY_INERT_DRIFT')
            for field,val in r.items():
                if field in ('packets','bytes','active','invalid','immediate-gw','inactive','scope','target-scope','connect'):continue
                if field in q:need(q[field]==val,'DDOS_OVERLAY_REDUCED_DRIFT')
        # Preserve ALL foreign objects, in their original order. The
        # controller keeps its existing NEW_ROUTING_CONFLICT predicate.
        return [r for r in rows if r.get('.id') not in expected]
    def result(self):
        if self.j:print(MARK+'='+json.dumps({'peer':PEER,'verified_inert_routes':2,'verified_inert_mangle':2,'admission':False,'writes':0},sort_keys=True),flush=True)
