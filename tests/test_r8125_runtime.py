import copy,importlib.util,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parents[1]
COMMON=HERE/'payload/opt/genius-fast77'
sys.path.insert(0,str(COMMON))
import port_runtime81 as p
import port_host81 as h
import r8125_router_intent as planner

class Peer:
    def __init__(self,v):
        self.v=v;self.data={k:[] for k in p.PATHS};self.n=0;self.j={'objects':[] if v==7 else {}}
        self.saved=None;self.writes=[];self.prepared=False;self.fail_kind=None
        self.engine=p.Runtime(self.j,self.save,self.read,self.call,lambda:None,self.lists,self.prepare,rules=lambda:[])
    def save(self):self.saved=copy.deepcopy(self.j)
    def read(self,k):return copy.deepcopy(self.data[k])
    def lists(self,name):return [r for r in self.read('LEASE') if r['list']==name]
    def prepare(self):self.prepared=True
    def call(self,w):
        assert p.permit(self.j,w),w
        self.writes.append(w);k,op=next((k,op) for k,path in p.PATHS.items() for op in ('add','remove','set') if w[0]==path+op)
        f=dict(x[1:].split('=',1) for x in w[1:]);f={k:'true' if v=='yes' else 'false' if v=='no' else v for k,v in f.items()}
        if k=='LEASE':assert self.prepared
        if op=='add':
            self.n+=1;f.update({'.id':'*'+format(self.n,'X'),'dynamic':'true' if k=='LEASE' else 'false'})
            if k=='ROUTE':f['active']='false'
            if k=='LEASE':f['timeout']='15m'
            self.data[k].append(f)
        elif op=='set':
            r=next(r for r in self.data[k] if r['.id']==f['.id']);r.update(f)
            if k=='ROUTE':r['active']='true'
        else:self.data[k]=[r for r in self.data[k] if r['.id']!=f['.id']]
        if self.fail_kind==(k,op):self.fail_kind=None;raise ConnectionError()
    def draft(self):
        d=planner.intent(self.v,'a'*64,'10.253.246.2' if self.v==7 else '10.253.247.2','34.2.142.71',[('bridge','192.168.10.0/24')],[])
        # Use representative static coverage to exercise the transaction engine.
        d['timed_static_admission_prefixes']=('8.8.8.0/24','9.9.9.0/24')
        return d

class Runtime(unittest.TestCase):
    def test_live_lease_and_independent_withdraw_both_versions(self):
        for v in (6,7):
            r=Peer(v);draft=r.draft()
            r.data['MANGLE'].append({'.id':'*AA','comment':'old','action':'mark-routing'})
            self.assertTrue(r.engine.sync(v,draft))
            self.assertTrue(r.prepared);self.assertEqual(len(r.data['LEASE']),2)
            self.assertEqual(r.engine.project(r.engine.rows())['MANGLE'],[{'.id':'*AA','comment':'old','action':'mark-routing'}])
            self.assertTrue(all(a['row'].get('disabled','false')=='false' for a in r.j['port81']['objects']))
            n=len(r.writes);r.engine.sync(v,draft);self.assertEqual(len(r.writes),n)
            r.engine.withdraw();self.assertNotIn('port81',r.j)
            self.assertFalse(r.data['LEASE']);self.assertEqual(len(r.data['MANGLE']),1)
    def test_pending_add_resolves_exactly_then_resumes(self):
        r=Peer(7);r.fail_kind=('MANGLE','add')
        with self.assertRaises(ConnectionError):r.engine.sync(7,r.draft())
        self.assertEqual(r.j['port81']['pending']['op'],'add')
        self.assertTrue(r.engine.sync(7,r.draft()))
        self.assertEqual(r.j['port81']['phase'],'ACTIVE')
    def test_pending_enable_resolves(self):
        r=Peer(6);r.fail_kind=('ROUTE','set')
        with self.assertRaises(ConnectionError):r.engine.sync(6,r.draft())
        self.assertTrue(r.engine.sync(6,r.draft()))
    def test_foreign_tag_or_lease_never_adopted(self):
        r=Peer(7);r.engine.sync(7,r.draft())
        r.data['MANGLE'].append({'.id':'*BB','comment':r.j['port81']['tag']+'-foreign'})
        with self.assertRaisesRegex(ValueError,'PORT_FOREIGN_TAG'):r.engine.withdraw()
    def test_port_route_mark_requires_current_lease(self):
        d=Peer(7).draft()
        for a in p.desired(d):
            if a['kind']=='MANGLE' and a['fields']['action']=='mark-routing':
                self.assertEqual(a['fields']['dst-address-list'],d['lease_list'])
    def test_unauthorized_route_enable_refused(self):
        r=Peer(7)
        self.assertFalse(p.permit(r.j,['/ip/route/set','=.id=*1','=disabled=no']))
class Host(unittest.TestCase):
    def test_multi_peer_lease_and_timeout(self):
        a={'10.253.247.2':'ppp0','10.253.247.3':'ppp1'}
        s=h.ready_batch(6,a)
        self.assertIn('"ppp0" . 10.253.247.2 timeout 900s',s)
        self.assertIn('"ppp1" . 10.253.247.3 timeout 900s',s)
        el=[{'elem':{'val':{'concat':[d,k]},'timeout':900000,'expires':800000}} for k,d in a.items()]
        self.assertEqual(h.coverage(6,el),a)
        with self.assertRaises(ValueError):h.ready_batch(7,{'10.253.247.2':'g-auto-v7'})
    def test_static_shape_not_projection_wildcard(self):
        rs=[{'set':{'name':'r8125_ports','elem':[3478,5222],'handle':1}},
            {'set':{'name':'r8125_ready','elem':[{'elem':{'val':'10.253.246.2'}}],'handle':2}}]
        ref=h.canonical(rs)
        rs[1]['set']['elem']=[]
        self.assertEqual(h.canonical(rs),ref)
        rs[0]['set']['elem']=[3478]
        self.assertNotEqual(h.canonical(rs),ref)
    def test_fasttrack_ingress_order(self):
        spec=importlib.util.spec_from_file_location('fast_runtime81',COMMON/'fast77.py')
        fast=importlib.util.module_from_spec(spec);spec.loader.exec_module(fast)
        t=fast.draft(6,['ppp0','ppp1'],port=True)
        self.assertLess(t.index('ip saddr != @ready drop'),t.index('R8125-PORT-INGRESS'))
        self.assertLess(t.index('R8125-PORT-INGRESS'),t.index('ip daddr != @targets drop'))
        self.assertIn('ct mark 0x47373101 flow add',t)
        self.assertNotIn('R8125-PORT-INGRESS',fast.draft(7,['g-auto-v7'],port=True))
if __name__=='__main__':unittest.main()
