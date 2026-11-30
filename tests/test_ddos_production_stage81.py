import base64,copy,unittest
from unittest.mock import Mock,patch
import source_ddos_production_stage81 as m
K=base64.b64encode(b'x'*32).decode()
ARGS=[K,K,'172.16.0.2/32','162.159.192.1',2408,50000,'LAN-ZONE','10.100.0.0/16','8.8.8.8']
TAG='g81dp12345678'
class TestProductionStage(unittest.TestCase):
    def setUp(self):
        self.items=m.plan(TAG,*ARGS);self.by={a['label']:a for a in self.items}
        self.j=dict(schema=1,route_mode='DISABLED_PRODUCTION_SHAPE',peer=m.c.PEER,binding='bound',tag=TAG,args=ARGS[:],items=copy.deepcopy(self.items),foreign_order={k:[] for k in m.c.MENUS})
    def row(self,a):
        return dict(a['match'],**{'.id':'*12','disabled':'true'})
    def test_scope(self):
        for label in ('guard','mark'):
            f=self.by[label]['match']
            self.assertEqual((f['in-interface'],f['src-address'],f['dst-address'],f['protocol'],f['dst-port'],f['dst-address-type']),('LAN-ZONE','10.100.0.0/16','8.8.8.8/32','tcp','443','!local'))
    def test_route_pair(self):
        r,b=[self.by[k]['match'] for k in ('route','blackhole')]
        self.assertEqual(r['routing-table'],b['routing-table']);self.assertEqual(r['dst-address'],b['dst-address'])
        self.assertEqual(r['gateway'],TAG+'w@main')
        self.assertEqual(b['blackhole'],'yes');self.assertGreater(int(b['distance']),int(r['distance']))
    def test_guard(self):
        g=self.by['guard']['match'];self.assertEqual(g['action'],'drop');self.assertEqual(g['out-interface'],'!'+TAG+'w')
        self.assertFalse(any(a['match'].get('action')=='accept' for a in self.items))
    def test_nat_scope(self):
        f=self.by['nat']['match'];self.assertEqual(f['out-interface'],TAG+'w');self.assertEqual(f['to-addresses'],'172.16.0.2');self.assertEqual(f['dst-port'],'443')
    def test_no_recursion(self):
        a=ARGS[:];a[-1]=a[3]
        with self.assertRaises(ValueError):m.plan(TAG,*a)
    def test_nonpublic_dest(self):
        a=ARGS[:];a[-1]='10.10.10.10'
        with self.assertRaises(ValueError):m.plan(TAG,*a)
    def test_wrong_binding(self):
        with self.assertRaises(ValueError):m.validate(self.j,'other')
    def test_tamper(self):
        m.validate(self.j,'bound')
        self.j['items'][-1]['match']['dst-port']='3478'
        with self.assertRaises(ValueError):m.validate(self.j,'bound')
    def test_positive_disabled_only(self):
        a=self.by['mark'];r=self.row(a)
        self.assertTrue(m.verified(a,r))
        r['disabled']='';self.assertTrue(m.verified(a,r))
        r.pop('disabled');self.assertFalse(m.verified(a,r))
        r['disabled']='false';self.assertFalse(m.verified(a,r))
    def test_hidden_selector(self):
        a=self.by['guard'];r=self.row(a);r['connection-mark']='foreign'
        self.assertFalse(m.verified(a,r))
    def test_disabled_route_not_active(self):
        a=self.by['route'];r=self.row(a);self.assertTrue(m.verified(a,r))
        r['active']='true';self.assertFalse(m.verified(a,r))
    def test_blackhole_positive(self):
        a=self.by['blackhole'];r=self.row(a);r['blackhole']=''
        self.assertTrue(m.verified(a,r))
        r['blackhole']='false';self.assertFalse(m.verified(a,r))
    def test_table_flag(self):
        a=self.by['table'];r=self.row(a);r['fib']=''
        self.assertTrue(m.verified(a,r))
        r.pop('fib');self.assertFalse(m.verified(a,r))
    def test_cleanup_refuses_enabled(self):
        a=self.j['items'][-1];a['attempted']=True;r=self.row(a);r['disabled']='false'
        call=Mock()
        with patch.object(m,'row',return_value=r),self.assertRaises(ValueError):m.cleanup(self.j,Mock(),'bound',Mock(),call)
        call.assert_not_called()
    def test_all_traffic_capable_adds_disabled(self):
        with patch.object(m.c,'rules',return_value=[]):
            for a in self.items:
                fields=m.add_fields(a,'test-private',Mock())
                if a['path']!=m.c.TABLE:self.assertEqual(fields['disabled'],'yes')
                else:self.assertNotIn('disabled',fields)
                if a['label']=='warp':self.assertNotIn('public-key',fields)
    def test_static_order_rejects_foreign_predecessor(self):
        a=self.by['mark'];a['id']='*12'
        rows=[{'.id':'*1','chain':'prerouting'},{'.id':'*12','chain':'prerouting'}]
        with patch.object(m.c,'rules',return_value=rows),self.assertRaises(ValueError):m.static_order(Mock(),[a])
    def test_mismatched_id(self):
        a=self.by['mark'];a['id']='*13';self.assertFalse(m.verified(a,self.row(a)))
if __name__=='__main__':unittest.main()
