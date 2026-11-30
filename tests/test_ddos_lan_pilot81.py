import base64, copy, unittest
from unittest.mock import Mock,patch
import source_ddos_lan_pilot81 as m
K=base64.b64encode(b'x'*32).decode()
ARGS=[K,K,'172.16.0.2/32','162.159.192.1',2408,50000,'LAN-ZONE','10.100.0.0/16','8.8.8.8']
TAG='g81dp12345678'
class TestLanPilot(unittest.TestCase):
    def setUp(self):
        self.items=m.plan(TAG,*ARGS);self.by={a['label']:a for a in self.items}
        self.j=dict(schema=1,route_mode=m.MODE,peer=m.c.PEER,binding='b',tag=TAG,args=ARGS[:],items=self.items,foreign_order={k:[] for k in m.c.MENUS},lease_attempted=False,lease_id=None,admitted=False)
        for i,a in enumerate(self.items):a['id']='*'+format(i+1,'X');a['attempted']=True
    def row(self,a,disabled='false'):
        return dict(a['match'],**{'.id':a['id'],'disabled':disabled})
    def lease(self,**kw):
        return dict({'list':TAG+'-lease','comment':TAG+'-lease','address':'8.8.8.8','dynamic':'true','disabled':'false','timeout':'00:00:54','.id':'*99'},**kw)
    def test_plan_exact_shared_lease_and_scope(self):
        for label in ('mark','guard','nat'):
            f=self.by[label]['match'];self.assertEqual(f['dst-address'],'8.8.8.8/32');self.assertEqual(f['dst-address-list'],TAG+'-lease')
            self.assertEqual((f['protocol'],f['dst-port'],f['src-address']),('tcp','443','10.100.0.0/16'))
        self.assertEqual(self.by['mark']['match']['in-interface'],'LAN-ZONE')
        self.assertEqual(self.by['guard']['match']['out-interface'],'!'+TAG+'w')
        self.assertFalse(any(a['match'].get('action')=='accept' for a in self.items))
    def test_mark_egress_guard_independent_of_expiry(self):
        f=self.by['mark-egress-guard']['match']
        self.assertEqual(f['routing-mark'],TAG+'t');self.assertEqual(f['action'],'drop');self.assertEqual(f['out-interface'],'!'+TAG+'w')
        self.assertNotIn('dst-address-list',f)
    def test_return_counter_never_accepts(self):
        f=self.by['return-counter']['match'];self.assertEqual(f['action'],'passthrough');self.assertEqual(f['src-port'],'443')
        self.assertEqual(f['connection-state'],'established')
    def test_ingress_guards(self):
        self.assertEqual(self.by['drop-warp-new']['match']['connection-state'],'invalid,new,untracked,related')
        self.assertEqual(self.by['drop-warp-other-lan']['match']['out-interface'],'!LAN-ZONE')
        self.assertEqual(self.by['drop-warp-unleased']['match']['dst-address-list'],'!'+TAG+'-lease')
    def test_shape_journal(self):
        m.validate(self.j,'b')
        self.by['mark']['match']['dst-port']='3478'
        with self.assertRaises(ValueError):m.validate(self.j,'b')
    def test_journal_binding(self):
        with self.assertRaises(ValueError):m.validate(self.j,'other')
    def test_lease_identity(self):
        self.assertTrue(m.lease_identity(self.j,self.lease(),60))
        for drift in ({'dynamic':'false'},{'timeout':'1m1s'},{'address':'8.8.8.0/24'},{'comment':'foreign'},{'timeout':'0s'},{'timeout':'never'},{'disabled':'true'}):
            self.assertFalse(m.lease_identity(self.j,self.lease(**drift),60))
    def test_lease_id_drift(self):
        self.j['lease_id']='*123'
        self.assertFalse(m.lease_identity(self.j,self.lease(),60))
    def test_lease_reject_second_entry(self):
        with patch.object(m.p,'rows',return_value=[self.lease(),self.lease()]),self.assertRaises(ValueError):m.lease_rows(Mock(),self.j)
    def test_grant_journal_before_write(self):
        journal=Mock()
        def call(w):
            self.assertTrue(self.j['lease_attempted']);journal.save.assert_called()
            self.assertIn('=timeout=60s',w)
        with patch.object(m,'lease_rows',side_effect=[[],[self.lease()]]):m.grant(self.j,journal,Mock(),call,60)
        self.assertEqual(self.j['lease_id'],'*99')
    def test_no_renewal(self):
        self.j['lease_attempted']=True;call=Mock()
        with self.assertRaises(ValueError):m.grant(self.j,Mock(),Mock(),call,60)
        call.assert_not_called()
    def test_expiry_clears_intent(self):
        self.j.update(lease_attempted=True,admitted=True,lease_id='*99')
        with patch.object(m,'lease_rows',return_value=[]):self.assertTrue(m.expire(self.j,Mock(),Mock(),2))
        self.assertFalse(self.j['lease_attempted']);self.assertFalse(self.j['admitted'])
    def test_revoke_only_exact_dynamic(self):
        self.j.update(lease_attempted=True,lease_id='*99')
        with patch.object(m,'lease_rows',side_effect=[[self.lease()],[]]):
            call=Mock();m.revoke(self.j,Mock(),Mock(),call);self.assertEqual(call.call_args.args[0],['/ip/firewall/address-list/remove','=.id=*99'])
    def test_revoke_reject_foreign(self):
        call=Mock()
        with patch.object(m,'lease_rows',return_value=[self.lease(comment='foreign')]),self.assertRaises(ValueError):m.revoke(self.j,Mock(),Mock(),call)
        call.assert_not_called()
    def test_active_and_disabled_identity(self):
        for a in self.items:
            self.assertTrue(m.identity(a,self.row(a)),a['label'])
            self.assertTrue(m.identity(a,self.row(a,'true')),a['label'])
    def test_negated_network_must_be_exact(self):
        a=self.by['drop-warp-other-net'];r=self.row(a);r['dst-address']='10.100.0.0/16'
        self.assertFalse(m.identity(a,r))
    def test_hidden_selector_rejected(self):
        a=self.by['mark'];r=self.row(a);r['connection-mark']='foreign'
        self.assertFalse(m.identity(a,r))
    def test_active_disabled_flag_variants(self):
        a=self.by['mark']
        for flag in ('false','no'):
            with patch.object(m.s,'row',return_value=self.row(a,flag)):m.checked(Mock(),a,False)
        with patch.object(m.s,'row',return_value=self.row(a,'true')),self.assertRaises(ValueError):m.checked(Mock(),a,False)
    def test_toggle_journal_before_write(self):
        a=self.by['mark'];journal=Mock()
        def call(w):
            self.assertEqual(self.j['toggle'],{'label':'mark','disabled':False})
            self.assertIn('=disabled=no',w)
        with patch.object(m.s,'row',side_effect=[self.row(a,'true'),self.row(a)]):m.toggle(self.j,journal,Mock(),call,a,False)
        self.assertNotIn('toggle',self.j)
    def test_dynamic_forward_reject_accept(self):
        row={'dynamic':'true','chain':'forward','action':'accept'}
        self.assertFalse(m.dynamic_safe([row],row,'forward',self.by,True))
        row['action']='drop';self.assertTrue(m.dynamic_safe([row],row,'forward',self.by,True))
    def test_dynamic_nat_single_source_only(self):
        row={'dynamic':'true','action':'masquerade','chain':'srcnat'}
        self.assertFalse(m.dynamic_safe([row],row,'srcnat',self.by,False))
        self.assertTrue(m.dynamic_safe([row],row,'srcnat',self.by,True))
        row['to-addresses']='1.1.1.1';self.assertFalse(m.dynamic_safe([row],row,'srcnat',self.by,True))
    def test_dynamic_mangle_non_bypass(self):
        row={'dynamic':'true','chain':'prerouting','action':'mark-routing'}
        self.assertFalse(m.dynamic_safe([row],row,'prerouting',self.by,True))
    def test_no_existing_target(self):
        with patch.object(m.p,'rows',return_value=[]):self.assertTrue(m.no_existing_candidate(Mock(),self.j))
        with patch.object(m.p,'rows',return_value=[{'dst-address':'8.8.8.8:443'}]),self.assertRaises(ValueError):m.no_existing_candidate(Mock(),self.j)
    def test_cleanup_withdraw_before_disabling(self):
        self.j.update(lease_attempted=True,lease_id='*99',admitted=True)
        events=[]
        def revoke(*a):events.append('revoke')
        def toggle(j,journal,reader,call,a,disabled):events.append(a['label']);self.assertTrue(disabled)
        with patch.object(m,'lease_rows',return_value=[self.lease()]),patch.object(m,'revoke',side_effect=revoke),patch.object(m,'toggle',side_effect=toggle),patch.object(m.s,'row',side_effect=lambda reader,a:self.row(a,'true') if a['label']!='drop-warp-other-net' else None),patch.object(m.s,'cleanup',side_effect=lambda *a:events.append('cleanup')):
            m.cleanup(self.j,Mock(),'b',Mock(),Mock())
        self.assertEqual(events[:2],['revoke','mark']);self.assertLess(events.index('warp'),events.index('input-guard'));self.assertEqual(events[-1],'cleanup')
    def test_cleanup_bad_lease_stops_admission_and_refuses_foreign_remove(self):
        self.j.update(lease_attempted=True,lease_id='*99',admitted=True)
        call=Mock()
        with patch.object(m,'lease_rows',return_value=[self.lease(dynamic='false')]),patch.object(m,'toggle') as toggle,self.assertRaises(ValueError):
            m.cleanup(self.j,Mock(),'b',Mock(),call)
        self.assertEqual(toggle.call_args.args[-2]['label'],'mark');call.assert_not_called()
if __name__=='__main__':unittest.main()
