import unittest
import r8125_port_policy as p

class PortPolicyTest(unittest.TestCase):
    def select(self, proto='udp', dest='8.8.8.8', port=3478, **kw):
        opt=dict(endpoint='34.2.142.71', ready=True, lan=True)
        opt.update(kw)
        return p.selected(proto,dest,port,**opt)

    def test_exact_ports_both_protocols_and_unknown_destinations(self):
        self.assertEqual(p.PORTS, (88,434,3478,3479,3480,3482,3484,3544,4244,5060,5061,5064,5190,5222,5223,5228,5229,5230,5242,5246,5247,5282,5349,5552,6587,7777,8191,8199,8222,8443,8883,9344,9665,9785,27526,34784,35393,35574,36535,40002,40003,40005,40007,40008,40012,40317,41107,41260,41285,43984,45395,46416,47811,48157,49207,49984,50318,50927,51727,53297,54005,54106,55607,56110,57604,57915,59234,60198,60312,62334,63339))
        self.assertEqual(len(p.PORTS),len(set(p.PORTS)))
        for proto in p.PROTOCOLS:
            for dst in ('8.8.8.8','1.1.1.1','208.67.222.222'):
                for port in p.PORTS:
                    self.assertTrue(self.select(proto,dst,port))
            for port in range(65536):
                self.assertEqual(self.select(proto,port=port),port in p.PORTS)
    def test_feed_additive(self):
        for proto in p.PROTOCOLS:
            self.assertTrue(self.select(proto,port=443,feed=['8.8.8.0/24']))
            self.assertFalse(self.select(proto,port=443))
    def test_no_local_management_or_foreign_route_capture(self):
        for dst in ('34.2.142.71','10.253.246.1','10.253.247.1','192.168.1.1',
                    '172.16.0.1','100.64.0.1','127.0.0.1','169.254.1.1',
                    '224.0.0.1','192.0.2.11','0.0.0.1','240.0.0.1'):
            self.assertFalse(self.select(dest=dst,feed=[dst+'/32']))
        self.assertFalse(self.select(local=True))
        self.assertFalse(self.select(local_networks=['8.8.8.0/24']))
        self.assertFalse(self.select(foreign_routes=['8.0.0.0/8']))
    def test_gate(self):
        self.assertFalse(self.select(ready=False))
        self.assertFalse(self.select(paused=True))
        self.assertFalse(self.select(lan=False))
        self.assertFalse(self.select(proto='icmp'))
        for bad in (-1,65536,True,'3478'):
            with self.assertRaises(ValueError):self.select(port=bad)
        with self.assertRaises(ValueError):self.select(foreign_routes=['0.0.0.0/0'])
        with self.assertRaises(ValueError):self.select(endpoint='10.0.0.1')
        with self.assertRaises(ValueError):self.select(dest='2001:4860:4860::8888')
    def test_no_observation_state(self):
        original=p.intent()
        for i in range(1,255):
            self.select(dest='8.8.8.'+str(i))
        self.assertEqual(p.intent(),original)
        self.assertFalse(original['learn_destination_ips'])
        self.assertFalse(original['persist_observed_destination_ips'])
        self.assertFalse(original['application_filter'])
        self.assertFalse(original['live_activation'])

class SourcePreflightTest(unittest.TestCase):
    def test_journal_shape_and_pending_rejection(self):
        import source_port_preflight81 as s
        bid='a'*64
        j=dict(binding=bid,ip='10.253.246.2',state='OWNED',pending=None,
               lan_scope={'list':'LAN'},peer={'allowed-address':'10.253.246.1/32,8.8.8.8/32'},
               objects=[{'kind':'MANGLE'},{'kind':'ROUTE'}],fasttrack={})
        self.assertEqual(s.v7_summary(j,bid,j['ip'])['owned_routes'],1)
        j['pending']={'kind':'ADD'}
        with self.assertRaisesRegex(ValueError,'V7_JOURNAL_NOT_CLEAN'):
            s.v7_summary(j,bid,j['ip'])
        v6=dict(binding=[2,'name','transport','identity','board'],pending=None,
                scope=[['bridge','192.168.1.0/24']],objects={
                    'route':{'path':'/ip/route/'},'mangle':{'path':'/ip/firewall/mangle/'}})
        self.assertEqual(s.v6_summary(v6,2)['scoped_lan_entries'],1)
        with self.assertRaisesRegex(ValueError,'V6_JOURNAL_NOT_CLEAN'):
            s.v6_summary(v6,3)
    def test_pre_r67_legacy_scope_matches_production_fallback(self):
        import source_port_preflight81 as s
        bid='a'*64
        owned=[{'kind':'MANGLE','fields':{'in-interface-list':'LAN',
                'chain':'prerouting','action':action,'protocol':proto}}
               for action in ('mark-connection','mark-routing')
               for proto in ('tcp','udp')]
        j=dict(binding=bid,ip='10.253.246.2',state='OWNED',pending=None,
               peer={'allowed-address':'10.253.246.1/32,8.8.8.8/32'},
               objects=owned+[{'kind':'ROUTE'}],fasttrack=None)
        result=s.v7_summary(j,bid,j['ip'])
        self.assertEqual(result['scope'],'lan-list')
        self.assertTrue(result['legacy_scope_inferred_from_owned_rules'])
        for scope in (None,{}, {'list':'WAN'}):
            with self.assertRaisesRegex(ValueError,'V7_LAN_SCOPE'):
                s.v7_summary(dict(j,lan_scope=scope),bid,j['ip'])
        with self.assertRaisesRegex(ValueError,'V7_LEGACY_SCOPE_OWNERSHIP'):
            s.v7_summary(dict(j,objects=j['objects'][1:]),bid,j['ip'])
        owned[0]['fields']['in-interface-list']='WAN'
        with self.assertRaisesRegex(ValueError,'V7_LEGACY_SCOPE_OWNERSHIP'):
            s.v7_summary(j,bid,j['ip'])
        explicit=dict(j,lan_scope={'interfaces':['bridge'],'sources':{'bridge':['192.168.1.0/24']}})
        self.assertFalse(s.v7_summary(explicit,bid,j['ip'])['legacy_scope_inferred_from_owned_rules'])
    def test_host_prefix_only_fence_detection(self):
        import source_port_preflight81 as s
        def rule(comment,chain,sets,drop=False):
            expr=[{'match':{'right':'@'+name}} for name in sets]
            if drop: expr.append({'drop':None})
            return {'rule':{'comment':comment,'chain':chain,'expr':expr}}
        v7=[rule(x,'forward',['r55_sources','r55_destinations']) for x in
            ('GENIUS-R55-NEW','GENIUS-R55-RETRY')]
        v6=[rule(x,'forward',['bound','ready','targets']) for x in
            ('R71-NEW','R71-OUT','R71-BACK')]
        v6.append(rule('FAST','r77_ingress',['targets'],True))
        self.assertFalse(s.host_shape(v7,v6)['port_admission_activation_proven'])
        with self.assertRaisesRegex(ValueError,'V6_FASTPATH_TARGET_FENCE_NOT_FOUND'):
            s.host_shape(v7,v6[:-1])

if __name__=='__main__':
    unittest.main()
