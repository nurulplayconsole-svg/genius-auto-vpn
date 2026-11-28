import ipaddress
import unittest
from copy import deepcopy
import r8125_router_intent as r
import r8125_port_policy as p
import source_port_router81 as s

class RouterIntentTest(unittest.TestCase):
    def test_exact_resource_ports_inert_and_separate_routes(self):
        for version in (6,7):
            plan=r.intent(version,'a'*64,'10.253.246.2' if version==7 else '10.253.247.2',
                          '34.2.142.71',[('bridge','192.168.10.0/24')],['9.9.9.0/24'])
            self.assertFalse(plan['execute'])
            self.assertTrue(plan['existing_prefix_path_unchanged'])
            tag=plan['separate_mark']
            route=[f for k,f in plan['resources'] if k=='ROUTE']
            self.assertEqual(len(route),1);self.assertEqual(route[0]['dst-address'],'0.0.0.0/0')
            self.assertEqual(route[0]['routing-table' if version==7 else 'routing-mark'],tag)
            self.assertNotEqual(tag,'main')
            self.assertTrue(all(f['disabled']=='true' for k,f in plan['resources'] if k!='TABLE'))
            for proto in p.PROTOCOLS:
                marks=[f for k,f in plan['resources'] if k=='MANGLE' and f['action']=='mark-connection' and f['protocol']==proto]
                ports=[int(a) for f in marks for a in f['dst-port'].split(',')]
                self.assertEqual(ports,list(p.PORTS))
                self.assertTrue(all(len(f['dst-port'].split(','))<=12 for f in marks))
                self.assertTrue(all(f['connection-mark']=='no-mark' and f['connection-state']=='new'
                                    and f['dst-address-list']==plan['lease_list'] and f['in-interface']=='bridge'
                                    and f['src-address']=='192.168.10.0/24' and f['dst-address-type']=='!local' for f in marks))
            allowed=[ipaddress.IPv4Network(x) for x in plan['timed_static_admission_prefixes']]
            cuts=[ipaddress.IPv4Network(x) for x in plan['protected_networks']]
            self.assertFalse(any(n.overlaps(c) for n in allowed for c in cuts))
            self.assertEqual(sum(n.num_addresses for n in allowed+cuts),2**32)
            for dest,match in [('8.8.8.8',True),('34.2.142.71',False),('9.9.9.9',False),('192.168.1.1',False),('10.253.246.1',False)]:
                self.assertEqual(any(ipaddress.IPv4Address(dest) in n for n in allowed),match)
            self.assertEqual(sum(k=='NAT' for k,f in plan['resources']),2 if version==7 else 0)
    def test_foreign_route_only_exact_owned_ignored(self):
        routes=[{'.id':'*1','dst-address':'8.8.8.0/24'}, {'.id':'*2','dst-address':'9.9.9.0/24','active':'false'},
                {'.id':'*3','dst-address':'0.0.0.0/0'}, {'.id':'*4','dst-address':'1.1.1.1/32','disabled':'true'}]
        self.assertEqual(r.foreign_exclusions(routes,{'*1'},[{'address':'192.168.1.1/24'}]),('9.9.9.0/24','192.168.1.0/24'))
    def test_foreign_rule_source_slice_and_destination_preserved(self):
        scopes=[('bridge','192.168.1.0/24')]
        rules=[{'action':'lookup','src-address':'192.168.1.10/32','table':'other'},
               {'action':'lookup','dst-address':'8.8.4.0/24','table':'other'},
               {'action':'lookup','src-address':'192.168.2.0/24','table':'other'}]
        actual,exclusions,sourcecuts,foreign=r.preserve_rules(scopes,rules)
        self.assertEqual((exclusions,sourcecuts,foreign),(('8.8.4.0/24',),1,2))
        self.assertEqual(sum(ipaddress.IPv4Network(x).num_addresses for _,x in actual),255)
        self.assertFalse(any(ipaddress.IPv4Address('192.168.1.10') in ipaddress.IPv4Network(x) for _,x in actual))
        with self.assertRaisesRegex(ValueError,'FOREIGN_POLICY_COVERS_LAN'):
            r.preserve_rules(scopes,[{'action':'lookup','table':'other'}])
    def test_fasttrack_review(self):
        args=(7,'a'*64,'10.253.246.2','34.2.142.71',[('bridge','192.168.10.0/24')],[])
        self.assertTrue(r.intent(*args,fasttrack={'connection-mark':'!g47-test'})['fasttrack_change_required'])
        self.assertFalse(r.intent(*args,fasttrack={'connection-mark':'no-mark'})['fasttrack_change_required'])
        with self.assertRaisesRegex(ValueError,'FOREIGN_CONNECTION_MARK'):
            r.intent(*args,fasttrack={'connection-mark':'!g47-test'},other_marking=True)
    def test_v7_positive_wan_and_lan(self):
        rows={'LIST':[{'list':'LAN','interface':'bridge'},{'list':'WAN','interface':'ether1'}],
              'ADDR':[{'address':'192.168.1.1/24','interface':'bridge','dynamic':'false'},
                      {'address':'100.64.2.2/24','interface':'ether1','dynamic':'true'}],
              'ROUTE':[{'dst-address':'0.0.0.0/0','active':'true','routing-table':'main','gateway':'100.64.2.1','immediate-gw':'100.64.2.1%ether1'}]}
        topo={'R67_IF':[{'name':'bridge','running':'true','type':'bridge'},{'name':'ether1','running':'true','type':'ether'}],
              'R67_DHCPC':[{'interface':'ether1'}],'R67_BRIDGE':[],
              'R67_VRF':[{'name':'main','interfaces':'all'}]}
        self.assertEqual(r.scopes_v7(rows,topo,{'list':'LAN'}),(('bridge','192.168.1.0/24'),))
        explicit={'interfaces':['bridge'],'sources':{'bridge':['192.168.1.0/24']}}
        self.assertEqual(r.scopes_v7(rows,topo,explicit),(('bridge','192.168.1.0/24'),))
        bad=deepcopy(rows);bad['LIST'].append({'list':'LAN','interface':'ether1'})
        with self.assertRaisesRegex(ValueError,'V7_LAN_WAN_OVERLAP'):r.scopes_v7(bad,topo,{'list':'LAN'})
        bad=deepcopy(rows);bad['ROUTE'][0]['gateway']='unknown';bad['ROUTE'][0]['immediate-gw']='unknown'
        with self.assertRaisesRegex(ValueError,'V7_WAN_PROOF'):r.scopes_v7(bad,topo,{'list':'LAN'})
    def test_large_legacy_lan_list_proven_l2_members(self):
        members=['bridge-LAN']+['ether'+str(i) for i in range(2,18)]
        rows={'LIST':[{'list':'LAN','interface':x} for x in members]+[
                      {'list':'LAN','interface':'*A'},{'list':'WAN','interface':'ether1'}],
              'ADDR':[{'address':'192.168.1.1/24','interface':'bridge-LAN','dynamic':'false'},
                      {'address':'100.64.2.2/24','interface':'ether1','dynamic':'true'}],
              'ROUTE':[{'dst-address':'0.0.0.0/0','active':'true','routing-table':'main','gateway':'100.64.2.1','immediate-gw':'100.64.2.1%ether1'}]}
        topo={'R67_IF':[{'name':i,'running':'true','type':'bridge' if i=='bridge-LAN' else 'ether'} for i in members+['ether1']],
              'R67_DHCPC':[{'interface':'ether1'}],
              'R67_BRIDGE':[{'interface':i,'bridge':'bridge-LAN'} for i in members[1:]],
              'R67_VRF':[{'name':'main','interfaces':'all'}],
              'R8125_LIST':[dict(x,invalid='true' if x['interface']=='*A' else 'false') for x in rows['LIST']]}
        self.assertEqual(r.scopes_v7(rows,topo,{'list':'LAN'}),(('bridge-LAN','192.168.1.0/24'),))
        bad=deepcopy(topo);bad['R8125_LIST'][-2]['invalid']='false'
        with self.assertRaisesRegex(ValueError,'V7_LIST_REFERENCE_UNRESOLVED'):
            r.scopes_v7(rows,bad,{'list':'LAN'})
        bad=deepcopy(topo);bad['R67_DHCPC'].append({'interface':'ether2'})
        with self.assertRaisesRegex(ValueError,'V7_LAN_WAN_OVERLAP'):
            r.scopes_v7(rows,bad,{'list':'LAN'})
        bad=deepcopy(topo);bad['R67_BRIDGE'][0]['bridge']='unknown'
        with self.assertRaisesRegex(ValueError,'V7_BRIDGE_REFERENCE_REVIEW'):
            r.scopes_v7(rows,bad,{'list':'LAN'})
        bad=deepcopy(topo);bad['R8125_LIST'].pop()
        with self.assertRaisesRegex(ValueError,'V7_LIST_DRIFT'):
            r.scopes_v7(rows,bad,{'list':'LAN'})
    def test_named_selector_api_only_and_extended_legacy_limit(self):
        self.assertTrue(r.name('LAN অফিস'))
        self.assertTrue(r.name('LAN,other'))
        for bad in ('!LAN','*1','LAN\nother',''):
            self.assertFalse(r.name(bad))
        devs=['LAN'+str(i) for i in range(12)]
        rows={'LIST':[{'list':'LAN','interface':i} for i in devs]+[{'list':'WAN','interface':'WAN'}],
              'ADDR':[{'address':'192.168.'+str(i)+'.1/24','interface':d,'dynamic':'false'} for i,d in enumerate(devs)]+[
                  {'address':'100.64.2.2/24','interface':'WAN','dynamic':'true'}],
              'ROUTE':[{'dst-address':'0.0.0.0/0','active':'true','routing-table':'main','gateway':'100.64.2.1','immediate-gw':'100.64.2.1%WAN'}]}
        topo={'R67_IF':[{'name':i,'running':'true','type':'ether'} for i in devs+['WAN']],
              'R67_DHCPC':[{'interface':'WAN'}],'R67_BRIDGE':[], 'R67_VRF':[{'name':'main','interfaces':'all'}]}
        self.assertEqual(len(r.scopes_v7(rows,topo,{'list':'LAN'})),12)
        with self.assertRaisesRegex(ValueError,'V7_EXPLICIT_SCOPE_COUNT'):
            r.scopes_v7(rows,topo,{'interfaces':devs})
    def test_full_interface_id_inventory_resolves_existing_and_orphan_members(self):
        rows={'LIST':[{'list':'LAN','interface':'*B'},{'list':'LAN','interface':'*FF'},
                      {'list':'WAN','interface':'*A'}],
              'ADDR':[{'address':'192.168.1.1/24','interface':'*B','dynamic':'false'},
                      {'address':'100.64.2.2/24','interface':'*A','dynamic':'true'}],
              'ROUTE':[{'dst-address':'0.0.0.0/0','active':'true','routing-table':'main',
                        'gateway':'100.64.2.1','immediate-gw':'100.64.2.1%*A'}]}
        topo={'R67_IF':[{'name':'LAN,bridge','running':'true','type':'bridge'},
                        {'name':'ether1','running':'true','type':'ether'}],
              'R67_VRF':[{'name':'main','interfaces':'all'}],
              'R67_BRIDGE':[],'R67_DHCPC':[{'interface':'*A'}]}
        topo['R8125_IF_ID']=[dict(topo['R67_IF'][0],**{'.id':'*B'}),
                             dict(topo['R67_IF'][1],**{'.id':'*A'})]
        topo['R8125_LIST']=deepcopy(rows['LIST'])
        info={}
        self.assertEqual(r.scopes_v7(rows,topo,{'list':'LAN'},info),
                         (('LAN,bridge','192.168.1.0/24'),))
        self.assertEqual(info['resolved_id_members'],2)
        self.assertEqual(info['orphan_id_members'],1)
        self.assertEqual(info['literal_comma_members'],1)
        bad=deepcopy(topo);bad['R8125_IF_ID'][0]['name']='other'
        with self.assertRaisesRegex(ValueError,'V7_INTERFACE_SNAPSHOT_DRIFT'):
            r.scopes_v7(rows,bad,{'list':'LAN'})
        bad=deepcopy(rows);bad['LIST'].append({'list':'LAN','interface':'*A'})
        badtopo=deepcopy(topo);badtopo['R8125_LIST']=bad['LIST']
        with self.assertRaisesRegex(ValueError,'V7_LAN_WAN_OVERLAP'):
            r.scopes_v7(bad,badtopo,{'list':'LAN'})
        bad=deepcopy(rows);bad['ADDR'][0]['interface']='*FF'
        with self.assertRaisesRegex(ValueError,'V7_LAN_SOURCE'):
            r.scopes_v7(bad,topo,{'list':'LAN'})
    def test_unresolved_addresses_remain_protected_not_lan_sources(self):
        rows={'LIST':[{'list':'LAN','interface':'bridge'},{'list':'WAN','interface':'ether1'}],
              'ADDR':[{'address':'192.168.1.1/24','interface':'bridge','dynamic':'false'},
                      {'address':'100.64.2.2/24','interface':'ether1','dynamic':'true'},
                      {'address':'9.9.9.1/24','interface':'*FA','dynamic':'false'}],
              'ROUTE':[{'dst-address':'0.0.0.0/0','active':'true','routing-table':'main',
                        'gateway':'100.64.2.1','immediate-gw':'100.64.2.1%ether1'}]}
        topo={'R67_IF':[{'name':'bridge','running':'true','type':'bridge'},
                        {'name':'ether1','running':'true','type':'ether'}],
              'R67_VRF':[{'name':'main','interfaces':'all'}],
              'R67_BRIDGE':[],'R67_DHCPC':[{'interface':'ether1'}]}
        info={}
        self.assertEqual(r.scopes_v7(rows,topo,{'list':'LAN'},info),(('bridge','192.168.1.0/24'),))
        self.assertEqual(info['protected_unresolved_addresses'],1)
        self.assertIn('9.9.9.0/24',r.foreign_exclusions(rows['ROUTE'],set(),rows['ADDR']))
        bad=deepcopy(rows)
        bad['ADDR'][-1]['address']='100.64.2.5/24'
        bad['ROUTE'][0].pop('immediate-gw')
        with self.assertRaisesRegex(ValueError,'V7_UNKNOWN_ADDRESS_WAN_OVERLAP'):
            r.scopes_v7(bad,topo,{'list':'LAN'})
    def test_actual_bridge_mapping_and_down_interface(self):
        rows={'LIST':[{'list':'LAN','interface':n} for n in ('bridge','ether2','ether3')]+[{'list':'WAN','interface':'ether1'}],
              'ADDR':[{'address':'192.168.1.1/24','interface':'ether2','dynamic':'false'},
                      {'address':'192.168.5.1/24','interface':'ether3','dynamic':'false'},
                      {'address':'100.64.2.2/24','interface':'ether1','dynamic':'true'}],
              'ROUTE':[{'dst-address':'0.0.0.0/0','active':'true','routing-table':'main','gateway':'100.64.2.1','immediate-gw':'100.64.2.1%ether1'}]}
        topo={'R67_IF':[{'name':n,'running':'false' if n=='ether3' else 'true','type':'bridge' if n=='bridge' else 'ether'}
                        for n in ('bridge','ether1','ether2','ether3')],
              'R67_VRF':[{'name':'main','interfaces':'all'}],
              'R67_BRIDGE':[{'interface':'ether2','bridge':'bridge'}],'R67_DHCPC':[{'interface':'ether1'}]}
        topo['R8125_ADDR']=[dict(a,**{'actual-interface':'bridge' if a['interface']=='ether2' else a['interface']}) for a in rows['ADDR']]
        info={}
        self.assertEqual(r.scopes_v7(rows,topo,{'list':'LAN'},info),(('bridge','192.168.1.0/24'),))
        self.assertEqual(info['actual_interface_address_mappings'],1)
        self.assertEqual(info['skipped_down_interfaces'],1)
        bad=deepcopy(topo);bad['R8125_ADDR'][0]['address']='192.168.2.1/24'
        with self.assertRaisesRegex(ValueError,'V7_ADDRESS_SNAPSHOT_DRIFT'):
            r.scopes_v7(rows,bad,{'list':'LAN'})
        bad=deepcopy(topo);bad['R67_IF'][0]['type']='pppoe-in'
        info={}
        with self.assertRaisesRegex(ValueError,'V7_LAN_INTERFACE_REVIEW'):
            r.scopes_v7(rows,bad,{'list':'LAN'},info)
        self.assertEqual(info['scope_blocked']['type'],'pppoe-in')
    def test_legacy_foreign_wireguard_is_not_new_lan_ingress(self):
        rows={'LIST':[{'list':'LAN','interface':x} for x in ('bridge','remote-wg')]+[{'list':'WAN','interface':'ether1'}],
              'ADDR':[{'address':'192.168.1.1/24','interface':'bridge','dynamic':'false'},
                      {'address':'100.64.2.2/24','interface':'ether1','dynamic':'true'},
                      {'address':'10.20.30.1/32','interface':'remote-wg','dynamic':'false'}],
              'ROUTE':[{'dst-address':'0.0.0.0/0','active':'true','routing-table':'main',
                        'gateway':'100.64.2.1','immediate-gw':'100.64.2.1%ether1'},
                       {'dst-address':'9.9.9.0/24','gateway':'remote-wg'}]}
        topo={'R67_IF':[{'name':n,'running':'true','type':t} for n,t in
                        [('bridge','bridge'),('ether1','ether'),('remote-wg','wg')]],
              'R67_VRF':[{'name':'main','interfaces':'all'}],
              'R67_BRIDGE':[],'R67_DHCPC':[{'interface':'ether1'}]}
        info={}
        self.assertEqual(r.scopes_v7(rows,topo,{'list':'LAN'},info),(('bridge','192.168.1.0/24'),))
        self.assertEqual(info['skipped_foreign_wireguard_interfaces'],1)
        protected=r.foreign_exclusions(rows['ROUTE'],set(),rows['ADDR'])
        self.assertIn('10.20.30.1/32',protected)
        self.assertIn('9.9.9.0/24',protected)
        draft=r.intent(7,'a'*64,'10.253.246.2','34.2.142.71',(('bridge','192.168.1.0/24'),),protected)
        self.assertTrue(all(f['in-interface']=='bridge' for k,f in draft['resources'] if k=='MANGLE'))
        self.assertTrue(all(not ipaddress.IPv4Address('9.9.9.1') in ipaddress.IPv4Network(n) for n in draft['timed_static_admission_prefixes']))
        with self.assertRaisesRegex(ValueError,'V7_LAN_INTERFACE_REVIEW'):
            r.scopes_v7(rows,topo,{'interfaces':['remote-wg']})
        bad=deepcopy(rows);bad['ADDR'][-1]['address']='10.20.30.1/24'
        with self.assertRaisesRegex(ValueError,'V7_LAN_INTERFACE_REVIEW'):
            r.scopes_v7(bad,topo,{'list':'LAN'})
        bad=deepcopy(rows);bad['LIST']=[x for x in bad['LIST'] if x['interface']!='bridge']
        with self.assertRaisesRegex(ValueError,'V7_SCOPE_LIMIT'):
            r.scopes_v7(bad,topo,{'list':'LAN'})
        bad=deepcopy(rows);bad['LIST'].append({'list':'WAN','interface':'remote-wg'})
        with self.assertRaisesRegex(ValueError,'V7_LAN_WAN_OVERLAP'):
            r.scopes_v7(bad,topo,{'list':'LAN'})
        bad=deepcopy(rows);btopo=deepcopy(topo)
        for a in bad['ADDR']+bad['LIST']:
            if a['interface']=='remote-wg':a['interface']=r.WG
        btopo['R67_IF'][-1]['name']=r.WG
        with self.assertRaisesRegex(ValueError,'V7_LAN_WAN_OVERLAP'):
            r.scopes_v7(bad,btopo,{'list':'LAN'})

    def test_write_rejected(self):
        with self.assertRaisesRegex(ValueError,'READ_ONLY_API_WRITE_REFUSED'):
            s.forbid_write(['/ip/route/add'])

if __name__=='__main__':unittest.main()
