"""Regression from a legacy LAN containing physical bridge ports only."""
import unittest
from copy import deepcopy
import importlib.util
from pathlib import Path
import r8125_router_intent as planner

P=Path(__file__).resolve().parents[1]/'payload/opt/genius-fast77/r8125_router_intent.py'
spec=importlib.util.spec_from_file_location('production_bridge_planner',P)
live=importlib.util.module_from_spec(spec);spec.loader.exec_module(live)

def fixture():
    children=['ether'+str(i) for i in range(2,17)]
    unused=['sfp-sfpplus1','sfp-sfpplus2']
    master='LAN-ZONE';wan='UP-LINK';remote='back-to-home-vpn'
    lan=children+unused+[remote]
    records=[{'name':x,'type':t,'running':'false' if x in unused+children[-2:] else 'true','disabled':'false'} for x,t in
             [(n,'ether') for n in children+unused+[wan]]+[(master,'bridge'),(remote,'wg'),('wg2','wg'),(planner.WG,'wg')]]
    rows={'LIST':[{'list':'LAN','interface':x} for x in lan]+[{'list':'WAN','interface':wan}],
          'ADDR':[{'address':a,'interface':i,'dynamic':d,'disabled':'false','.id':f'*{k:X}'} for k,(a,i,d) in enumerate([
            ('192.168.100.12/24',wan,'false'),('10.100.0.1/16','ether2','false'),
            ('10.10.10.20/32','wg2','false'),('192.168.216.1/24',remote,'true'),
            ('10.253.246.7/32',planner.WG,'false')],1)],
          'ROUTE':[{'dst-address':'0.0.0.0/0','active':'true','routing-table':'main','gateway':'192.168.100.1','immediate-gw':'192.168.100.1%UP-LINK'}]}
    topo={'R67_IF':records,'R8125_IF_ID':[dict(r,**{'.id':f'*{k:X}'}) for k,r in enumerate(records,100)],
          'R67_DHCPC':[],'R67_VRF':[{'name':'main','interfaces':'all'}],
          'R67_BRIDGE':[{'interface':i,'bridge':master,'invalid':'false','disabled':'false'} for i in children],
          'R8125_LIST':deepcopy(rows['LIST']),
          'R8125_ADDR':[dict(a,**{'actual-interface':master if a['interface']=='ether2' else a['interface']}) for a in rows['ADDR']]}
    return rows,topo

class BridgeMasterTest(unittest.TestCase):
    def test_full_readback_infers_only_l3_bridge(self):
        for p in (planner,live):
            with self.subTest(p=p.__name__):
                rows,t=fixture();info={};before=deepcopy((rows,t))
                self.assertEqual(p.scopes_v7(rows,t,{'list':'LAN'},info,allow_inferred=True),(('LAN-ZONE','10.100.0.0/16'),))
                self.assertEqual((info['inferred_bridge_masters'],info['actual_interface_address_mappings'],info['skipped_foreign_wireguard_interfaces']),(1,1,1))
                self.assertEqual((rows,t),before)
                t['R8125_LIST'].append({'list':'LAN','interface':'LAN-ZONE'});rows['LIST'].append({'list':'LAN','interface':'LAN-ZONE'})
                self.assertEqual(p.scopes_v7(rows,t,{'list':'LAN'},info,allow_inferred=True),(('LAN-ZONE','10.100.0.0/16'),))
                self.assertEqual(info['inferred_bridge_masters'],0)
    def test_older_caller_cannot_infer_without_explicit_opt_in(self):
        rows,t=fixture()
        with self.assertRaisesRegex(ValueError,'V7_UNPROVEN_BRIDGE_MASTER'):
            live.scopes_v7(rows,t,{'list':'LAN'})
    def test_missing_member_refuses_mixed_bridge(self):
        rows,t=fixture()
        for r in (rows['LIST'],t['R8125_LIST']):r[:]=[x for x in r if x['interface']!='ether16']
        for p in (planner,live):
            with self.assertRaisesRegex(ValueError,'V7_UNPROVEN_BRIDGE_MASTER'):p.scopes_v7(rows,t,{'list':'LAN'},allow_inferred=True)
    def test_wan_member_or_master_refuses(self):
        for n in ('ether16','LAN-ZONE'):
            rows,t=fixture();row={'list':'WAN','interface':n}
            rows['LIST'].append(row);t['R8125_LIST'].append(row)
            with self.assertRaisesRegex(ValueError,'V7_UNPROVEN_BRIDGE_MASTER'):live.scopes_v7(rows,t,{'list':'LAN'},allow_inferred=True)
    def test_incomplete_inventory_or_no_static_address_refuses(self):
        for key in ('R8125_IF_ID','R8125_ADDR','R8125_LIST'):
            rows,t=fixture();del t[key]
            with self.assertRaisesRegex(ValueError,'V7_UNPROVEN_BRIDGE_MASTER|V7_LAN_INTERFACE_REVIEW'):live.scopes_v7(rows,t,{'list':'LAN'},allow_inferred=True)
        rows,t=fixture()
        for arr in (rows['ADDR'],t['R8125_ADDR']):arr[1]['dynamic']='true'
        with self.assertRaisesRegex(ValueError,'V7_UNPROVEN_BRIDGE_MASTER'):live.scopes_v7(rows,t,{'list':'LAN'},allow_inferred=True)
    def test_explicit_scope_never_broadened(self):
        rows,t=fixture()
        with self.assertRaisesRegex(ValueError,'V7_LAN_INTERFACE_REVIEW'):live.scopes_v7(rows,t,{'interfaces':['ether2']})
    def test_orphan_bridge_reference_refuses_inference(self):
        rows,t=fixture();t['R67_BRIDGE'].append({'interface':'*FFFF','bridge':'LAN-ZONE'})
        with self.assertRaisesRegex(ValueError,'V7_UNPROVEN_BRIDGE_MASTER'):live.scopes_v7(rows,t,{'list':'LAN'},allow_inferred=True)
    def test_numbered_slave_refuses_inference(self):
        rows,t=fixture()
        for a in (rows['ADDR'],t['R8125_ADDR']):a.append({'address':'10.101.0.1/24','interface':'ether3','dynamic':'false','.id':'*999'})
        with self.assertRaisesRegex(ValueError,'V7_UNPROVEN_BRIDGE_MASTER'):live.scopes_v7(rows,t,{'list':'LAN'},allow_inferred=True)

if __name__=='__main__':unittest.main()
