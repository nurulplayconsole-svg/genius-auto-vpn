"""Dual-version report uses real Dashboard state, not hard-coded counts."""
import sys,time,unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[1]/'payload/opt/genius-auto-vpn-r5-admin'
sys.path.insert(0,str(BASE))
import r56_ui as ui
def fixture(now):
    d={'schema':1,'summary':{'status':'SYNCED','updated':now-10,'prefixes':127,'synced':7,'review':0,'waiting':0,'unknown_drain':0},'ipv4_addresses':12902}
    live={'updated':now,'errors':[],'routing':{'v6':{'updated':now-60,'status':'SYNCED','review':0,'waiting':0}},
          'rows':[{'version':v,'routing':'Synced','vpn':'Connected','gate':'Open'} for v in ['7']*7+['6']*2]}
    return d,live
class DualRouting(unittest.TestCase):
    def test_nine_routers_and_both_versions(self):
        now=int(time.time());d,l=fixture(now)
        res=ui.overview_versions(d,l,now)
        self.assertEqual([res[v]['synced'] for v in ('7','6')],[7,2])
        with patch.object(ui.r73_ui,'load',return_value=l):
            h=ui.overview(d)
        self.assertIn('<small>Total live synced</small><strong>9</strong>',h)
        self.assertIn('<td><b>v7</b></td>',h)
        self.assertIn('<td><b>v6</b></td>',h)
        self.assertIn('<td class="num">7</td>',h)
        self.assertIn('<td class="num">2</td>',h)
        self.assertNotIn('See Dashboard for both versions',h)
    def test_partial_and_stale_do_not_fabricate_live_count(self):
        now=int(time.time());d,l=fixture(now)
        l['routing']['v6']['updated']=now-901
        x=ui.overview_versions(d,l,now)
        self.assertEqual(x['6']['status'],'Stale');self.assertIsNone(x['6']['synced'])
        self.assertEqual(x['7']['synced'],7)
        with patch.object(ui.r73_ui,'load',return_value=l):
            self.assertIn('<small>Total live synced</small><strong>Unknown</strong>',ui.overview(d))
        l['updated']=now-8
        self.assertTrue(all(x['synced'] is None for x in ui.overview_versions(d,l,now).values()))
    def test_closed_gate_not_synced_and_expired_v6_unknown(self):
        now=int(time.time());d,l=fixture(now);l['rows'][0]['gate']='Closed'
        self.assertEqual(ui.overview_versions(d,l,now)['7']['synced'],6)
        for row in l['rows'][-2:]:row.update(routing='Report stale',gate='Unknown')
        self.assertIsNone(ui.overview_versions(d,l,now)['6']['synced'])
    def test_v6_stays_visible_when_v7_report_missing(self):
        now=int(time.time());_,l=fixture(now)
        with patch.object(ui.r73_ui,'load',return_value=l):
            h=ui.overview(None)
        self.assertIn('<td><b>v6</b></td>',h)
        self.assertIn('<td class="num">2</td>',h)
        self.assertIn('<small>Total live synced</small><strong>Unknown</strong>',h)
    def test_review_waiting_and_escaping(self):
        now=int(time.time());d,l=fixture(now);l['routing']['v6'].update(review=1,waiting=2,status='<script>')
        x=ui.overview_versions(d,l,now)
        self.assertEqual((x['6']['review'],x['6']['waiting']),(1,2))
        with patch.object(ui.r73_ui,'load',return_value=l):
            h=ui.overview(d)
        self.assertIn('&lt;script&gt;',h);self.assertNotIn('<script>',h)
if __name__=='__main__':unittest.main()
