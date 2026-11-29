import sys,unittest
from pathlib import Path
from unittest.mock import patch
import source_manual_audit81 as audit
BASE=Path(__file__).resolve().parents[1]/'payload/opt/genius-auto-vpn-r5-admin'
sys.path.insert(0,str(BASE))
import manual_prefix_ui81 as ui
class Pagination(unittest.TestCase):
    def test_page_sliced_and_controls_order(self):
        rows=[f'8.8.8.{i}/32' for i in range(1,13)]
        with patch.object(ui,'config',return_value={'prefixes':rows}):
            s=ui.controls(('owner','csrf',True),page=2)
            self.assertEqual(s.count('class="manual-remove"'),5)
            self.assertIn('Page 2 / 3',s)
            self.assertIn('/routing?manual_page=1#manual-destinations',s)
            self.assertIn('/routing?manual_page=3#manual-destinations',s)
            self.assertNotIn('value="8.8.8.1/32"',s)
            self.assertIn('value="8.8.8.6/32"',s)
            self.assertIn('value="8.8.8.10/32"',s)
            self.assertNotIn('value="8.8.8.11/32"',s)
            self.assertIn('display:flex;align-items:center',s)
            self.assertLess(s.index('Confirm removal'),s.index('>Remove</button>'))
            self.assertEqual(ui.controls(('u','t',True),page=3).count('class="manual-remove"'),2)
            self.assertIn('Page 3 / 3',ui.controls(('u','t',True),page=99))
            self.assertNotIn('class="manual-remove"',ui.controls(('u','t',False),page=2))
    def test_empty_and_query_validation(self):
        with patch.object(ui,'config',return_value={'prefixes':[]}):
            s=ui.controls(('u','t',True),page=22)
            self.assertIn('Page 1 / 1',s);self.assertIn('No manual destinations saved',s)
        self.assertEqual(ui.page_number('2'),2)
        for x in ('0','-1','1&x=2','1<script>','0001'):
            with self.assertRaises(ValueError):ui.page_number(x)
    def test_coverage_full_subnet_not_partial(self):
        self.assertEqual(audit.missing(['8.8.8.0/24'],['8.8.8.0/25','8.8.8.128/25']),[])
        self.assertEqual(audit.missing(['8.8.8.0/24'],['8.8.8.0/25']),['8.8.8.0/24'])
if __name__=='__main__':unittest.main()
