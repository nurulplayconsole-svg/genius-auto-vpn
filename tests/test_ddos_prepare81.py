import sqlite3, tempfile, unittest, contextlib
from pathlib import Path
import ddos_protection81 as d
import source_ddos_prepare81 as p
class Store:
    def __init__(self,path): self.path=path
    @contextlib.contextmanager
    def db(self):
        c=sqlite3.connect(self.path)
        try:
            with c:
                c.execute('CREATE TABLE IF NOT EXISTS audit(ts INTEGER, actor TEXT, action TEXT, target TEXT)')
                yield c
        finally:c.close()
def row(ip='10.253.246.2',name='Router <example>',version=7):
    return {'ip':ip,'name':name,'version':version,'vpn':'Connected','api':'Verified'}
def live(*rows): return {'updated':1,'rows':list(rows)}
def fields(action='add',ip='10.253.246.2'):return {'csrf':'test','action':action,'ip':ip,'confirm':'yes'}
class TestDiscovery(unittest.TestCase):
    def test_parse_and_tokens(self):
        mock={'librespeed':[{'server':'//speed.example.net/xyz'},{'server':'https://SPEED.example.net:443/'},{'server':'https://127.0.0.1/'},{'server':'https://user:pass@router.io/'}],
              'mlab':{'results':[{'urls':{'x':'wss://ndt.example.measurement-lab.org/path?access_token=secret','y':'wss://measurement-lab.org.evil.net/'}}]}}
        out=d.collect(mock.__getitem__,now=100)
        self.assertEqual(out['sources']['librespeed']['count'],1)
        self.assertEqual(out['sources']['mlab']['count'],1)
        self.assertNotIn('secret',str(out));self.assertNotIn('evil.net',str(out))
        self.assertEqual(out['activation'],'NOT_ACTIVE')
    def test_invalid_hosts(self):
        for h in ['a..com','-a.net','a-.net','a.local','localhost','234.23.34.5','a.net.','a_net.com','<x>.com','a.net\n']:
            with self.subTest(h=h),self.assertRaises(ValueError):d.host_name(h)
    def test_source_failure_keeps_seeds_not_success(self):
        def bad(x):raise TimeoutError()
        out=d.collect(bad)
        self.assertEqual(len(out['rows']),len(d.SEEDS))
        self.assertEqual(out['sources']['mlab']['status'],'REVIEW')
    def test_redirect_refused(self):
        with self.assertRaises(ValueError):d.RejectRedirect().redirect_request()
    def test_inventory_rejects_unverified(self):
        self.assertEqual(set(d.inventory(live(row(),row('10.253.247.2',version=6),dict(row('10.253.246.3'),api='Not verified'),row('10.253.247.3'),row('10.253.246.1')))),{'10.253.246.2','10.253.247.2'})
        self.assertEqual(d.inventory({'updated':None,'rows':[row()]}),{})
        with self.assertRaises(ValueError):d.inventory(live(row(),row()))
class TestRequests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.store=Store(self.tmp.name+'/test.db')
        self.owner=('owner','csrf',1)
    def tearDown(self):self.tmp.cleanup()
    def test_owner_add_duplicate_remove(self):
        for _ in range(2):d.change(self.store,self.owner,fields(),live(row()))
        self.assertEqual(len(d.requests(self.store)),1)
        with self.assertRaises(ValueError):d.change(self.store,self.owner,fields(),live(row(name='other')))
        d.change(self.store,self.owner,fields('remove'),live())
        self.assertEqual(d.requests(self.store),[])
    def test_nonowner_and_stale(self):
        with self.assertRaises(PermissionError):d.change(self.store,('admin','csrf',0),fields(),live(row()))
        with self.assertRaises(ValueError):d.change(self.store,self.owner,fields(),live())
        self.assertEqual(d.requests(self.store),[])
    def test_page_never_active_escape(self):
        d.change(self.store,self.owner,fields(),live(row()))
        h=d.page(self.store,self.owner,live(row()),d.collect(lambda x:None))
        self.assertIn('Protected: 0',h)
        self.assertIn('&lt;example&gt;',h)
        self.assertNotIn('Router <example>',h)
        self.assertIn('Awaiting WARP qualification',h)
        self.assertNotIn('<form',d.page(self.store,('admin','csrf',0),live(row()),None))
    def test_panel_patch(self):
        s=(Path(__file__).resolve().parent.parent/'payload/opt/genius-auto-vpn-r5-admin/admin_panel.py').read_text()
        cand=p.patch(s)
        self.assertIn("'/ddos-protection':'DDoS Protection'",cand)
        self.assertEqual(cand.count("if self.path=='/ddos-protection':"),2)
        with self.assertRaises(ValueError):p.patch(cand)
if __name__=='__main__':unittest.main()
