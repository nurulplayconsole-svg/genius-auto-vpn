import hashlib, json, os, tempfile, unittest, time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import opss_catalog_queue81 as q
import opss_multi81 as m

class Queue(unittest.TestCase):
    def setUp(self):
        self.now=int(time.time())
        self.row={'host':'ident.me','ipv4':['5.9.17.75'],'dns_status':'OK','observed_at':self.now,'genius_prefix_overlap':[],'genius_port_overlap':[]}
        self.data={'schema':1,'updated':self.now,'activation':'NOT_ACTIVE','route_writes':0,'planning':{'status':'CANDIDATES_ONLY','coverage':{'rows':[self.row],'total_hosts':1,'observed_hosts':1}}}
    def test_qualified_hint_is_not_routing_authority(self):
        with patch.object(q,'read_catalog',return_value=json.dumps(self.data).encode()):
            d=q.snapshot(self.now)
        self.assertFalse(d['routing_authority']);self.assertEqual(d['status'],'CANDIDATES_ONLY')
        self.assertEqual(d['candidates'],[{'host':'ident.me','address':'5.9.17.75'}])
    def test_stale(self):
        self.row['observed_at']-=3601
        with self.assertRaises(ValueError):q.plan(self.data,self.now)
    def test_conflict(self):
        self.row['genius_port_overlap']=[443]
        self.assertEqual(q.plan(self.data,self.now)[1],[])
    def test_shared_address(self):
        c=self.data['planning']['coverage'];c['rows'].append(dict(self.row,host='other.example'));c.update(observed_hosts=2,total_hosts=2)
        self.assertEqual(q.plan(self.data,self.now)[1],[])
    def test_unapproved_host(self):
        self.row['host']='unknown.example';self.assertEqual(q.plan(self.data,self.now)[1],[])
    def test_incomplete_coverage(self):
        self.data['planning']['coverage']['total_hosts']=2
        with self.assertRaises(ValueError):q.plan(self.data,self.now)
    def test_invalid_ip(self):
        self.row['ipv4']=['127.0.0.1']
        with self.assertRaises(ValueError):q.plan(self.data,self.now)
    def test_runtime_hint_rechecks_duplicates_and_freshness(self):
        with patch.object(q,'read_catalog',return_value=json.dumps(self.data).encode()):
            d=q.snapshot(self.now)
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'ready.json';p.write_text(json.dumps(d))
            real=os.fstat
            def root(fd):
                st=real(fd);return SimpleNamespace(st_mode=st.st_mode,st_uid=0,st_size=st.st_size)
            with patch.object(m,'QUEUE',p),patch.object(os,'fstat',side_effect=root):
                self.assertEqual(m.discover_catalog([]),d['candidates'])
                self.assertEqual(m.discover_catalog(d['candidates']),[])
                d['created']-=21;p.write_text(json.dumps(d))
                self.assertEqual(m.discover_catalog([]),[])
    def test_service_isolated(self):
        s=Path(__file__).with_name('genius-r81-opss-catalog-watch.service').read_text()
        self.assertIn('PrivateNetwork=yes',s);self.assertIn('CapabilityBoundingSet=\n',s)
        self.assertIn('RestrictAddressFamilies=AF_UNIX',s);self.assertEqual(q.POLL_SECONDS,5)
        self.assertEqual(m.RETRY_SECONDS,600);self.assertEqual(m.MAX_EXTRA,7)
