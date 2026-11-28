import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import render_payload as r
import private_config as p
import fresh_install as f

HERE=Path(__file__).resolve().parents[1]
SETTINGS=dict(wan='enp1s0',public_ipv4='8.8.4.4',local_ipv4='10.2.1.3',
              wan_gateway='10.2.1.1',collector_url='https://collector.example.org/history.json',owner='test_admin')

class Payload(unittest.TestCase):
    def test_render_full(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'root'
            result=r.render(HERE/'payload',out,SETTINGS)
            self.assertEqual(result['files'],len(r.check_payload(HERE/'payload'))+2)
            self.assertEqual(result['fastpath'],'NORMAL_MODE_UNTIL_QUALIFIED')
            self.assertEqual((out/'opt/genius-auto-vpn-r41/gate.sha256').read_text().strip(),result['gate_sha256'])
            for file in out.rglob('*'):
                if file.is_file():
                    self.assertNotIn('__R81_',file.read_text())
                    if file.suffix=='.py':compile(file.read_text(),str(file),'exec')
            self.assertIn('enp1s0',(out/'opt/genius-auto-vpn-r8/guard.nft').read_text())
            self.assertIn("ENDPOINT='bgp.geniusapps.store'",(out/'opt/genius-auto-vpn-r5-admin/enrollment.py').read_text())
            self.assertIn("PUBLIC='8.8.4.4'; BIND='10.2.1.3'",(out/'opt/genius-l2tp-r70/fleet.py').read_text())
            self.assertIn("OWNER='test_admin'",(out/'opt/genius-auto-vpn-r5-admin/admin_panel.py').read_text())
            self.assertIn("--direct-host 8.8.4.4:18644",(out/'etc/systemd/system/genius-auto-vpn-r5-backend.service').read_text())
    def test_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'payload';shutil.copytree(HERE/'payload',root)
            p1=next(root.rglob('*.py'));p1.write_text(p1.read_text()+'\n# altered')
            with self.assertRaisesRegex(ValueError,'PAYLOAD_DIGEST'):r.check_payload(root)
    def test_extra_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'payload';shutil.copytree(HERE/'payload',root)
            (root/'extra.py').write_text('pass')
            with self.assertRaisesRegex(ValueError,'EXTRA_OR_MISSING'):r.check_payload(root)
    def test_wrong_values(self):
        for key,value in [('wan','ens4"; drop'),('owner','a;root'),('public_ipv4','127.0.0.1'),('collector_url','https://bgp.geniusapps.store/x')]:
            with self.subTest(key=key),self.assertRaises(ValueError if key!='public_ipv4' else (ValueError,RuntimeError)):r.validate_settings({**SETTINGS,key:value})
    def test_collector_not_secret_or_same_host(self):
        for url in ['http://example.org/a','https://bgp.geniusapps.store/a','https://8.8.4.4/a','https://192.168.1.1/a','https://example.org/a?key=secret','https://user:pass@example.org/a','https://example.org:1234/a','https://x.internal/a']:
            with self.subTest(url=url),self.assertRaises(ValueError):r.collector_url(url,'8.8.4.4')
    def test_perimeter(self):
        s=f.perimeter_text('ens4')
        self.assertIn('policy drop;',s)
        self.assertIn('8728, 8729, 18645',s)
        self.assertIn('1701, 51826',s)
        self.assertIn('tcp dport { 80, 443, 18644 }',s)
        self.assertNotIn('genius-op0',s)
        with self.assertRaises(f.Review):f.perimeter_text('a"; flush')
    def test_startup_contract(self):
        required=[f.WG,f.BROKER,f.GATE,f.RECOVERY,f.FEED_TIMER,f.MONITOR,f.V6,f.V6_SOCKET,f.V6_REFRESH,f.V6_MONITOR,f.V6_ROUTE,f.V7_ROUTE,f.BACK,f.HTTPS,f.TELEMETRY]
        for unit in required:self.assertTrue((HERE/'payload/etc/systemd/system'/unit).is_file(),unit)
        self.assertFalse((HERE/'payload/etc/systemd/system/genius-r77-fastpath.service').exists())
        self.assertFalse(any('strongswan' in x.read_text() for x in (HERE/'payload/etc/systemd/system').rglob('*') if x.is_file()))

class PrivateConfig(unittest.TestCase):
    def test_uri(self):
        self.assertEqual(p.gcs_uri('gs://example-bucket/config/r81.json'),('example-bucket','config/r81.json'))
        for uri in ['http://example.org/x','gs://example-bucket/../x','gs://example-bucket/a?x=1','gs://example-bucket/a#x','gs://example-bucket/a%2Fb']:
            with self.subTest(uri=uri),self.assertRaises(ValueError):p.gcs_uri(uri)
    def test_schema(self):
        d={'schema':1,'owner_phone':'12345678','collector_url':'https://example.org/ips'}
        self.assertEqual(p.validate(d),d)
        for change in [{'owner_phone':'1234'},{'owner_phone':12345678},{'schema':2},{'extra':'x'}]:
            with self.subTest(change=change),self.assertRaises(ValueError):p.validate({**d,**change})
    def test_default_collector_domain(self):
        d={'schema':1,'owner_phone':'12345678'}
        self.assertEqual(p.validate(d)['collector_url'],'https://cdn.geniusapps.store/collector/history.json')
        self.assertEqual(p.validate({**d,'collector_mode':'https'})['collector_url'],p.DEFAULT_COLLECTOR_URL)
        with self.assertRaises(ValueError):p.validate({**d,'collector_mode':'gcs-private-relay'})
        with tempfile.TemporaryDirectory() as td:
            dest=Path(td)/'rendered'
            r.render(HERE/'payload',dest,{**SETTINGS,'collector_url':p.validate(d)['collector_url']})
            for rel in ('opt/genius-r79-sources/source_config.py','opt/genius-r79-sources/base_feed.py','opt/genius-auto-vpn-r5-admin/source_config.py'):
                self.assertIn(p.DEFAULT_COLLECTOR_URL,(dest/rel).read_text())
    def test_gcs_authenticated(self):
        d={'schema':1,'owner_phone':'12345678','collector_url':'https://example.org/ips'}
        with patch.object(p,'metadata',return_value=b'{"access_token":"abcdefghijklmnopqrstuvw"}') as m,patch.object(p,'bounded',return_value=json.dumps(d).encode()) as b:
            self.assertEqual(p.from_gcs('gs://example-bucket/config/r81.json'),d)
            m.assert_called_once_with('instance/service-accounts/default/token')
            b.assert_called_once_with('https://storage.googleapis.com/storage/v1/b/example-bucket/o/config%2Fr81.json?alt=media',{'Authorization':'Bearer abcdefghijklmnopqrstuvw'})
    def test_token_bad(self):
        with patch.object(p,'metadata',return_value=b'{"access_token":"bad"}'),patch.object(p,'bounded') as b:
            with self.assertRaises(ValueError):p.from_gcs('gs://example-bucket/config/r81.json')
            b.assert_not_called()
    def test_no_redirect(self):
        self.assertIsNone(p.NoRedirect().redirect_request(None,None,None,None,None,None))
if __name__=='__main__':unittest.main()
