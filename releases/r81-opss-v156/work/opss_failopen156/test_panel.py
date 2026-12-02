import ast,html,ipaddress,json,os,re,stat,tempfile,time,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch as mock_patch
ROOT=Path(__file__).resolve().parents[1]
raw=(Path(__file__).parent/'ddos_protection81.py').read_bytes()
class TestPanel(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        d=Path(self.t.name);self.report=d/'status.json';self.root=d/'managed';self.root.mkdir()
        for x in ('activation-request.json','opss-pair-request.json'):(self.root/x).touch()
        code=ast.parse(raw);code=ast.Module(body=[n for n in code.body if isinstance(n,ast.FunctionDef) and n.name in ('controller_status','controller_row','e')],type_ignores=[])
        self.ns=dict(os=os,stat=stat,json=json,re=re,time=time,ipaddress=ipaddress,html=html,OPSS='10.253.246.8',
            CONTROLLER_ROOT=self.root,CONTROLLER_REPORT=self.report,CONTROLLER_STATES={'ACTIVE_READBACK','UNCONFIRMED','REVIEW','CHECKING','PAUSED','PAUSE_REQUESTED','NOT_MANAGED'})
        exec(compile(code,'panel','exec'),self.ns)
        self.now=1796145761
        self.data=dict(schema=1,peer='10.253.246.8',managed=True,state='ACTIVE_READBACK',updated=self.now,client_tls_proven=False,client_stun_proven=False,
            last_verified=self.now-10,lease_until_estimate=self.now+800,target='104.26.12.205',routing='SYNCED',port_binding='CURRENT',
            pair_state='ACTIVE',pair_nonce='a'*32,reason='PAIR_LAST_READBACK',selectors=[{'address':'104.26.12.205','protocol':'tcp','port':443},{'address':'74.125.250.129','protocol':'udp','port':19302}])
    def status(self):
        self.report.write_text(json.dumps(self.data))
        real=os.fstat
        def rootstat(fd):
            s=real(fd);return SimpleNamespace(st_mode=s.st_mode,st_uid=0,st_size=s.st_size)
        with mock_patch.object(os,'fstat',side_effect=rootstat):return self.ns['controller_status'](self.now)
    def test_pair_printed(self):
        d=self.status();self.assertEqual(len(d['selectors']),2)
        x=self.ns['controller_row'](d,self.now)
        self.assertIn('UDP/19302',x);self.assertIn('TCP/443',x);self.assertNotIn('TCP443 only',x);self.assertIn('not proven',x)
    def test_stale(self):
        self.data['updated']-=101;d=self.status();self.assertEqual(d['state'],'UNCONFIRMED');self.assertEqual(d['selectors'],[])
    def test_expired(self):
        self.data['lease_until_estimate']=self.now;self.assertEqual(self.status()['state'],'UNCONFIRMED')
    def test_invalid_selector(self):
        self.data['selectors'][1]['port']=443;self.assertEqual(self.status()['state'],'REVIEW')
    def test_revoked(self):
        (self.root/'opss-pair-request.json').unlink();self.assertEqual(self.status()['state'],'UNCONFIRMED')
    def test_base_not_synced(self):
        self.data['routing']='STALE';self.assertEqual(self.status()['state'],'UNCONFIRMED')
    def test_legacy(self):
        for key in ('pair_state','pair_nonce','selectors','client_stun_proven'):self.data.pop(key)
        d=self.status();self.assertEqual(d['selectors'],[{'address':'104.26.12.205','protocol':'tcp','port':443}])
    def expand(self):
        (self.root/'opss-extra-authorization.json').touch()
        self.data['extra_automatic_enabled']=True
        self.data['extra_scope']=[{'address':'74.125.250.130','host':'stun1.l.google.com'}]
        self.data['selectors'].append({'address':'74.125.250.130','protocol':'udp','port':19302})
    def test_three_exact_selectors(self):
        self.expand();d=self.status()
        self.assertEqual(len(d['selectors']),3)
        self.assertIn('Automatic extra Google STUN',self.ns['controller_row'](d,self.now))
    def test_extra_revoked(self):
        self.expand();(self.root/'opss-extra-authorization.json').unlink()
        self.assertEqual(self.status()['state'],'REVIEW')
    def test_extra_invalid_ip(self):
        self.expand();self.data['extra_scope'][0]['address']='10.0.0.1';self.data['selectors'][2]['address']='10.0.0.1'
        self.assertEqual(self.status()['state'],'REVIEW')
    def test_extra_wrong_port(self):
        self.expand();self.data['selectors'][2]['port']=3478
        self.assertEqual(self.status()['state'],'REVIEW')
    def test_extra_not_approved_host(self):
        self.expand();self.data['extra_scope'][0]['host']='unknown.example'
        self.assertEqual(self.status()['state'],'REVIEW')
if __name__=='__main__':unittest.main()

class TestHTTPSPanel(TestPanel):
    def test_https_scope_exact(self):
        self.expand()
        self.data['https_automatic_enabled']=True
        self.data['extra_scope']=[{'address':'5.9.17.75','host':'ip.hetzner.com'}]
        self.data['selectors'][2]={'address':'5.9.17.75','protocol':'tcp','port':443}
        d=self.status()
        self.assertEqual(len(d['selectors']),3)
        self.assertIn('ip.hetzner.com',self.ns['controller_row'](d,self.now))
        self.data['https_automatic_enabled']=False
        self.assertEqual(self.status()['state'],'REVIEW')

class MultiPanel(TestPanel):
    def expand_full(self):
        self.expand();(self.root/'opss-catalog-expansion.json').touch()
        self.data['catalog_automatic_enabled']=True
        self.data['https_automatic_enabled']=True
        for row in [{'address':'5.9.17.75','host':'ident.me'},{'address':'185.225.69.5','host':'api.ip.sb'}]:
            self.data['extra_scope'].append(row)
            self.data['selectors'].append({'address':row['address'],'protocol':'tcp','port':443})
    def test_five(self):
        self.expand_full();d=self.status()
        self.assertEqual(d['state'],'ACTIVE_READBACK');self.assertEqual(len(d['selectors']),5)
        row=self.ns['controller_row'](d,self.now)
        self.assertIn('ident.me',row);self.assertIn('api.ip.sb',row)
    def test_catalog_marker_revoked(self):
        self.expand_full();(self.root/'opss-catalog-expansion.json').unlink()
        self.assertEqual(self.status()['state'],'REVIEW')
    def test_extra_forbidden_port(self):
        self.expand_full();self.data['selectors'][-1]['port']=80
        self.assertEqual(self.status()['state'],'REVIEW')
