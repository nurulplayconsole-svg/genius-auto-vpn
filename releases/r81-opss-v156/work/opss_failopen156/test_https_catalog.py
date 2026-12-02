import json, tempfile, unittest, time, os, subprocess
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
import opss_multi81 as m

class Catalog(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.p=Path(t.name)/'catalog.json';self.now=int(time.time())
        q=patch.object(m,'CATALOG',self.p);q.start();self.addCleanup(q.stop)
        self.row={'host':m.HTTPS_HOST,'ipv4':['5.9.17.75'],'dns_status':'OK','observed_at':self.now,'genius_prefix_overlap':[],'genius_port_overlap':[]}
        self.state={'schema':1,'updated':self.now,'activation':'NOT_ACTIVE','route_writes':0,'planning':{'status':'CANDIDATES_ONLY','coverage':{'rows':[self.row],'total_hosts':1,'observed_hosts':1}}}
    def check(self):
        self.p.write_text(json.dumps(self.state))
        real=os.fstat
        def root(fd):
            st=real(fd);return SimpleNamespace(st_mode=st.st_mode,st_uid=0,st_size=st.st_size)
        with patch.object(os,'fstat',side_effect=root):return m.https_catalog_ok('5.9.17.75')
    def test_qualified(self):self.assertTrue(self.check())
    def test_shared_address(self):
        c=self.state['planning']['coverage'];c['rows'].append(dict(self.row,host='other.example'));c['total_hosts']=2;c['observed_hosts']=2
        self.assertFalse(self.check())
    def test_stale(self):self.row['observed_at']-=3601;self.assertFalse(self.check())
    def test_incomplete(self):self.state['planning']['coverage']['total_hosts']=2;self.assertFalse(self.check())
    def test_policy_conflict(self):self.row['genius_prefix_overlap']=['5.9.17.75'];self.assertFalse(self.check())
    def test_multia(self):self.row['ipv4'].append('5.9.17.76');self.assertFalse(self.check())
    def test_public_response_required(self):
        with patch.object(m.subprocess,'run',side_effect=OSError):
            self.assertFalse(m.https_check('5.9.17.75'))
        self.assertFalse(m.https_check('127.0.0.1'))

class HttpsResponse(unittest.TestCase):
    def result(self,raw,exit=0):
        with patch.object(m.subprocess,'run',return_value=SimpleNamespace(stdout=raw,returncode=exit)) as call:
            result=m.https_response('213.133.116.46')
            return result,call.call_args
    def test_valid_public(self):
        result,call=self.result(b'8.8.8.8\n\n200')
        self.assertEqual(result,'PASS')
        args=call.args[0];kwargs=call.kwargs
        self.assertEqual(args[:2],['/usr/bin/curl','-q'])
        self.assertIn('ip.hetzner.com:443:213.133.116.46',args)
        self.assertIn('https://ip.hetzner.com/',args)
        self.assertIn('--cacert',args)
        self.assertNotIn('-k',args);self.assertNotIn('--insecure',args)
        self.assertNotIn('--location',args);self.assertNotIn('SSL_CERT_FILE',kwargs['env'])
        self.assertEqual(kwargs['timeout'],10)
    def test_html_not_admitted(self):self.assertEqual(self.result(b'<!DOCTYPE html>\n200')[0],'BODY_IPV4_REVIEW')
    def test_redirect_not_admitted(self):self.assertEqual(self.result(b'8.8.8.8\n302')[0],'HTTP_STATUS_REVIEW')
    def test_certificate_failure(self):self.assertEqual(self.result(b'8.8.8.8\n200',60)[0],'CURL_EXIT_60')
    def test_oversize(self):self.assertEqual(self.result(b'x'*65+b'\n200')[0],'BODY_SIZE_REVIEW')
    def test_nonpublic(self):
        for a in (b'10.0.0.1',b'224.1.1.1',b'127.0.0.1',b'100.64.0.1'):
            self.assertEqual(self.result(a+b'\n200')[0],'BODY_NONPUBLIC')
    def test_nonascii(self):self.assertEqual(self.result(b'\xff\n200')[0],'BODY_IPV4_REVIEW')
    def test_timeout(self):
        with patch.object(m.subprocess,'run',side_effect=subprocess.TimeoutExpired('curl',10)):
            self.assertEqual(m.https_response('213.133.116.46'),'CURL_TIMEOUT')
    def test_scope(self):
        with patch.object(m.subprocess,'run') as call:
            self.assertEqual(m.https_response('213.133.116.46','other.example'),'HTTPS_SCOPE')
            self.assertEqual(m.https_response('127.0.0.1'),'HTTPS_SCOPE')
            call.assert_not_called()
