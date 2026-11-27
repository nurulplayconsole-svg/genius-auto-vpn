import contextlib
import datetime
import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import urllib.error

import collector_publish as pub
import private_config as private
import render_payload as render
from collector_publish import bridge as b

HERE=Path(__file__).resolve().parents[1]
URL='https://storage.googleapis.com/example-collector/feeds/current.json'

def doc(ips=('8.8.8.8','1.1.1.1')):
    return {'schema_version':1,'scope':b.SCOPE,'retention_days':None,'unique_ips':len(ips),
            'ips':[{'ip':i,'applications':[{'name':'example','package':'com.whatsapp','endpoints':[]}],
                    'first_seen_utc_day':'2026-11-01','last_seen_utc_day':'2026-11-27'} for i in ips]}
def enc(d):return json.dumps(d).encode()

class Relay(unittest.TestCase):
    def test_projection(self):
        d=doc();d['ips'][0]['unneeded']='not copied'
        e=b.envelope(enc(d),now=1000)
        self.assertNotIn(b'unneeded',e);self.assertNotIn(b'applications',e)
        self.assertEqual(b.unwrap(e,now=1000)['ips'],[{'ip':'8.8.8.8'},{'ip':'1.1.1.1'}])
    def test_complete_empty_snapshot(self):
        self.assertEqual(b.unwrap(b.envelope(enc(doc(())),now=1),now=1)['unique_ips'],0)
    def test_partial_rejected(self):
        d=doc();d['page']=1
        with self.assertRaises(ValueError):b.envelope(enc(d))
    def test_count_and_duplicates(self):
        for d in ({**doc(),'unique_ips':4},doc(('8.8.8.8','8.8.8.8'))):
            with self.assertRaises(ValueError):b.envelope(enc(d))
    def test_invalid_ip(self):
        for i in ('127.0.0.1','192.168.0.1','224.0.0.1','169.254.169.254','::1','8.8.8.8/32'):
            with self.subTest(ip=i), self.assertRaises(ValueError):b.envelope(enc(doc((i,))))
    def test_expiry_and_future(self):
        body=b.envelope(enc(doc()),now=1000)
        self.assertEqual(b.unwrap(body,now=1600)['unique_ips'],2)
        for n in (999,1601,9000):
            with self.assertRaisesRegex(ValueError,'STALE'):b.unwrap(body,now=n)
    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(ValueError,'DUPLICATE'):b.decode(b'{"x":1,"x":2}')
    def test_extra_envelope_metadata_rejected(self):
        body=json.loads(b.envelope(enc(doc()),now=1000))
        body['document']['ips'][0]['extra']='no'
        with self.assertRaisesRegex(ValueError,'EXTRA_METADATA'):b.unwrap(enc(body),now=1000)
    def test_object_ref(self):
        self.assertEqual(b.object_ref(URL),('example-collector','feeds/current.json'))
        for x in ('http://storage.googleapis.com/bucket/x','https://evil.example/bucket/x',
                  'https://storage.googleapis.com/bucket/../x','https://storage.googleapis.com/bucket/x?secret=y',
                  'https://storage.googleapis.com/bucket/x%2Fy'):
            with self.subTest(url=x),self.assertRaises(ValueError):b.object_ref(x)
    def test_origin_args_secure(self):
        args=pub.origin_args('https://collector.example.org/collector/history.json','10.2.1.3')
        self.assertIn('--connect-to',args);self.assertNotIn('-k',args);self.assertNotIn('--location',args)
        with self.assertRaises(ValueError):pub.origin_args('http://collector.example.org/collector/history.json')
    def test_mocked_read(self):
        with patch.object(b,'auth',return_value={'Authorization':'Bearer mock'}),patch.object(b,'request',return_value=b'payload') as r:
            self.assertEqual(b.download(URL),b'payload')
            self.assertEqual(r.call_args.args[0],'https://storage.googleapis.com/storage/v1/b/example-collector/o/feeds%2Fcurrent.json?alt=media')
    def test_mocked_write(self):
        body=b.envelope(enc(doc()),now=1000)
        with patch.object(b,'auth',return_value={'Authorization':'Bearer mock'}),patch.object(b,'request',side_effect=[b'{"generation":"123"}',b'{"bucket":"example-collector","name":"feeds/current.json","generation":"124"}',body]) as r:
            self.assertEqual(b.upload(URL,body,now=1000),'124')
            self.assertIn('ifGenerationMatch=123',r.call_args_list[1].args[0])
            self.assertEqual(r.call_args_list[1].kwargs['data'],body)
    def test_first_upload(self):
        body=b.envelope(enc(doc()),now=1000)
        e=urllib.error.HTTPError(URL,404,'not found',None,None)
        with patch.object(b,'auth'),patch.object(b,'request',side_effect=[e,b'{"bucket":"example-collector","name":"feeds/current.json","generation":"1"}',body]) as r:
            self.assertEqual(b.upload(URL,body,now=1000),'1')
            self.assertIn('ifGenerationMatch=0',r.call_args_list[1].args[0])
    def test_rejection_does_not_write(self):
        with patch.object(b,'auth') as auth:
            with self.assertRaises(ValueError):b.upload(URL,b'{}',now=1000)
            auth.assert_not_called()
    def test_render_and_native_parser(self):
        settings=dict(wan='ens4',public_ipv4='8.8.4.4',local_ipv4='10.2.1.3',wan_gateway='10.2.1.1',
                      owner='admin_test',collector_url=URL,collector_mode='gcs-private-relay')
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'root';render.render(HERE/'payload',out,settings)
            source=out/'opt/genius-r79-sources'
            self.assertIn('COLLECTOR_MODE="gcs-private-relay"',(source/'feeds79.py').read_text())
            def parse(raw):
                return json.loads(subprocess.check_output([sys.executable,'-B',str(source/'feeds79.py'),'--collector-doc'],input=raw,cwd=source))
            body=b.envelope(enc(doc()))
            good=parse(body);self.assertTrue(good['ok']);self.assertEqual(set(good['rows']),{'8.8.8.8/32','1.1.1.1/32'})
            bad=parse(b.envelope(enc(doc()),now=int(time.time())-601))
            self.assertEqual(bad,{'ok':False,'reason':'COLLECTOR_RELAY_STALE'})
    def test_private_config_mode(self):
        cfg={'schema':1,'owner_phone':'12345678','collector_url':URL,'collector_mode':'gcs-private-relay'}
        self.assertEqual(private.validate(cfg),cfg)
        with self.assertRaises(ValueError):private.validate({**cfg,'collector_mode':'arbitrary'})

if __name__=='__main__':unittest.main()
