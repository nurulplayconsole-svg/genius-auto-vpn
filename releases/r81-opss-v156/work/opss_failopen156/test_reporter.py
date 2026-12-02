import unittest,json,time,importlib.util
from pathlib import Path
import ddos_active_status81 as r
class Reporter(unittest.TestCase):
    def setUp(self):
        self.now=time.time()
        self.a={'created':int(self.now)-60,'nonce':'a'*32}
        self.event={'peer':r.PEER,'nonce':self.a['nonce'],'readback_epoch':self.now-5,
            'admission':True,'routing_controller_synced':True,'customer_egress_proven':False,
            'targets':[{'address':'104.26.12.205','protocol':'tcp','port':443,'ttl_seconds':900},
                       {'address':'74.125.250.129','protocol':'udp','port':19302,'ttl_seconds':300}]}
    def line(self,msg,t=None):
        return json.dumps({'MESSAGE':msg,'__REALTIME_TIMESTAMP':str(int((t or self.now)*1e6))})
    def result(self):
        return r.pair_event(self.line(r.PAIR_ACTIVE+json.dumps(self.event)),self.now,self.a)
    def test_pair_expiry_shortest(self):
        self.assertEqual(self.result()['expires'],int(self.now-5+300)-5)
    def test_one_selector_never_valid(self):
        self.event['targets'].pop()
        self.assertEqual(self.result()['kind'],'REVIEW')
    def test_bad_nonce_never_valid(self):
        self.event['nonce']='b'*32
        self.assertEqual(self.result()['kind'],'REVIEW')
    def test_later_review_invalidates(self):
        a=self.line(r.PAIR_ACTIVE+json.dumps(self.event),self.now-2)
        b=self.line(r.REVIEW+'PAIR_TEST',self.now)
        self.assertEqual(r.pair_event(a+'\n'+b,self.now,self.a)['kind'],'REVIEW')
    def test_ttl_not_bounded(self):
        self.event['targets'][1]['ttl_seconds']=901
        self.assertEqual(self.result()['kind'],'REVIEW')
    def test_three_bound_to_epoch(self):
        d={'schema':2,'extra':[{'address':'74.125.250.130','host':'stun1.l.google.com'}],'extra_epoch':int(self.now-6)}
        wanted,labels,epoch=r.expanded_scope(d,self.now)
        self.event['targets'].append({'address':'74.125.250.130','protocol':'udp','port':19302,'ttl_seconds':200})
        self.event['extra_epoch']=epoch
        self.assertEqual(len(labels),14)
        msg=self.line(r.PAIR_ACTIVE+json.dumps(self.event))
        self.assertEqual(r.pair_event(msg,self.now,self.a,wanted,epoch)['kind'],'ACTIVE')
        self.assertEqual(r.pair_event(msg,self.now,self.a,wanted,epoch+1)['kind'],'REVIEW')
        self.assertEqual(r.pair_event(msg,self.now,self.a)['kind'],'REVIEW')
    def test_expanded_scope_rejects_private(self):
        d={'schema':2,'extra':[{'address':'10.1.2.3','host':'stun1.l.google.com'}],'extra_epoch':int(self.now)}
        with self.assertRaises(ValueError):r.expanded_scope(d,self.now)
class Installer(unittest.TestCase):
    def test_payload_exact_hashes(self):
        import base64,zlib,hashlib
        path=Path(__file__).resolve().parents[2]/'R81_OPSS_FAILOVER156.py'
        spec=importlib.util.spec_from_file_location('installer',path)
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        source=json.loads(zlib.decompress(base64.b64decode(m.PAYLOAD)))
        self.assertEqual(set(source),set(m.NEW_HASH))
        for name,value in source.items():
            b=base64.b64decode(value)
            self.assertEqual(hashlib.sha256(b).hexdigest(),m.NEW_HASH[name])
            if name.endswith('.py'):compile(b,name,'exec')
        self.assertEqual(len(m.FILES),3)
        self.assertEqual(m.HOSTS,['stun1.l.google.com','stun2.l.google.com','ip.hetzner.com'])
if __name__=='__main__':unittest.main()

class HTTPSReporter(Reporter):
    def test_https_scope_bound_to_event(self):
        d={'schema':2,'extra':[{'address':'5.9.17.75','host':'ip.hetzner.com'}],'extra_epoch':int(self.now-6)}
        wanted,labels,epoch=r.expanded_scope(d,self.now)
        self.event['targets'].append({'address':'5.9.17.75','protocol':'tcp','port':443,'ttl_seconds':100})
        self.event['extra_epoch']=epoch
        msg=self.line(r.PAIR_ACTIVE+json.dumps(self.event))
        self.assertEqual(r.pair_event(msg,self.now,self.a,wanted,epoch)['kind'],'ACTIVE')
        self.event['targets'][-1]['protocol']='udp'
        msg=self.line(r.PAIR_ACTIVE+json.dumps(self.event))
        self.assertEqual(r.pair_event(msg,self.now,self.a,wanted,epoch)['kind'],'REVIEW')

class InstallPreflight(unittest.TestCase):
    def module(self):
        path=Path(__file__).resolve().parents[2]/'R81_OPSS_FAILOVER156.py'
        spec=importlib.util.spec_from_file_location('installer_catalog',path)
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
    def test_payload_exact_source(self):
        import base64,zlib
        m=self.module();d=json.loads(zlib.decompress(base64.b64decode(m.PAYLOAD)))
        for f in m.FILES:self.assertEqual(base64.b64decode(d[f.name]),Path(__file__).with_name(f.name).read_bytes())
    def test_failed_baseline_no_writes(self):
        from unittest.mock import patch
        m=self.module()
        with patch.object(m,'PINS',{}),patch.object(m.os.path,'lexists',return_value=False),patch.object(m,'read',side_effect=lambda p: ((Path(__file__).parents[1]/'opss_batch10'/p.name).read_bytes(),None)),patch.object(m,'active_unit',return_value=True),patch.object(m,'baseline',side_effect=ValueError('BASELINE')) as baseline,patch.object(m,'atomic') as write,patch.object(m,'restart_unit') as restart:
            with self.assertRaisesRegex(ValueError,'BASELINE'):m.apply()
            baseline.assert_called_once();write.assert_not_called();restart.assert_not_called()

class MultiReporter(Reporter):
    def test_five_verified_scope(self):
        d={'schema':2,'extra':[{'host':'ip.hetzner.com','address':'213.133.116.46'},{'host':'ident.me','address':'5.9.17.75'},{'host':'api.ip.sb','address':'185.225.69.5'}],'extra_epoch':int(self.now-10)}
        wanted,labels,epoch=r.expanded_scope(d,self.now)
        self.assertEqual(len(labels),28);self.assertEqual(len(wanted),5)
        self.event['extra_epoch']=epoch;self.event['targets']=[{'address':a,'protocol':p,'port':n,'ttl_seconds':100} for a,p,n in wanted]
        self.assertEqual(r.pair_event(self.line(r.PAIR_ACTIVE+json.dumps(self.event)),self.now,self.a,wanted,epoch)['kind'],'ACTIVE')
    def test_transition_must_name_exact_row(self):
        d={'schema':3,'extra':[{'host':'ident.me','address':'5.9.17.75'}],'extra_epoch':int(self.now-10),'change':{'address':'5.9.17.76'},'phase':'EXPANDING'}
        with self.assertRaises(ValueError):r.expanded_scope(d,self.now)
