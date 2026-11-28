import copy
import pathlib
import sys
import types
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import source_v6_dns as m

class Fake:
    def __init__(self):
        self.s=object();self.data=[];self.calls=[]
        self.mode='normal'
        self.interface={'name':'genius-l2tp-r70','comment':'GENIUS-R70-L2TP','user':'genius-r70-2','connect-to':m.OLD,'running':'true','disabled':'false','use-ipsec':'false','add-default-route':'false','use-peer-dns':'false'}
    def read(self,path,fields,q):
        return copy.deepcopy(self.data if path==m.SCHED else [self.interface])
    def bounded(self,s,words):
        self.calls.append(words)
        args=dict(w[1:].split('=',1) for w in words[1:])
        if self.mode=='reject':raise ValueError('API_REJECTED')
        if words[0]==m.SCHED+'add':
            self.data=[dict(args,**{'.id':'*A','disabled':'true','run-count':'0'})]
            if self.mode=='drift':self.data[0]['on-event']+='; :put "foreign"'
            if self.mode=='ambiguous':raise ValueError('API_REJECTED')
        elif words[0]==m.SCHED+'set':
            assert self.data[0]['disabled']=='true'
            self.data[0]['disabled']='false'
        else:raise AssertionError(words)

class Tests(unittest.TestCase):
    def run_setup(self,c,apply=True):
        with patch.object(m,'dns_ok',return_value=True):
            return m.setup(c,c,2,lambda:None,apply)
    def test_create_then_enable(self):
        c=Fake()
        self.assertTrue(self.run_setup(c)['enabled'])
        self.assertEqual([x[0] for x in c.calls],[m.SCHED+'add',m.SCHED+'set'])
        self.assertIn('=disabled=yes',c.calls[0])
        self.assertTrue(m.matches(c.data[0],2,False))
    def test_idempotent(self):
        c=Fake();self.run_setup(c);self.run_setup(c)
        self.assertEqual(len(c.calls),2)
    def test_read_only(self):
        c=Fake();self.assertFalse(self.run_setup(c,False)['exists']);self.assertEqual(c.calls,[])
    def test_reject(self):
        c=Fake();c.mode='reject'
        with self.assertRaisesRegex(m.Review,'API_ADD_REJECTED'):self.run_setup(c)
        self.assertEqual(len(c.calls),1)
    def test_foreign(self):
        c=Fake();c.data=[{'.id':'*A','name':m.name(2)}]
        with self.assertRaisesRegex(m.Review,'FOREIGN_OR_DRIFT'):self.run_setup(c)
        self.assertFalse(c.calls)
    def test_drift_disabled(self):
        c=Fake();c.mode='drift'
        with self.assertRaisesRegex(m.Review,'ADD_READBACK'):self.run_setup(c)
        self.assertEqual(c.data[0]['disabled'],'true')
        self.assertEqual(len(c.calls),1)
    def test_ambiguous_exact_readback(self):
        c=Fake();c.mode='ambiguous';self.assertTrue(self.run_setup(c)['enabled'])
        self.assertEqual(len(c.calls),2)
    def test_dns_mismatch(self):
        c=Fake()
        with patch.object(m,'dns_ok',return_value=False):
            with self.assertRaisesRegex(m.Review,'DNS_MISMATCH'):m.setup(c,c,2,lambda:None,True)
        self.assertFalse(c.calls)
    def test_interface_drift(self):
        c=Fake();c.interface['connect-to']='8.8.8.8'
        with self.assertRaisesRegex(m.Review,'INTERFACE_BINDING'):self.run_setup(c)
        self.assertFalse(c.calls)
    def test_script_scope(self):
        for n in m.SLOTS:
            s=m.script(n);self.assertIn('genius-r70-'+str(n),s)
            self.assertIn(':resolve "'+m.DOMAIN+'"',s)
            self.assertEqual(s.count('/interface l2tp-client set'),1)
            self.assertIn('connect-to=$p',s);self.assertIn('on-error',s)
            self.assertEqual(m.spec(n)['start-time'],'00:00:00')
            self.assertNotIn('policy,',m.spec(n)['policy'])
    def test_timestamp_refresh_allowed(self):
        a={'api':{'gen':'g','checked':1,'state':'API verified'}}
        b=copy.deepcopy(a);b['api']['checked']=2
        self.assertEqual(m.registry_binding(a),m.registry_binding(b))
        b['api']['gen']='other'
        self.assertNotEqual(m.registry_binding(a),m.registry_binding(b))

if __name__=='__main__':unittest.main()
