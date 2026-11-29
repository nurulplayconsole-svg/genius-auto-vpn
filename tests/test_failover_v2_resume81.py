import copy,unittest
from unittest.mock import patch
import failover_runtime81 as f
import source_failover_v2_resume81 as resume
from test_failover_runtime81 import RouterMock,plan

class Resume(unittest.TestCase):
    def test_bounded_withdraw_resume(self):
        j={};m=RouterMock(j);rt=f.Runtime(j,lambda:None,m.call,lambda:None)
        with patch.object(rt,'compile',return_value=plan()),patch.object(rt,'safe_receivers'),patch.object(rt,'qualify'):
            rt.sync(6,'abcdef','10.253.247.3',['8.8.8.0/24'],[5222])
        p=j['failover81'];p['phase']='WITHDRAW'
        for i in range(40):
            fields=f.static_entry(p['tag'],'port','11.0.0.'+str(i)+'/32')
            a={'kind':'LIST','fields':fields,'id':None};p['items'].append(a)
            rt.add(a,rt.snapshot())
        b=resume.Batch(j,lambda:None,m.call,lambda:None)
        with self.assertRaises(resume.BatchYield):b.run()
        self.assertEqual(b.removed,24)
        self.assertFalse(p['pending'])
        for _ in range(5):
            b=resume.Batch(j,lambda:None,m.call,lambda:None)
            try:b.run();break
            except resume.BatchYield:pass
        self.assertNotIn('failover81',j)
        self.assertEqual(len(m.rows['FILTER']),1)
        self.assertEqual(len(m.rows['MANGLE']),1)
        self.assertEqual(m.rows['LIST'],[])
    def test_last_endpoint(self):
        self.assertEqual(str(resume.endpoint('192.0.2.1:51820')[0]),'192.0.2.1')
        self.assertEqual(resume.endpoint('[2001:db8::1]:50123')[1],50123)
        self.assertIsNone(resume.endpoint('(none)'))
        with self.assertRaises(ValueError):resume.endpoint('192.0.2.1:0')
    def test_status_requires_both_fleets(self):
        def row(n):return {'status':'SYNCED','port_policy_enabled':True,'ready':n,'synced':n,'port_synced':n,'review':0,'port_review':0,'waiting':0,'updated':100}
        self.assertTrue(resume.base_ok({6:row(2),7:row(7)},100))
        self.assertFalse(resume.base_ok({6:row(1),7:row(7)},100))
        self.assertFalse(resume.base_ok({6:row(2),7:row(7)},200))
if __name__=='__main__':unittest.main()
