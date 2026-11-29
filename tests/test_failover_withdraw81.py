import copy,json,unittest
from unittest.mock import patch
import failover_runtime81 as f
import source_failover_withdraw81 as w
from test_failover_runtime81 import RouterMock,plan

class TestWithdraw(unittest.TestCase):
    def fixture(self):
        j={};m=RouterMock(j);r=f.Runtime(j,lambda:None,m.call,lambda:None)
        with patch.object(r,'compile',return_value=plan()),patch.object(r,'safe_receivers'),patch.object(r,'qualify'):
            r.sync(6,'abcdef','10.253.247.3',['8.8.8.0/24'],[5222])
        j['failover81']['phase']='PREPARE'
        return j,m
    def test_recover_pending_invalid_set_and_clear(self):
        j,m=self.fixture();p=j['failover81']
        a=next(a for a in p['items'] if '-guard-' in a['fields'].get('comment',''))
        r=next(r for r in m.rows['FILTER'] if r['.id']==a['id'])
        r['invalid']='true'
        a['fields']['disabled']='true'
        p['pending']={'kind':'FILTER','op':'set','key':f.key('FILTER',a['fields']),
                      'words':f.words('FILTER','set',{'.id':a['id'],'disabled':'false'})}
        out=w.Withdraw(j,lambda:None,m.call,lambda:None).run()
        self.assertEqual(out['remaining'],0)
        self.assertEqual(out['invalid_removed'],1)
        self.assertNotIn('failover81',j)
        self.assertEqual(len(m.rows['FILTER']),1)
        self.assertEqual(len(m.rows['MANGLE']),1)
        self.assertEqual(m.rows['LIST'],[])
    def test_pending_add_original_order_and_missing_response(self):
        j,m=self.fixture();p=j['failover81'];a=next(a for a in p['items'] if a['kind']=='LIST')
        # A persisted add completed but acknowledgement was lost.
        old=[f.PATHS['LIST']+'add']+['='+k+'='+('no' if v=='false' else v) for k,v in a['fields'].items()]
        p['pending']={'kind':'LIST','op':'add','key':f.key('LIST',a['fields']),'words':old}
        a['id']=None;a.pop('observed',None)
        out=w.Withdraw(j,lambda:None,m.call,lambda:None).run()
        self.assertEqual(out['remaining'],0)
    def test_refuses_foreign_id_or_shape(self):
        j,m=self.fixture();p=j['failover81'];a=next(a for a in p['items'] if a['kind']=='MANGLE')
        r=next(r for r in m.rows['MANGLE'] if r['.id']==a['id']);r['action']='accept'
        n=len(m.writes)
        with self.assertRaises(ValueError):w.Withdraw(j,lambda:None,m.call,lambda:None).run()
        self.assertEqual(n,len(m.writes))
    def test_active_refused(self):
        j,m=self.fixture();j['failover81']['phase']='ACTIVE'
        with self.assertRaisesRegex(ValueError,'WITHDRAW_PHASE'):w.Withdraw(j,lambda:None,m.call,lambda:None)

if __name__=='__main__':unittest.main()
