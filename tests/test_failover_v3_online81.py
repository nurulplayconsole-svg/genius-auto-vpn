import copy,unittest
from unittest.mock import patch
import source_failover_v3_online81 as v

def fixture():
    def row(n,w=0):
        return {'status':'SYNCED','port_policy_enabled':True,'ready':n,'synced':n,
          'port_synced':n,'review':0,'port_review':0,'waiting':w,'updated':100}
    a,b,c='10.253.246.2','10.253.246.6','10.253.246.3'
    ds={7:row(2,1),6:dict(row(1),lease_until=500,rows=[{'ip':'10.253.247.3','status':'SYNCED','port_ready':True}])}
    public={'summary':{'updated':100},'peers':[{'ip':a,'binding':'a','ready':True,'status':'SYNCED'},
       {'ip':b,'binding':'b','ready':False,'status':'WAITING'},
       {'ip':c,'binding':'c','ready':True,'status':'SYNCED'}]}
    return ds,public,{a:'a',c:'c'}

class TestOnline(unittest.TestCase):
    def test_offline_not_barrier(self):
        ds,p,b=fixture();ready,wait=v.base_report(ds,p,b,100)
        self.assertEqual(ready,{'10.253.246.2','10.253.246.3','10.253.247.3'})
        self.assertEqual(wait,{'10.253.246.6'})
        self.assertEqual(v.pilot_selection(ready),{'10.253.246.2','10.253.247.3'})
    def test_ready_count_mismatch_refused(self):
        ds,p,b=fixture();ds[7]['port_synced']=1
        with self.assertRaisesRegex(ValueError,'BASE_ROUTING_REVIEW'):v.base_report(ds,p,b,100)
    def test_stale_lease_refused(self):
        ds,p,b=fixture();ds[6]['lease_until']=100
        with self.assertRaisesRegex(ValueError,'V6_LEASE_STALE'):v.base_report(ds,p,b,100)
    def test_wrong_binding_refused(self):
        ds,p,b=fixture();b['10.253.246.2']='foreign'
        with self.assertRaisesRegex(ValueError,'V7_PORT_BINDING_MISMATCH'):v.base_report(ds,p,b,100)
    def test_offline_not_claimed_active(self):
        r={'phase':'ACTIVE','status':'ACTIVE','local':'PASS','fasttrack':'PASS','port_active':True,'pending':False,'updated':10,'resources':2}
        self.assertFalse(v.active({},'10.253.246.6',10))
        self.assertTrue(v.active({'10.253.246.6':r},'10.253.246.6',10))
    def test_fresh_ready_added_automatically(self):
        a,b='10.253.246.2','10.253.247.3'
        r={'phase':'ACTIVE','status':'ACTIVE','local':'PASS','fasttrack':'PASS','port_active':True,'pending':False,'updated':5,'resources':1}
        rows={a:r,b:r};ready={a,b};base={6:{},7:{}}
        with patch.object(v,'snapshot',return_value=(ready,set(),rows,base)),patch.object(v.v2,'journals',return_value=rows),patch.object(v.old,'atomic') as write,patch.object(v.time,'sleep'):
            result=v.stage_wait({a},5,5,dynamic=True)
        self.assertEqual(result[0],ready)
        self.assertEqual(write.call_count,1)
if __name__=='__main__':unittest.main()
