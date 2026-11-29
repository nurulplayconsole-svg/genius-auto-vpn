import copy,unittest
from unittest.mock import patch
import failover_runtime81 as f
import source_failover_withdraw81 as w
from test_failover_runtime81 import RouterMock,plan
from test_failover_v2_81 import journal,row

class Recovery(unittest.TestCase):
    def fixture(self):
        j={};m=RouterMock(j);r=f.Runtime(j,lambda:None,m.call,lambda:None)
        with patch.object(r,'compile',return_value=plan()),patch.object(r,'safe_receivers'),patch.object(r,'qualify'):
            r.sync(6,'abcdef','10.253.247.3',['8.8.8.0/24'],[5222])
        p=j['failover81'];p['phase']='PREPARE'
        a=next(a for a in p['items'] if a['fields'].get('comment')==p['tag']+'-rx')
        # Simulate actual add committed but reduced readback missing the option.
        a['id']=None;a.pop('observed',None)
        p['pending']={'kind':'FILTER','op':'add','key':f.key('FILTER',a['fields']),'words':f.words('FILTER','add',a['fields'])}
        return j,m,a
    def check(self,bad=False,bad_content=False):
        j,m,a=self.fixture();original=m.call
        def call(words):
            rs=original(words)
            if words[0]==f.PATHS['FILTER']+'print':
                for x in rs:
                    if x.get('comment')==a['fields']['comment']:
                        if len(words)==1:
                            x['icmp-options']='8:0-255' if bad else '8:0-0'
                            if bad_content:x['content']='FOREIGN'
                        else:
                            x.pop('icmp-options',None)
                            x.pop('content',None)
            return rs
        prior=len(m.writes)
        if bad or bad_content:
            with self.assertRaisesRegex(ValueError,'FAILOVER_ICMP_FULL_SHAPE' if bad_content else 'FAILOVER_ICMP_FULL_OPTIONS'):w.Withdraw(j,lambda:None,call,lambda:None).run()
            self.assertEqual(len(m.writes),prior)
        else:
            out=w.Withdraw(j,lambda:None,call,lambda:None).run()
            self.assertEqual(out['remaining'],0);self.assertNotIn('failover81',j)
            self.assertEqual(len(m.rows['FILTER']),1);self.assertEqual(len(m.rows['MANGLE']),1)
    def test_full_v6_recovers_exact_pending(self):self.check()
    def test_bad_icmp_never_removed(self):self.check(True)
    def test_bad_content_never_removed(self):self.check(bad_content=True)
    def test_recreated_slow_connection_not_removed_twice(self):
        j=journal();p=j['failover81'];x=row();p['flush_pending']={'id':x['.id'],'digest':f.conn_digest(x)}
        writes=[]
        def call(w):
            if w[0].endswith('/print'):return [copy.deepcopy(x)]
            writes.append(w);x['fasttrack']='false';return []
        rt=f.Runtime(j,lambda:None,call,lambda:None);rt.resolve_flush()
        self.assertEqual(len(writes),1);self.assertIsNone(p['flush_pending'])
    def test_true_fasttrack_after_remove_refuses(self):
        j=journal();x=row();p=j['failover81'];p['flush_pending']={'id':x['.id'],'digest':f.conn_digest(x)}
        rt=f.Runtime(j,lambda:None,lambda w:[x] if w[0].endswith('/print') else [],lambda:None)
        with patch.object(f.time,'sleep'):
            with self.assertRaisesRegex(ValueError,'FT_CONN_REMOVE_READBACK'):rt.resolve_flush()
        self.assertIsNotNone(p['flush_pending'])
if __name__=='__main__':unittest.main()
