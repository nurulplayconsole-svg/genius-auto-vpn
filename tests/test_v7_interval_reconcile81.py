import contextlib,io,json,stat,unittest
from unittest.mock import patch,Mock
import source_v7_interval_reconcile81 as x

class IntervalRepair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.new=x.candidate()
    def test_exact_duration_representations(self):
        for v in ('3s','03s','00:00:03','00:00:03.000','00:00:03.000000000','0:0:3','3s0ms','3s000ms000us','3.000s','3000ms','3000000us','3000000000ns'):
            with self.subTest(v=v):self.assertTrue(self.new.exact_three_seconds(v))
    def test_no_rounding_no_unknown(self):
        for v in (None,'','3','3 sec','3s ',' 3s','03:00','0:03:00','3s1ms','3.0001s','3s0ms1us','2999ms','3001ms','3s1s','1s2s','4s','5s','3.1s','00:00:03.000001','00:00:03.1',3):
            with self.subTest(v=v):self.assertFalse(self.new.exact_three_seconds(v))
    def row(self,interval='3s0ms'):
        tag='g81fg0123456789ab'
        f={'name':tag,'interval':'3s','policy':'read,write','start-time':'00:00:00','disabled':'false','on-event':'test'}
        observed={'.id':'*F',**f,'interval':'3s','comment':'owned'}
        a={'kind':'SCHED','id':'*F','fields':f,'observed':self.new.stable({'kind':'SCHED','fields':f},observed)}
        r=dict(observed,interval=interval)
        return a,r
    def test_stable_only_exact_duration(self):
        a,r=self.row()
        self.assertEqual(self.new.shape(a,r),r)
        with self.assertRaisesRegex(ValueError,'FAILOVER_SHAPE_INTERVAL'):self.new.shape(a,dict(r,interval='3s1ms'))
        with self.assertRaisesRegex(ValueError,'FAILOVER_SHAPE_ON_EVENT'):self.new.shape(a,dict(r,**{'on-event':'different'}))
        with self.assertRaisesRegex(ValueError,'FAILOVER_FULL_PROJECTION_DRIFT'):self.new.shape(a,dict(r,comment='other'))
        with self.assertRaisesRegex(ValueError,'FAILOVER_ID_DRIFT'):self.new.shape(a,dict(r,**{'.id':'*A'}))
    def qualify(self,reduced,exact,recorded='3s',extra=None):
        a,r=self.row(reduced);a['observed']['interval']=recorded
        j={'failover81':{'schema':1,'version':7,'tag':'g81fg0123456789ab','phase':'ACTIVE','pending':None,'items':[a]}}
        ss={'SCHED':[r]+(extra or []),'FILTER':[],'MANGLE':[],'LIST':[]}
        def call(w):
            self.assertEqual(w,['/system/scheduler/print','=.proplist=.id,interval','?.id=*F'])
            return [{'.id':'*F','interval':exact}]
        with patch.object(x.audit.fo.Runtime,'snapshot',return_value=ss),contextlib.redirect_stdout(io.StringIO()) as out:
            ok=x.qualify(j,call,self.new)
        return ok,out.getvalue()
    def test_full_qualify(self):
        ok,output=self.qualify('00:00:03.000000000','3s0ms')
        self.assertTrue(ok)
        self.assertIn('"all_exact_three_seconds": true',output)
        self.assertIn('"candidate_all_shapes_exact": true',output)
    def test_exact_non_equivalence_refused(self):
        for args in [('3s0ms','4s'),('3s1ms','3s'),('3s0ms','3s','4s')]:
            with self.subTest(args=args):
                with self.assertRaisesRegex(ValueError,'INTERVAL_NOT_PROVEN_THREE_SECONDS'):self.qualify(*args)
    def test_noninterval_drift_refused(self):
        with self.assertRaisesRegex(ValueError,'STRICT_FOREIGN_TAG'):
            self.qualify('3s0ms','3s',extra=[{'.id':'*A','comment':'g81fg0123456789ab-other','name':'unknown'}])
    def test_failed_probe_no_atomic_write(self):
        st=Mock(st_mode=stat.S_IFREG|0o644,st_uid=0,st_gid=0)
        with patch.object(x.os,'geteuid',return_value=0),patch.object(x,'directory'),patch.object(x,'read',return_value=(x.BASE.read_bytes(),st)),patch.object(x,'run_probe',side_effect=ValueError('STOP')),patch.object(x,'atomic') as write:
            with self.assertRaisesRegex(ValueError,'STOP'):x.install()
            write.assert_not_called()
    def test_patch_exact_hash_and_syntax(self):
        self.assertEqual(x.sha(x.patch(x.BASE.read_bytes())),'f536b23b493d9c574bdfee7c3c37da229b6ddc0885821280aaa16613b29a151c')
        with self.assertRaisesRegex(ValueError,'RUNTIME_BASE_HASH'):x.patch(x.BASE.read_bytes()+b'\n')
if __name__=='__main__':unittest.main()
