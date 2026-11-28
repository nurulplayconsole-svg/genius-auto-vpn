import copy
import tempfile
import unittest
from pathlib import Path
import r8125_disabled_stage as s
import r8125_router_intent as intent
import r8125_stage_transport as transport

class Fake:
    def __init__(self):
        self.data={k:[] for k in s.PATHS}
        self.rules=[]
        self.id=0;self.writes=[]
        self.stage=None;self.mutate_ack=None;self.fail=None
    def read(self,k):return copy.deepcopy(self.data[k])
    def call(self,w):
        self.stage.authorize(w);self.writes.append(w)
        kind,op=next((k,o) for k,p in s.PATHS.items() for o in ('add','remove') if w[0]==p+o)
        f=dict(x[1:].split('=',1) for x in w[1:])
        if op=='remove':
            self.data[kind]=[x for x in self.data[kind] if x['.id']!=f['.id']]
            return None
        self.id+=1
        row={k:('true' if v=='yes' else 'false' if v=='no' else v) for k,v in f.items()}
        row['.id']='*'+format(self.id,'X')
        row['dynamic']='false'
        if kind=='ROUTE':row['active']='false'
        if self.mutate_ack:self.mutate_ack(kind,row)
        self.data[kind].append(row)
        if self.fail and self.fail(kind):
            raise ConnectionError('lost')
        return row['.id']

class DisabledStageTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.j=s.Journal(Path(self.tmp.name)/'j.json')
        self.fake=Fake()
    def setup_stage(self,version):
        self.stage=s.Stage(self.j,version,'binding','generation',self.fake.read,self.fake.call,rules=lambda:copy.deepcopy(self.fake.rules))
        self.fake.stage=self.stage
        return intent.intent(version,'a'*64,'10.253.246.2' if version==7 else '10.253.247.2',
             '34.2.142.71',[('bridge','192.168.2.0/24')],[])
    def test_full_v7_v6_disabled_and_cleanup_sorted(self):
        for v in (6,7):
            self.j.path.unlink(missing_ok=True)
            d=self.setup_stage(v)
            self.fake.data['MANGLE']=[{'.id':'*FF','comment':'foreign','disabled':'false'}]
            count=self.stage.run(d)
            self.assertEqual(count,len(d['resources']))
            self.assertEqual(self.j.load()['state'],'CLEAN')
            self.assertEqual(self.fake.data['MANGLE'],[{'.id':'*FF','comment':'foreign','disabled':'false'}])
            self.assertTrue(all(not self.fake.data[k] for k in ('TABLE','ROUTE','NAT')))
            self.assertTrue(all(w[0].endswith(('add','remove')) for w in self.fake.writes))
            self.assertTrue(all('=disabled=yes' in w for w in self.fake.writes if w[0].endswith('add') and not w[0].startswith('/routing/table/')))
    def test_completed_same_binding_stage_not_repeated(self):
        d=self.setup_stage(7)
        n=self.stage.run(d);writes=len(self.fake.writes)
        self.assertEqual(n,self.stage.run(d))
        self.assertTrue(self.stage.reused)
        self.assertEqual(writes,len(self.fake.writes))
    def test_pending_lost_ack_cleanup_only(self):
        d=self.setup_stage(7)
        self.fake.fail=lambda k:k=='MANGLE'
        with self.assertRaises(ConnectionError):self.stage.run(d)
        self.assertEqual(self.j.load()['pending']['op'],'add')
        self.fake.fail=None;self.stage.cleanup()
        self.assertEqual(self.j.load()['state'],'CLEAN')
        self.assertTrue(all(not x for x in self.fake.data.values()))
    def test_acked_mismatch_cleanup_uses_exact_disabled_id(self):
        d=self.setup_stage(6)
        self.fake.mutate_ack=lambda k,row:row.update({'dst-port':'1'}) if k=='MANGLE' else None
        with self.assertRaisesRegex(ValueError,'STAGE_FIELD_MANGLE_DST_PORT'):self.stage.run(d)
        self.assertTrue(self.j.load()['pending']['ack_id'])
        self.stage.cleanup()
        self.assertTrue(all(not x for x in self.fake.data.values()))
    def test_refuse_active_drift_even_with_ack(self):
        d=self.setup_stage(7)
        self.fake.mutate_ack=lambda k,row:row.update({'disabled':'false'}) if k=='MANGLE' else None
        with self.assertRaises(ValueError):self.stage.run(d)
        with self.assertRaisesRegex(ValueError,'STAGE_NOT_INERT'):self.stage.cleanup()
        self.assertTrue(self.fake.data['MANGLE'])
    def test_dangling_table_or_foreign_reference_refused(self):
        d=self.setup_stage(7)
        self.fake.rules=[{'table':'*123'}]
        with self.assertRaisesRegex(ValueError,'STAGE_DANGLING_TABLE_REFERENCE'):self.stage.run(d)
        self.assertEqual(self.fake.writes,[])
        self.fake.rules=[]
        self.fake.fail=lambda k:k=='MANGLE'
        with self.assertRaises(ConnectionError):self.stage.run(d)
        self.fake.rules=[{'table':d['separate_mark']}];self.fake.fail=None
        with self.assertRaisesRegex(ValueError,'STAGE_TABLE_RULE_DEPENDENCY'):self.stage.cleanup()
        self.assertTrue(self.fake.data['TABLE'])
    def test_exact_port_normalization(self):
        self.assertTrue(s.equal('dst-port','3478-3480,3482','3478,3479,3480,3482'))
        self.assertFalse(s.equal('dst-port','3478-3482','3478,3479,3480,3482'))
        self.assertFalse(s.equal('dst-port','!3478','3478'))
        self.assertFalse(s.equal('dst-port','1-65535','3478'))
    def test_refuse_unjournaled_writes(self):
        d=self.setup_stage(7)
        with self.assertRaisesRegex(ValueError,'STAGE_UNJOURNALED_WRITE'):self.stage.authorize(['/ip/firewall/mangle/add'])
        bad=copy.deepcopy(d)
        for k,f in bad['resources']:
            if k=='MANGLE':f['disabled']='false';break
        with self.assertRaisesRegex(ValueError,'STAGE_NOT_DISABLED'):self.stage.run(bad)
        self.assertFalse(self.fake.writes)
    def test_ambiguous_foreign_row_never_removed(self):
        d=self.setup_stage(7)
        self.fake.fail=lambda k:k=='MANGLE'
        with self.assertRaises(ConnectionError):self.stage.run(d)
        self.fake.data['MANGLE'][0]['dst-port']='1'
        with self.assertRaisesRegex(ValueError,'STAGE_FIELD_MANGLE_DST_PORT'):self.stage.cleanup()
        self.assertTrue(self.fake.data['MANGLE'])

if __name__=='__main__':unittest.main()
