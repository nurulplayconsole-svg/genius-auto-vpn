import contextlib, io, json, unittest
from unittest.mock import patch
import source_v7_shape_audit81 as a

class ShapeAudit(unittest.TestCase):
    def item(self):
        return {'kind':'FILTER','id':'*F','fields':{'chain':'input','action':'passthrough','disabled':'false','protocol':'icmp','icmp-options':'8:0','comment':'owned'}}
    def row(self):
        return dict(self.item()['fields'],**{'.id':'*F','dynamic':'false'})
    def test_mutations_blocked(self):
        with patch.object(a.pilot,'exchange') as wire:
            for command in ('/ip/firewall/filter/set','/system/scheduler/remove','/ip/firewall/mangle/add','/tool/fetch'):
                with self.assertRaisesRegex(ValueError,'READ_ONLY_COMMAND'):a.ro_exchange(None,[command])
            wire.assert_not_called()
            a.ro_exchange(None,['/ip/firewall/filter/print'])
            wire.assert_called_once()
    def test_shape_field_missing(self):
        item=self.item();row=self.row();row.pop('icmp-options')
        self.assertEqual(a.field_mismatches(item,row),['icmp-options'])
        calls=[]
        def reader(w):
            calls.append(w)
            return [{'.id':'*F','dynamic':'false','icmp-options':'8:0-0'}]
        data=a.reread_field(item,row,'icmp-options',reader)
        self.assertEqual(data['exact_query'],'MATCH')
        self.assertEqual(calls,[['/ip/firewall/filter/print','=.proplist=.id,dynamic,icmp-options','?.id=*F']])
    def test_identity_required(self):
        row=self.row();row['.id']='*A'
        with self.assertRaisesRegex(ValueError,'FIELD_QUERY_IDENTITY'):a.reread_field(self.item(),row,'icmp-options',lambda w:None)
    def test_focused_identity_mismatch(self):
        data=a.reread_field(self.item(),self.row(),'icmp-options',lambda w:[{'.id':'*D','icmp-options':'8:0-0'}])
        self.assertEqual(data,{'exact_query':'IDENTITY_REVIEW'})
    def test_never_leak_values(self):
        for field in ('comment','on-event','src-address','policy','in-interface','dst-port'):
            x=a.field_detail(field,'secret-A','secret-B')
            self.assertEqual(x,{'expected_class':'TEXT','observed_class':'TEXT'})
        self.assertNotIn('secret',json.dumps(a.field_detail('icmp-options','secret','unexpected')))
    def test_inspect_no_verify_or_mutations(self):
        item=self.item();row=self.row();row.pop('icmp-options')
        j={'failover81':{'schema':1,'version':7,'tag':'g81fg0123456789ab','phase':'ACTIVE','pending':None,'items':[item]}}
        def call(w):
            self.assertTrue(w[0].endswith('/print'))
            return [{'.id':'*F','icmp-options':'8:0-0'}]
        out=io.StringIO()
        with patch.object(a.fo.Runtime,'snapshot',return_value={'FILTER':[row]}),patch.object(a.fo.Runtime,'verify',side_effect=AssertionError('verify may mutate')),contextlib.redirect_stdout(out):
            self.assertTrue(a.inspect(j,call))
        self.assertIn('"exact_query": "MATCH"',out.getvalue())
        self.assertIn('"shape_failed": 1',out.getvalue())
    def test_pending_refused(self):
        j={'failover81':{'schema':1,'version':7,'tag':'g81fg0123456789ab','phase':'ACTIVE','pending':{'op':'add'},'items':[self.item()]}}
        with self.assertRaisesRegex(ValueError,'STRICT_JOURNAL_NOT_STABLE'):a.inspect(j,lambda w:None)

if __name__=='__main__':unittest.main()
