import copy,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import source_failover_repair81 as r

class TestRepair(unittest.TestCase):
    def test_probe_is_unreferenced_and_cleans_up(self):
        rows=[];seen=[]
        def read(s,path,fields,q=()):
            out=copy.deepcopy(rows)
            for x in q:
                k,v=x[1:].split('=',1);out=[a for a in out if a.get(k)==v]
            return out
        def exchange(s,w):
            assert w[0] in (r.FILTER+'add',r.FILTER+'remove')
            args=dict(x[1:].split('=',1) for x in w[1:])
            if w[0].endswith('add'):
                self.assertRegex(args['chain'],r'^g81p[0-9a-f]{12}$')
                self.assertEqual(args['action'],'drop')
                self.assertEqual(args['disabled'],'no')
                self.assertTrue(list(Path(tmp).glob('g81p*.json')))
                seen.append(args['chain'])
                args.update({'.id':'*AB','disabled':'false','dynamic':'false','invalid':'true' if args.get('out-interface','').startswith('!') else 'false'})
                rows.append(args)
            else:
                self.assertEqual(args,{'.id':'*AB'})
                rows.clear()
        with tempfile.TemporaryDirectory() as tmp,patch.object(r,'read',read),patch.object(r,'exchange',exchange):
            out=r.probe(None,{'failover81':{'phase':'PREPARE'}},Path(tmp)/'journal.json',{'fields':{'chain':'forward','action':'drop','comment':'owned','disabled':'true','out-interface':'!vpn','src-address-list':'!down'}})
            self.assertEqual(out['results']['exact'],'INVALID')
            self.assertEqual(out['results']['without_out_interface'],'VALID')
            self.assertEqual(out['cleanup'],'PASS')
            self.assertEqual(rows,[])
            self.assertEqual(list(Path(tmp).iterdir()),[])
            self.assertEqual(len(set(seen)),1)
    def test_refuses_non_prepare(self):
        with self.assertRaisesRegex(ValueError,'PROBE_PHASE'):
            r.probe(None,{'failover81':{'phase':'ACTIVE'}},Path('/tmp/never'),{'fields':{}})
if __name__=='__main__':unittest.main()
