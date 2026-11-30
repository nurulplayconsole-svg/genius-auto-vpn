import ast, contextlib, io, json, os, unittest
from pathlib import Path
from unittest.mock import patch
import source_v7_review_detail81 as d

class ReviewDetail(unittest.TestCase):
    def setUp(self):
        self.raw=d.BASE.read_bytes()
        self.new=d.patch(self.raw)
        tree=ast.parse(self.new)
        helper=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='r81_review_detail')
        main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='main')
        wrapper=next(n for n in main.body if isinstance(n,ast.FunctionDef) and n.name=='r81_traced_work')
        self.env={'os':os,'json':json}
        exec(compile(ast.Module(body=[helper,wrapper],type_ignores=[]),'production_worker.py','exec'),self.env)
    def test_exact_base(self):
        self.assertEqual(d.sha(self.raw),d.EXPECTED)
        self.assertEqual(d.sha(self.new),'866863b3b73a8d9199089a0faa24e1358d2a358d64d6a13a3f38b147fc584c42')
        with self.assertRaisesRegex(ValueError,'WORKER_BASE_HASH'):d.patch(self.raw+b'\n')
    def test_return_preserved(self):
        obj={'ok':True,'port_ready':True,'private':'not logged'}
        self.env['work']=lambda p,t:obj
        out=io.StringIO()
        with contextlib.redirect_stdout(out):self.assertIs(self.env['r81_traced_work']({'ip':d.TARGETS[0]},0),obj)
        self.assertEqual(d.parse_rows(out.getvalue()),{d.TARGETS[0]:{'ip':d.TARGETS[0], 'result':'RETURNED','port_ready':True}})
        self.assertNotIn('not logged',out.getvalue())
    def test_error_identity_preserved(self):
        e=ValueError('do-not-log-secret')
        def work(*_):raise e
        self.env['work']=work
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(ValueError) as cm:self.env['r81_traced_work']({'ip':d.TARGETS[1]},0)
        self.assertIs(cm.exception,e)
        self.assertNotIn('do-not-log-secret',out.getvalue())
        a=d.parse_rows(out.getvalue())[d.TARGETS[1]]
        self.assertEqual(a['error_type'],'ValueError')
        self.assertTrue(any(f['file']=='production_worker.py' for f in a['frames']))
    def test_other_peer_unchanged(self):
        self.env['work']=lambda *a:{'ok':True}
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.env['r81_traced_work']({'ip':'10.253.246.2'},0)
        self.assertEqual(out.getvalue(),'')
    def test_logger_failure_not_propagated(self):
        self.env['work']=lambda *a:{'ok':True}
        class Fail:
            def write(self,_):raise OSError()
        with contextlib.redirect_stdout(Fail()):self.assertEqual(self.env['r81_traced_work']({'ip':d.TARGETS[0]},0),{'ok':True})
    def test_journal_allowlist(self):
        row={'ip':d.TARGETS[0],'result':'ERROR','error_type':'secret','secret':'no','frames':[{'file':'production_worker.py','line':100,'function':'main','raw':'no'},{'file':'secret.py','line':1,'function':'private'}]}
        r=d.parse_rows(d.PREFIX+json.dumps(row))[d.TARGETS[0]]
        self.assertEqual(r,{'ip':d.TARGETS[0],'result':'ERROR','error_type':'OTHER','frames':[{'file':'production_worker.py','line':100,'function':'main'}]})
    def test_bad_journal_rows(self):
        self.assertEqual(d.parse_rows(d.PREFIX+'invalid\n'+d.PREFIX+'[]\n'+d.PREFIX+json.dumps({'ip':'10.253.246.2','result':'ERROR'})),{})

if __name__=='__main__':unittest.main()
