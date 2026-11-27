import contextlib
import pathlib
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import source_domain_audit as a

class Audit(unittest.TestCase):
    def test_endpoint(self):
        self.assertEqual(a.classify(a.OLD_PUBLIC),'OLD_IPV4')
        self.assertEqual(a.classify('BGP.GENIUSAPPS.STORE.'),'DOMAIN')
        for example in ('evil.test','bgp.geniusapps.store.evil.test',None):
            self.assertEqual(a.classify(example),'OTHER')
    def test_no_error_data(self):
        self.assertEqual(a.safe_error(ValueError('TOPSECRET123')),'ValueError')
        self.assertEqual(a.safe_error(a.AuditError('JOURNAL_MISSING')),'JOURNAL_MISSING')
    def test_retry(self):
        counter=0
        @contextlib.contextmanager
        def lock():
            nonlocal counter
            counter+=1
            if counter==1:raise BlockingIOError()
            yield
        with patch.object(a.time,'sleep'):
            self.assertEqual(a.retry_lock(lock,lambda:42),42)
        self.assertEqual(counter,2)
    def test_write_rejected(self):
        with self.assertRaises(RuntimeError):
            a.reject_write('/interface/set')
    def test_read_only_db(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'db'
            with sqlite3.connect(p) as c:
                c.execute('CREATE TABLE demo (n INTEGER)');c.execute('INSERT INTO demo VALUES (1)')
            self.assertEqual(a.read_db(p,'SELECT * FROM demo'),[{'n':1}])
            with self.assertRaises(sqlite3.OperationalError):
                a.read_db(p,'DELETE FROM demo')
            self.assertEqual(a.read_db(p,'SELECT * FROM demo'),[{'n':1}])
    def test_no_redirect(self):
        self.assertIsNone(a.NoRedirect().redirect_request(None,None,302,None,None,'http://example.net'))
    def test_baseline_drift(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'source';p.write_text('known')
            with patch.object(a,'BASELINES',{str(p):a.sha(p)}):
                self.assertTrue(a.baseline())
                p.write_text('new')
                self.assertFalse(a.baseline())
if __name__=='__main__':unittest.main()
