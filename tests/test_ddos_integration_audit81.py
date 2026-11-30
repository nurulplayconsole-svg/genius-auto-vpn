import json, os, sqlite3, tempfile, unittest
from pathlib import Path
import source_ddos_integration_audit81 as m

class TestIntegrationAudit(unittest.TestCase):
    def test_current_repository_controller_conflict_guard(self):
        root=Path(m.__file__).resolve().parent
        for path in ('source-r8125/production_router.py','payload/opt/genius-auto-vpn-r55/production_router.py'):
            d=m.source_flags((root/path).read_bytes())
            self.assertTrue(d['new_routing_conflict_guard'])
            self.assertTrue(d['attest_calls_validate_rules'])
    def test_strict_projection_hook_detection(self):
        raw=b"""class Router:
    def __init__(self):
        self._fo=None
        self._fo_read=self.read
        def projected(keys):return self._fo_read(keys)
        self.read=projected
    def attest(self):
        need(False,'NEW_ROUTING_CONFLICT')
        validate_rules()
    def sync(self):pass
    def retire(self):pass
"""
        self.assertTrue(m.source_flags(raw)['strict_projection_hook'])
    def test_request_read_only_existing_and_absent(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'admin.sqlite3'
            with sqlite3.connect(p) as db:
                db.execute('CREATE TABLE admins (secret TEXT)')
                db.execute("INSERT INTO admins VALUES ('do-not-read')")
            p.chmod(0o600)
            self.assertFalse(m.request_summary(p)['table_exists'])
            with sqlite3.connect(p) as db:
                db.execute('CREATE TABLE ddos81_requests (ip,name,version,updated)')
                db.executemany('INSERT INTO ddos81_requests VALUES(?,?,?,0)',[(m.OPSS,'OPSS','7'),('10.253.247.2','X','6')])
            result=m.request_summary(p)
            self.assertTrue(result['opss_requested']);self.assertEqual(result['selected'],2)
            self.assertNotIn('do-not-read',str(result))
    def test_identity_mismatch_not_authorized(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'admin.sqlite3'
            with sqlite3.connect(p) as db:
                db.execute('CREATE TABLE ddos81_requests (ip,name,version,updated)')
                db.execute('INSERT INTO ddos81_requests VALUES(?,?,?,0)',(m.OPSS,'OTHER','7'))
            p.chmod(0o600)
            d=m.request_summary(p);self.assertFalse(d['opss_requested']);self.assertTrue(d['opss_identity_mismatch'])
    def test_no_symlink_or_group_writable_state(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'state';p.write_text('{}');p.chmod(0o666)
            with self.assertRaises(ValueError):m.safe_read(p)
            p.chmod(0o600);q=Path(d)/'link';q.symlink_to(p)
            with self.assertRaises(OSError):m.safe_read(q)
    def test_journal_output_is_minimal(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'j';p.write_text(json.dumps({'state':'OWNED','ip':m.OPSS,'secret':'never output','binding':'do not print','port81':{'phase':'ACTIVE'},'failover81':{'phase':'ACTIVE','items':[{'id':'*1'}]},'failover81_report':{'status':'ACTIVE'}}));p.chmod(0o600)
            data=m.journal_summary([p],True)
            self.assertEqual(data['opss']['strict_object_count'],1)
            self.assertNotIn('secret',str(data));self.assertNotIn('binding',str(data))
            self.assertEqual(data['strict_states'],{'ACTIVE':1})
