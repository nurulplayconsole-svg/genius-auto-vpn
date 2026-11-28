import ast,hashlib,importlib.util,time,unittest,stat
from types import SimpleNamespace
from unittest.mock import Mock
from pathlib import Path
from unittest.mock import patch
import source_port_activate81 as s
from test_r8125_runtime import Peer

class Source(unittest.TestCase):
    def test_exact_source_manifest_and_compile(self):
        files=s.candidate()
        self.assertEqual(len(files),17)
        self.assertEqual(len(s.BASELINES),10)
        self.assertEqual(set(files),set(s.BASELINES)|set(s.NEW))
        self.assertTrue(all(x.startswith(('opt/genius-auto-vpn-r55/','opt/genius-fast77/','opt/genius-l2tp-r70/')) for x in files))
        self.assertTrue(all('__R81_' not in d.decode() for d in files.values()))
    def test_source_preserves_r53_domain_and_phone(self):
        c=s.candidate()
        daemon=c['opt/genius-auto-vpn-r55/production_daemon.py'].decode()
        router=c['opt/genius-auto-vpn-r55/production_router.py'].decode()
        fast=c['opt/genius-fast77/controller77.py'].decode()
        self.assertIn("need(json.loads(p.read_text())['state']=='CLEAN','R53_RECOVERY_REQUIRED')",daemon)
        self.assertNotIn('FRESH_LINEAGE_REQUIRED',daemon)
        self.assertIn("'ENDPOINT_DOMAIN'",router)
        self.assertIn('finish_domain_migration',router)
        self.assertIn("PHONE_CHAINS=",fast)
        self.assertIn("phone_rule(z)",fast)
        self.assertIn("f._port.project(v,own)",fast)
        self.assertIn("EXPECTED.read_text().strip()",fast)
    def test_missing_marker_directory_preflight_is_read_only(self):
        parent=Mock()
        parent.lstat.side_effect=FileNotFoundError()
        parent.parent.lstat.return_value=SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0)
        with patch.object(s,'MARK',SimpleNamespace(parent=parent)):
            self.assertFalse(s.marker_parent())
            parent.mkdir.assert_not_called()
    def test_marker_directory_created_only_for_activation(self):
        parent=Mock()
        parent.lstat.side_effect=[FileNotFoundError(),SimpleNamespace(st_mode=stat.S_IFDIR|0o700,st_uid=0)]
        parent.parent.lstat.return_value=SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0)
        with patch.object(s,'MARK',SimpleNamespace(parent=parent)):
            self.assertTrue(s.marker_parent(create=True))
        parent.mkdir.assert_called_once_with(mode=0o700)
    def test_unsafe_marker_directory_not_accepted(self):
        parent=Mock()
        parent.lstat.return_value=SimpleNamespace(st_mode=stat.S_IFLNK|0o777,st_uid=0)
        with patch.object(s,'MARK',SimpleNamespace(parent=parent)):
            with self.assertRaisesRegex(s.Review,'MARKER_PARENT'):s.marker_parent()
    def test_diagnostic_known_path_only(self):
        self.assertEqual(s.error_label(FileNotFoundError(2,'missing',str(s.MARK.parent))),'FileNotFoundError:'+str(s.MARK.parent))
        self.assertEqual(s.error_label(FileNotFoundError(2,'missing','/private/secret')),'FileNotFoundError:UNEXPECTED_PATH')
    def test_status_never_accepts_partial_fleet(self):
        now=int(time.time());d=dict(updated=now,status='SYNCED',enrolled_managed=4,ready=4,synced=4,review=0,waiting=0,paused=0,retirement_requested=0)
        self.assertTrue(s.normal(7,d))
        self.assertFalse(s.normal(7,dict(d,synced=3)))
        self.assertFalse(s.normal(7,dict(d,updated=now-300)))
    def test_restore_capabilities_before_journal_removal(self):
        r=Peer(7);r.engine.sync(7,r.draft())
        def fail(p):
            self.assertIn('port81',r.j)
            self.assertFalse(r.data['LEASE'])
            raise ConnectionError('interrupted capability restore')
        r.engine.finish_withdraw=fail
        with self.assertRaises(ConnectionError):r.engine.withdraw()
        self.assertIn('port81',r.j)
        self.assertEqual(r.j['port81']['phase'],'WITHDRAW')
        r.engine.finish_withdraw=lambda p:None
        r.engine.withdraw();self.assertNotIn('port81',r.j)
    def test_collision_refused_without_new_journal(self):
        r=Peer(7);draft=r.draft()
        r.data['MANGLE'].append({'.id':'*AA','comment':draft['separate_mark']+'-unowned'})
        with self.assertRaisesRegex(ValueError,'PORT_NEW_TAG_COLLISION'):r.engine.sync(7,draft)
        self.assertNotIn('port81',r.j);self.assertFalse(r.writes)

if __name__=='__main__':unittest.main()
