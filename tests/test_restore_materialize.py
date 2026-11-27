import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
import time
from unittest.mock import patch

import restore_state as state
import restore_materialize as m
import recovery_snapshot as s
import fresh_install as f
import restore_install
from test_restore_state import RestoreState as _RestoreFixture
from test_recovery_snapshot import key


class Materialize(unittest.TestCase):
    def setUp(self):
        # Same validated synthetic credential and journal fixture used in R81.8.
        fixture=_RestoreFixture('test_full_plan')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.files=fixture.files
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.uid=os.getuid();self.gid=os.getgid()
        self.write(m.MARK,m.MARK_VALUE)
        self.write(s.K,(key(7)+'\n').encode())
        self.write(state.MONITOR_KEY,b'k'*32)
        self.write(s.V+'vault.key',b'v'*32)
        self.write(s.V+'fleet.json',b'{"schema":1,"rows":[]}')
        self.write(s.C,b'')
        self.write(state.REGISTRY,b'{"rows":[]}')
        self.make_db(s.P, ['CREATE TABLE reservations(name,ip,public_key)'])
        self.make_db(state.STAGE,['CREATE TABLE tx(state)'])
        self.make_db(s.D,['CREATE TABLE users(name)',"INSERT INTO users VALUES ('new_admin')"])
        self.admin=(self.root/s.D).read_bytes()

    def write(self,n,data):
        p=self.root/n;p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data);p.chmod(0o600)

    def make_db(self,n,commands):
        p=self.root/n;p.parent.mkdir(parents=True,exist_ok=True)
        c=sqlite3.connect(p)
        try:
            for statement in commands:c.execute(statement)
            c.commit()
        finally:c.close()
        p.chmod(0o600)

    def materialize(self):
        return m.materialize(self.root,self.files,self.uid,self.gid,lambda x:x,self.uid,self.gid)

    def assert_seed(self):
        self.assertEqual((self.root/s.K).read_bytes(),(key(7)+'\n').encode())
        self.assertEqual((self.root/s.D).read_bytes(),self.admin)

    def test_exact_materialize(self):
        result=self.materialize()
        self.assertEqual(result['journals'],2)
        self.assertEqual((self.root/s.D).read_bytes(),self.admin)
        self.assertNotIn('entries',result)
        for n,data in self.files.items():
            if n==s.D:continue
            self.assertEqual((self.root/n).read_bytes(),data)
            self.assertEqual((self.root/n).stat().st_mode&0o777,0o600)
        self.assertFalse(any(self.root.rglob('.r81-restore-*')))
        self.assertFalse((self.root/'var/lib/genius-auto-vpn-r55/status.json').exists())

    def test_refuses_existing_destination(self):
        self.write(s.M,b'foreign')
        with self.assertRaisesRegex(s.Review,'RESTORE_UNEXPECTED_DESTINATION'):self.materialize()
        self.assert_seed()

    def test_refuses_existing_marker(self):
        self.write(m.MARK,b'OLD\n')
        with self.assertRaisesRegex(s.Review,'RESTORE_INSTALL_MARKER'):self.materialize()
        self.assert_seed()

    def test_refuses_symlink(self):
        p=self.root/s.M;p.parent.mkdir(parents=True)
        p.symlink_to(self.root/s.D)
        with self.assertRaisesRegex(s.Review,'RESTORE_SYMLINK'):self.materialize()
        self.assert_seed()

    def test_refuses_db_sidecar(self):
        self.write(s.P+'-wal',b'foreign')
        with self.assertRaisesRegex(s.Review,'RESTORE_DB_SIDECAR'):self.materialize()
        self.assert_seed()

    def test_refuses_nonempty_seed(self):
        c=sqlite3.connect(self.root/s.P)
        try:c.execute("INSERT INTO reservations VALUES ('other','10.253.246.2','key')");c.commit()
        finally:c.close()
        with self.assertRaisesRegex(s.Review,'RESTORE_SEEDED_PEERS'):self.materialize()
        self.assert_seed()

    def test_refuses_hardlinked_seed(self):
        os.link(self.root/s.K,self.root/'unexpected-copy')
        with self.assertRaisesRegex(s.Review,'RESTORE_FILE_MODE'):self.materialize()
        self.assert_seed()

    def test_refuses_unrelated_path(self):
        self.files['etc/shadow']=b'no'
        with self.assertRaisesRegex(s.Review,'FILE_SET'):self.materialize()
        self.assert_seed()

    def test_refuses_tampered_credential(self):
        self.files[state.MONITOR_KEY]=b'z'*32
        with self.assertRaisesRegex(s.Review,'V7_VAULT_AUTHENTICATION'):self.materialize()
        self.assert_seed()


class FeedAndFence(unittest.TestCase):
    def test_registry_report(self):
        reg={'revision':'r','rows':[{'id':'a','enabled':True},{'id':'b','enabled':False}]}
        report={'revision':'r','policy_revision':'p','prefixes':1,'updated':time.time(),
                'rows':[{'id':'b','status':'DISABLED'},{'id':'a','status':'OK'}]}
        policy={'policy_sha256':'p','prefix_count':1}
        f.check_policy_report(reg,report,policy)
        for bad in [{**report,'policy_revision':'other'},{**report,'updated':0},
                    {**report,'rows':[{'id':'a','status':'LAST_GOOD'},{'id':'b','status':'DISABLED'}]}]:
            with self.assertRaises(f.Review):f.check_policy_report(reg,bad,policy)
    def test_restore_excludes_mutating_units(self):
        self.assertNotIn(f.V7_ROUTE,f.RESTORE_UNITS)
        self.assertNotIn(f.V6_ROUTE,f.RESTORE_UNITS)
        self.assertNotIn(f.RECOVERY,f.RESTORE_UNITS)
        self.assertNotIn(f.GATE,f.RESTORE_UNITS)
        self.assertIn(f.WG,f.RESTORE_UNITS)
        self.assertIn(f.V6,f.RESTORE_UNITS)
        self.assertIn(f.HTTPS,f.RESTORE_UNITS)
    def test_management_perimeter(self):
        text=f.perimeter_text('ens4',management_only=True)
        section=text.split('chain forward {',1)[1]
        self.assertIn('policy drop;',section)
        self.assertNotIn('accept',section)
        self.assertNotIn('iifname',section)


if __name__=='__main__':unittest.main()
