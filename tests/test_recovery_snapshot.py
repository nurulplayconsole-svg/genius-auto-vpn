import base64
import contextlib
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
import recovery_snapshot as r


def key(byte):
    return base64.b64encode(bytes([byte])*32).decode()


def fixture(root):
    files={
        r.K: (key(1)+'\n').encode(),
        'etc/genius-auto-vpn-r18/monitor.key':b'x'*32,
        r.V+'vault.key':b'y'*32,
        r.V+'fleet.json':json.dumps({'schema':1,'rows':[{'slot':2,'name':'example',
                          'secret':'f'*64,'control':'active'}]}).encode(),
        r.C: ('genius-r70-2 genius-r70 "'+'f'*64+'" 10.253.247.2\n').encode(),
        r.S+'sources.json':b'{}',
    }
    journal=r.A+'r55-fleet/'+'a'*64+'/r49-stage.json'
    files[journal]=b'{}'
    for path, data in files.items():
        p=root/path
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data);p.chmod(0o600)
    for path in (*r.LOCKS,journal.removesuffix('.json')+'.lock'):
        p=root/path;p.parent.mkdir(parents=True,exist_ok=True);p.touch(mode=0o600)
    for path in r.DBS:
        p=root/path;p.parent.mkdir(parents=True,exist_ok=True)
        with contextlib.closing(sqlite3.connect(p)) as c:
            if path==r.P:
                c.execute('CREATE TABLE reservations(name,ip,public_key)')
                c.execute("INSERT INTO reservations VALUES ('example2','10.253.246.2',?)",(key(2),))
                c.execute('CREATE TABLE retired(state)')
            elif path==r.M:
                c.execute('CREATE TABLE managed(name,ip,peer)')
                c.execute("INSERT INTO managed VALUES ('example2','10.253.246.2',?)",(key(2),))
            elif path==r.D:
                c.execute('CREATE TABLE sessions(token)')
                c.execute("INSERT INTO sessions VALUES ('session-secret')")
            else:
                c.execute('CREATE TABLE tx(n)')
            c.commit()
        p.chmod(0o600)


class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        fixture(self.root)
    def tearDown(self):
        self.tmp.cleanup()
    def capture(self):
        return r.capture(self.root,live=False)
    def test_roundtrip(self):
        files,counts=self.capture()
        self.assertEqual(counts,{'v7_reservations':1,'v7_managed':1,'v6_active':1,'v6_reserved':1})
        self.assertEqual(r.decode(r.encode(files)),files)
        with contextlib.closing(r.db_from(files[r.D])) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM sessions').fetchone(),(0,))
        with contextlib.closing(sqlite3.connect(self.root/r.D)) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM sessions').fetchone(),(1,))
    def test_encryption_and_tamper(self):
        files,_=self.capture()
        k=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        env=r.encrypt(files,k.public_key())
        self.assertEqual(r.decrypt(env,lambda b:k.decrypt(b,r.OAEP)),files)
        cipher=bytearray(base64.b64decode(env['cipher']))
        cipher[-1]^=1
        env['cipher']=base64.b64encode(cipher).decode()
        with self.assertRaises(Exception):
            r.decrypt(env,lambda b:k.decrypt(b,r.OAEP))
    def test_chap_mismatch(self):
        (self.root/r.C).write_text('invalid')
        with self.assertRaisesRegex(r.Review,'CHAP_MISMATCH'):
            self.capture()
    def test_binding_mismatch(self):
        with contextlib.closing(sqlite3.connect(self.root/r.M)) as c:
            c.execute("UPDATE managed SET ip='10.253.246.3'");c.commit()
        with self.assertRaisesRegex(r.Review,'MANAGED_BINDING'):
            self.capture()
    def test_pending_retire(self):
        with contextlib.closing(sqlite3.connect(self.root/r.P)) as c:
            c.execute("INSERT INTO retired VALUES ('PENDING')");c.commit()
        with self.assertRaisesRegex(r.Review,'RETIREMENT_PENDING'):
            self.capture()
    def test_symbolic_link(self):
        p=self.root/r.K
        p.unlink();p.symlink_to('/dev/null')
        with self.assertRaisesRegex(r.Review,'SYMLINK'):
            self.capture()
    def test_busy(self):
        with (self.root/r.LOCKS[0]).open('rb') as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.capture()
    def test_busy_late_lock_releases_earlier_locks(self):
        with (self.root/r.LOCKS[2]).open('rb') as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(r.Busy) as e:
                self.capture()
            self.assertEqual(e.exception.category,'V7_STAGE_DB')
            for n in r.LOCKS[:2]:
                with (self.root/n).open('rb') as earlier:
                    fcntl.flock(earlier,fcntl.LOCK_EX|fcntl.LOCK_NB)
    def test_retry_after_conflict(self):
        log=[]
        with patch.object(r.time,'sleep'),patch.object(r.random,'uniform',return_value=.2):
            with patch.object(r,'capture',side_effect=[r.Busy('V6_FLEET'),r.Review('SQLITE_CHANGED'),('files','counts')]):
                self.assertEqual(r.capture_retry(180,log=log.append),('files','counts'))
        self.assertIn('R81_CAPTURE_ATTEMPTS=3',log)
        self.assertIn('LOCK_V6_FLEET',log[0])
    def test_timeout_reports_category(self):
        log=[]
        with self.assertRaisesRegex(r.Review,'BUSY_RETRY_LATER'):
            r.capture_retry(0,collect=lambda: (_ for _ in ()).throw(r.Busy('V7_ROUTER_JOURNAL')),log=log.append)
        self.assertIn('LOCK_V7_ROUTER_JOURNAL',log[-1])
    def test_fatal_does_not_retry(self):
        with patch.object(r,'capture',side_effect=r.Review('CHAP_MISMATCH')) as c:
            with self.assertRaisesRegex(r.Review,'CHAP_MISMATCH'):
                r.capture_retry(180,log=lambda _:None)
            self.assertEqual(c.call_count,1)

    def test_unlisted_path(self):
        files,_=self.capture()
        files['etc/shadow']=b'x'
        with self.assertRaisesRegex(r.Review,'FILE_SET'):
            r.encode(files)
    def test_wal(self):
        with contextlib.closing(sqlite3.connect(self.root/r.P)) as c:
            c.execute('PRAGMA journal_mode=WAL')
            c.execute("INSERT INTO reservations VALUES ('wal-peer','10.253.246.3',?)",(key(3),))
            c.commit()
            files,counts=self.capture()
        self.assertEqual(counts['v7_reservations'],2)

if __name__=='__main__':
    unittest.main()
