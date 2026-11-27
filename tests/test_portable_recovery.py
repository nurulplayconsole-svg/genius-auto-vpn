import base64
import json
import os
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa
import portable_recovery as p
import recovery_snapshot as s
from test_recovery_snapshot import fixture


class Portable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.source = self.root/'source'
        self.source.mkdir(mode=0o700)
        fixture(self.source)
        self.files, self.counts = s.capture(self.source, live=False)

    def tearDown(self):
        self.tmp.cleanup()

    def test_roundtrip(self):
        raw = p.encode(self.files, self.key.public_key())
        self.assertEqual(p.decode(raw, self.key), (self.files, self.counts))

    def test_tamper(self):
        d = json.loads(p.encode(self.files, self.key.public_key()))
        c = bytearray(base64.b64decode(d['payload']['cipher']))
        c[-1] ^= 1
        d['payload']['cipher'] = base64.b64encode(c).decode()
        with self.assertRaises(Exception):
            p.decode(json.dumps(d).encode(), self.key)

    def test_wrong_key(self):
        raw = p.encode(self.files, self.key.public_key())
        wrong = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        with self.assertRaisesRegex(p.Review, 'ARCHIVE_KEY_MISMATCH'):
            p.decode(raw, wrong)

    def test_key_files(self):
        k = p.create_key(self.root)
        self.assertEqual(p.fingerprint(k.public_key()), p.fingerprint(p.load_public(self.root/p.PUBLIC)))
        self.assertEqual(p.fingerprint(k.public_key()), p.fingerprint(p.load_private(self.root/p.PRIVATE).public_key()))
        self.assertEqual((self.root/p.PRIVATE).stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(p.Review, 'KEY_EXISTS'):
            p.create_key(self.root)

    def test_capture_readback_and_no_overwrite(self):
        dest = self.root/p.ARCHIVE
        counts, digest, size = p.capture_to(dest, self.key.public_key(), self.key,
                                            lambda:(self.files,self.counts))
        self.assertEqual(counts,self.counts)
        self.assertEqual(len(digest),64)
        self.assertEqual(size,dest.stat().st_size)
        self.assertEqual(dest.stat().st_mode & 0o777,0o600)
        with self.assertRaisesRegex(p.Review, 'ARCHIVE_EXISTS'):
            p.capture_to(dest, self.key.public_key(), collect=lambda:(self.files,self.counts))
        self.assertEqual(p.decode(dest.read_bytes(),self.key),(self.files,self.counts))

    def test_unsafe_directory(self):
        d=self.root/'public'
        d.mkdir(mode=0o755)
        with self.assertRaisesRegex(p.Review,'OUTPUT_PRIVATE_MODE'):
            p.exclusive_write(d/'a',b'test')

    def test_symlink_input(self):
        d=self.root/'link'
        d.symlink_to('/dev/null')
        with self.assertRaises(OSError):
            p.read_regular(d,123)

    def test_symlink_output_directory(self):
        d=self.root/'link'
        d.symlink_to(self.source,target_is_directory=True)
        with self.assertRaisesRegex(p.Review,'OUTPUT_DIRECTORY'):
            p.exclusive_write(d/'test',b'test')

    def test_public_only_capture(self):
        dest=self.root/'sealed.json'
        p.capture_to(dest,self.key.public_key(),collect=lambda:(self.files,self.counts))
        self.assertEqual(p.decode(dest.read_bytes(),self.key),(self.files,self.counts))
