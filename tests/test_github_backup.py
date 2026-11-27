import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
import github_backup as g
import portable_recovery as p
import recovery_snapshot as s
from test_recovery_snapshot import fixture

class Backup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        source=self.root/'source'
        source.mkdir(mode=0o700)
        fixture(source)
        self.files,self.counts=s.capture(source,live=False)
        self.raw=p.encode(self.files,self.key.public_key())
        self.env=g.git_env(self.root/'key',self.root/'known')
        self.env['GIT_ALLOW_PROTOCOL']='file'
        self.remote=self.root/'remote.git'
        g.git(['init','--bare','--initial-branch=main',str(self.remote)],self.env)
        tree=g.oid(g.git(['mktree'],self.env,self.remote,b''))
        commit=g.oid(g.git(['commit-tree',tree,'-m','init'],self.env,self.remote))
        g.git(['update-ref','refs/heads/main',commit],self.env,self.remote)
    def tearDown(self):
        self.tmp.cleanup()
    def work(self,name):
        w=self.root/name
        w.mkdir(mode=0o700)
        return w
    def test_roundtrip_and_history(self):
        one,sha,size=g.send(self.raw,self.key.public_key(),self.work('w1'),self.env,self.remote.as_uri())
        self.assertEqual(sha,hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(size,len(self.raw))
        self.assertEqual(p.decode(g.git(['show',one+':snapshot.json'],self.env,self.remote),self.key),(self.files,self.counts))
        raw2=p.encode(self.files,self.key.public_key())
        two,_,_=g.send(raw2,self.key.public_key(),self.work('w2'),self.env,self.remote.as_uri())
        self.assertNotEqual(one,two)
        self.assertEqual(g.git(['show',one+':snapshot.json'],self.env,self.remote),self.raw)
        self.assertEqual(g.git(['show',two+':snapshot.json'],self.env,self.remote),raw2)
        self.assertEqual(g.git(['rev-list','--count','main'],self.env,self.remote).strip(),b'3')
        self.assertEqual(set(g.git(['ls-tree','--name-only','main'],self.env,self.remote).decode().splitlines()),{'snapshot.json','snapshot-manifest.json'})
    def test_reject_plaintext(self):
        with self.assertRaises(Exception):
            g.send(b'private key',self.key.public_key(),self.work('w'),self.env,self.remote.as_uri())
        self.assertEqual(g.git(['rev-list','--count','main'],self.env,self.remote).strip(),b'1')
    def test_reject_wrong_key(self):
        other=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        with self.assertRaisesRegex(g.Review,'ENVELOPE_KEY'):
            g.envelope_check(self.raw,other.public_key())
    def test_readback_failure(self):
        original=g.git
        def bad(args,env,cwd=None,raw=None):
            if args[0]=='show' and str(cwd).endswith('reader.git'):
                return b'corrupted'
            return original(args,env,cwd,raw)
        with patch.object(g,'git',side_effect=bad),self.assertRaisesRegex(g.Review,'REMOTE_CIPHERTEXT_MISMATCH'):
            g.send(self.raw,self.key.public_key(),self.work('w'),self.env,self.remote.as_uri())
    def test_ssh_pinned_and_no_credentials(self):
        env=g.git_env(Path('/private/key'),Path('/private/host'))
        self.assertIn('StrictHostKeyChecking=yes',env['GIT_SSH_COMMAND'])
        self.assertIn('IdentityAgent=none',env['GIT_SSH_COMMAND'])
        self.assertEqual(env['GIT_ALLOW_PROTOCOL'],'ssh')

    def test_expected_parent_prevents_stale_restore_overwrite(self):
        with self.assertRaisesRegex(g.Review,'RECOVERY_PARENT_ADVANCED'):
            g.send(self.raw,self.key.public_key(),self.work('w'),self.env,self.remote.as_uri(),expected_parent='1'*40)
        self.assertEqual(g.git(['rev-list','--count','main'],self.env,self.remote).strip(),b'1')
