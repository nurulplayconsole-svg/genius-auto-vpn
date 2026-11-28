import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import recovery_snapshot as snap
import restore_materialize as materializer
import restore_rehearsal as rehearsal
import test_backup_domain_audit as fixture


class RestoreRehearsal(unittest.TestCase):
    def setUp(self):
        base = fixture.ArchiveContinuity('test_encrypted_roundtrip_aggregate_proof')
        base.setUp()
        self.addCleanup(base.doCleanups)
        self.files = base.files
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.uid, self.gid = os.getuid(), os.getgid()

    def run_rehearsal(self, v7=1, v6=1):
        return rehearsal.rehearse_at(self.root,self.files,lambda x:x,v7,v6,
                                      self.uid,self.gid,self.uid,self.gid)

    def test_actual_materializer_and_roundtrip(self):
        proof = self.run_rehearsal()
        self.assertEqual((proof['v7_verified'],proof['v6_verified']),(1,1))
        self.assertEqual(proof['restored_files'],len(self.files)-1)
        self.assertTrue(proof['new_admin_preserved'])
        self.assertFalse(proof['old_admin_restored'])
        self.assertFalse(proof['production_ready'])
        self.assertNotEqual((self.root/snap.D).read_bytes(),self.files[snap.D])
        for n,data in self.files.items():
            if n == snap.D: continue
            p = self.root/n
            self.assertEqual(p.read_bytes(),data)
            self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
        self.assertFalse(any(self.root.rglob('.r81-restore-*')))

    def test_nonempty_rehearsal_root_refused(self):
        sentinel = self.root/'existing'
        sentinel.write_bytes(b'preserve')
        with self.assertRaisesRegex(snap.Review,'REHEARSAL_ROOT_NOT_EMPTY_PRIVATE'):
            self.run_rehearsal()
        self.assertEqual(sentinel.read_bytes(),b'preserve')

    def test_fleet_mismatch_no_seed_writes(self):
        with self.assertRaisesRegex(snap.Review,'FLEET_CHANGED'):
            self.run_rehearsal(4,2)
        self.assertEqual(list(self.root.iterdir()),[])

    def test_readback_mismatch_refused(self):
        real = materializer.materialize
        def corrupt(root,files,*args,**kwargs):
            result = real(root,files,*args,**kwargs)
            (root/snap.K).write_bytes(b'corrupted')
            return result
        with patch.object(materializer,'materialize',side_effect=corrupt):
            with self.assertRaisesRegex(snap.Review,'RESTORE_READBACK_BYTES'):
                self.run_rehearsal()

    def test_temp_tree_cleanup_after_rehearsal_failure(self):
        with self.assertRaisesRegex(snap.Review,'SIMULATED_FAILURE'):
            with tempfile.TemporaryDirectory() as name:
                root = Path(name)
                with patch.object(materializer,'materialize',side_effect=snap.Review('SIMULATED_FAILURE')):
                    rehearsal.rehearse_at(root,self.files,lambda x:x,1,1,
                                         self.uid,self.gid,self.uid,self.gid)
        self.assertFalse(root.exists())


class RamGuard(unittest.TestCase):
    def check(self, filesystem, swaps):
        with patch.object(Path,'lstat',return_value=SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0)), \
                patch.object(rehearsal.subprocess,'run',return_value=SimpleNamespace(stdout=filesystem)), \
                patch.object(Path,'read_text',return_value=swaps), \
                patch.object(rehearsal.resource,'setrlimit') as limit:
            rehearsal.verify_ram_environment()
            limit.assert_called_once_with(rehearsal.resource.RLIMIT_CORE,(0,0))

    def test_tmpfs_without_swap_only(self):
        self.check(b'tmpfs\n','Filename Type Size Used Priority\n')

    def test_disk_backed_run_refused(self):
        with self.assertRaisesRegex(snap.Review,'RUN_NOT_TMPFS'):
            self.check(b'ext2/ext3\n','Filename Type Size Used Priority\n')

    def test_active_swap_refused(self):
        with self.assertRaisesRegex(snap.Review,'ACTIVE_SWAP_REVIEW'):
            self.check(b'tmpfs\n','Filename Type Size Used Priority\n/swap file 10 0 -2\n')
