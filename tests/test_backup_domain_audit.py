import copy
import json
import unittest
from cryptography.hazmat.primitives.asymmetric import rsa

import backup_domain_audit as a
import portable_recovery as portable
import recovery_snapshot as snap
import restore_state as restore
import test_restore_state as fixture


class ArchiveContinuity(unittest.TestCase):
    def setUp(self):
        base = fixture.RestoreState('test_full_plan')
        base.setUp()
        self.addCleanup(base.doCleanups)
        self.files = base.files
        self.v7path = base.v7path
        self.v6path = base.v6path
        self.server = a.server_public_key(self.files)
        peer = {'endpoint-address':a.DOMAIN, 'endpoint-port':a.PORT,
                'public-key':self.server}
        j = json.loads(self.files[self.v7path])
        j.update(state='OWNED',peer=copy.deepcopy(peer),original_peer=copy.deepcopy(peer))
        self.files[self.v7path] = restore.compact(j)

    def audit(self, v7=1, v6=1):
        return a.audit(self.files, lambda x:x, v7, v6)

    def update_v7(self, **changes):
        j = json.loads(self.files[self.v7path])
        j.update(changes)
        self.files[self.v7path] = restore.compact(j)

    def test_encrypted_roundtrip_aggregate_proof(self):
        key = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        raw = portable.encode(self.files,key.public_key())
        self.files,_ = portable.decode(raw,key)
        p = self.audit()
        self.assertEqual(p['v7_domain_and_server_identity_verified'],1)
        self.assertEqual(p['v6_recovery_journal_verified'],1)
        self.assertFalse(p['v6_router_dns_scheduler_in_server_snapshot'])
        self.assertFalse(p['production_ready'])
        report = json.dumps(p)
        for secret in (self.server,'synthetic-password','synthetic-pass','10.253.246.2'):
            self.assertNotIn(secret,report)

    def test_expected_fleet_count_mismatch(self):
        with self.assertRaisesRegex(snap.Review,'FLEET_CHANGED'):
            self.audit(4,2)

    def test_missing_v7_journal(self):
        self.files.pop(self.v7path)
        with self.assertRaisesRegex(snap.Review,'V7_JOURNAL_MISSING'):
            self.audit()

    def test_missing_v6_journal(self):
        self.files.pop(self.v6path)
        with self.assertRaisesRegex(snap.Review,'V6_JOURNAL_MISSING'):
            self.audit()

    def test_current_and_original_domain_must_both_match(self):
        original = self.files[self.v7path]
        for field in ('peer','original_peer'):
            with self.subTest(field=field):
                self.files[self.v7path] = original
                j = json.loads(original)
                j[field]['endpoint-address'] = '34.2.142.71'
                self.files[self.v7path] = restore.compact(j)
                with self.assertRaisesRegex(snap.Review,'V7_DOMAIN_MISMATCH'):
                    self.audit()

    def test_wrong_server_identity(self):
        j = json.loads(self.files[self.v7path])
        j['original_peer']['public-key'] = 'wrong'
        self.files[self.v7path] = restore.compact(j)
        with self.assertRaisesRegex(snap.Review,'V7_SERVER_IDENTITY_MISMATCH'):
            self.audit()

    def test_wrong_endpoint_port(self):
        j = json.loads(self.files[self.v7path])
        j['peer']['endpoint-port'] = '51820'
        self.files[self.v7path] = restore.compact(j)
        with self.assertRaisesRegex(snap.Review,'V7_ENDPOINT_PORT_MISMATCH'):
            self.audit()

    def test_not_owned(self):
        self.update_v7(state='RETIRING')
        with self.assertRaisesRegex(snap.Review,'V7_JOURNAL_NOT_OWNED_CLEAN'):
            self.audit()

    def test_pending_journal(self):
        self.update_v7(pending={'op':'add'})
        with self.assertRaisesRegex(snap.Review,'JOURNAL_REVIEW_REQUIRED'):
            self.audit()

    def test_missing_original_peer(self):
        self.update_v7(original_peer=None)
        with self.assertRaisesRegex(snap.Review,'V7_PEER_JOURNAL_MISSING'):
            self.audit()
