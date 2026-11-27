import base64
import json
import contextlib
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import cloud_recovery_setup as setup
import recovery_cloud as c
import recovery_snapshot as s
from test_recovery_snapshot import fixture

c.configure("test-project-r81","123456789012")
setup.configure("test-project-r81","123456789012","192.0.2.1")


class Cloud(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    def setUp(self):
        self.conf={'schema':1,'project':c.PROJECT,'source_instance':'1234',
                   'source_service_account':c.OLD_SA,'key_version':c.KEY,
                   'public_key_pem':self.key.public_key().public_bytes(
                       serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        fixture(self.root)
        self.files,self.counts=s.capture(self.root,live=False)
        self.row={'name':'snapshots/2026-11-27T23:00:00+00:00_test.jsonl',
                  'generation':'100','size':'100','timeCreated':'2026-11-27T23:00:00Z'}
    def tearDown(self):self.temp.cleanup()
    def test_config(self):
        _,key=c.validate_config(self.conf)
        self.assertEqual(key.public_numbers(),self.key.public_key().public_numbers())
        for name,value in [('source_service_account','wrong'),('key_version','wrong'),('project','wrong')]:
            with self.assertRaises(c.Review):c.validate_config(dict(self.conf,**{name:value}))
    def test_envelope_readback(self):
        raw=c.build_message(self.files,self.conf,self.key.public_key())
        d=c.parse_message(raw,self.conf)
        files=s.decrypt(d['payload'],lambda wrapped:self.key.decrypt(wrapped,s.OAEP))
        self.assertEqual(files,self.files)
        client=unittest.mock.Mock()
        client.list.return_value=[self.row]
        client.object.return_value=raw+b'\n'
        self.assertEqual(c.readback(client,raw,int(time.time()),0,lambda x:None),self.row)
        client.object.return_value=b'{}\n'
        with self.assertRaisesRegex(c.Review,'STORAGE_READBACK_TIMEOUT'):
            c.readback(client,raw,int(time.time()),0,lambda x:None)
    def test_source_mismatch_no_upload(self):
        client=unittest.mock.Mock()
        client.config.return_value=(self.conf,self.key.public_key())
        with self.assertRaisesRegex(c.Review,'PUBLISHER_VM_MISMATCH'):
            c.publish_once(client,('5678',c.OLD_SA),lambda: self.fail('capture called'))
        client.publish.assert_not_called()
    def test_kms_crc(self):
        self.assertEqual(c.crc32c(b'123456789'),0xe3069283)
        client=c.Client(lambda:'x')
        raw=b'a'*32
        doc={'plaintext':base64.b64encode(raw).decode(),'plaintextCrc32c':str(c.crc32c(raw)),
             'verifiedCiphertextCrc32c':True}
        with patch.object(client,'request',return_value=json.dumps(doc).encode()):
            self.assertEqual(client.unwrap(bytes(384)),raw)
        with patch.object(client,'request',return_value=json.dumps(dict(doc,verifiedCiphertextCrc32c=False)).encode()):
            with self.assertRaises(c.Review):client.unwrap(bytes(384))
    def test_restore_identity(self):
        client=unittest.mock.Mock()
        with self.assertRaisesRegex(c.Review,'RECOVERY_VM_IDENTITY'):
            c.check_restore(client,('1234',c.OLD_SA))
        client.config.assert_not_called()
    def test_latest(self):
        client=unittest.mock.Mock()
        client.list.return_value=[self.row]
        a=c.build_message(self.files,self.conf,self.key.public_key(),int(time.time())-30)
        b=c.build_message(self.files,self.conf,self.key.public_key(),int(time.time())-20)
        client.object.return_value=b+b'\n'+a+b'\n'
        self.assertEqual(c.latest(client,self.conf)['id'],json.loads(b)['id'])
        client.object.return_value=b'{}\n'
        with self.assertRaises(c.Review):c.latest(client,self.conf)
    def test_list_name_safety(self):
        self.assertTrue(c.valid_object(self.row['name']))
        self.assertFalse(c.valid_object('other/backup.jsonl'))
        self.assertFalse(c.valid_object('snapshots/../backup.jsonl'))
        with self.assertRaises(c.Review):
            c.Client(lambda:'x').object('other.json')


class Provision(unittest.TestCase):
    def test_source_identity(self):
        row={'status':'RUNNING','id':'1234','networkInterfaces':[{'accessConfigs':[{'natIP':setup.IP}]}],
             'serviceAccounts':[{'email':setup.SOURCE,'scopes':[setup.PUBSUB_SCOPE]}]}
        self.assertEqual(setup.source_instance([row]),'1234')
        with self.assertRaises(setup.Review):setup.source_instance([row,row])
        with self.assertRaises(setup.Review):setup.source_instance([dict(row,status='TERMINATED')])
    def test_bucket_private(self):
        d={'name':setup.BUCKET,'projectNumber':setup.NUMBER,'location':setup.LOCATION.upper(),
           'labels':{'purpose':setup.LABEL},'iamConfiguration':{'publicAccessPrevention':'enforced',
           'uniformBucketLevelAccess':{'enabled':True}}}
        setup.bucket_ok(d)
        for change in ({'location':'US'},{'lifecycle':{'rule':[{}]}},{'iamConfiguration':{}},{'projectNumber':'1'}):
            with self.assertRaises(setup.Review):setup.bucket_ok(dict(d,**change))
    def test_no_condition_flag_on_pubsub(self):
        with patch.object(setup,'cli') as cli:
            setup.binding(('pubsub','topics','add-iam-policy-binding',setup.TOPIC),
                          setup.SOURCE,'roles/pubsub.publisher')
            self.assertNotIn('--condition=None',cli.call_args.args)
    def test_shared_config_constants(self):
        self.assertEqual(c.KEY,setup.KEYVERSION)
        self.assertEqual(c.BUCKET,setup.BUCKET)
        self.assertEqual(c.RECOVERY_SA,setup.SA)
        self.assertEqual(c.OLD_SA,setup.SOURCE)


if __name__=='__main__':unittest.main()

class Timer(unittest.TestCase):
    def test_hashes_and_units(self):
        import hashlib
        import install_recovery_timer as i
        for n,h in i.HASHES.items():
            self.assertEqual(hashlib.sha256((i.HERE/n).read_bytes()).hexdigest(),h)
        self.assertIn('OnActiveSec=10min',i.TIMER)
        self.assertIn('OnUnitInactiveSec=10min',i.TIMER)
        self.assertIn('--publish',i.SERVICE)
        self.assertNotIn('genius-auto-vpn-r55',i.SERVICE+i.TIMER)
