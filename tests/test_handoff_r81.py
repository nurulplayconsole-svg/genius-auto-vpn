import copy
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import handoff_crypto as h
import install_gate as gate
import portable_recovery as p
import recovery_handoff as rh
import recovery_snapshot as s
from test_recovery_snapshot import fixture

class HandoffTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.other = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.recovery = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.fp = h.fingerprint(cls.recovery.public_key())
        cfg = gate.make_identity_config(("12345678","TEST12345","12345678901"))
        cls.bundle = {"schema":1,"key_fingerprint":cls.fp,
                      "recovery_private_pem":cls.recovery.private_bytes(
                          serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()).decode(),
                      "identity_confirmation":cfg}
        cls.req=h.request(cls.target.public_key(),now=1000)
    def test_roundtrip(self):
        env=h.seal(self.req,self.bundle,1000,self.fp)
        self.assertNotIn("PRIVATE KEY",json.dumps(env))
        self.assertNotIn(self.bundle["identity_confirmation"]["identity_verifier"],json.dumps(env))
        k,c=h.open_bundle(self.req,env,self.target,1000,self.fp)
        self.assertEqual(h.fingerprint(k.public_key()),self.fp)
        self.assertEqual(c,self.bundle["identity_confirmation"])
    def test_wrong_target(self):
        env=h.seal(self.req,self.bundle,1000,self.fp)
        with self.assertRaises(h.Review):
            h.open_bundle(self.req,env,self.other,1000,self.fp)
    def test_expired(self):
        with self.assertRaises(h.Review):
            h.seal(self.req,self.bundle,2800,self.fp)
    def test_excessive_ttl(self):
        req=dict(self.req,expires=9999)
        with self.assertRaises(h.Review):
            h.seal(req,self.bundle,1000,self.fp)
    def test_wrong_request(self):
        env=h.seal(self.req,self.bundle,1000,self.fp)
        with self.assertRaises(h.Review):
            h.open_bundle(dict(self.req,request_id="a"*64),env,self.target,1000,self.fp)
    def test_tamper(self):
        env=h.seal(self.req,self.bundle,1000,self.fp)
        raw=bytearray(h.unb64(env["cipher"],24000)); raw[0]^=1
        env["cipher"]=h.b64(raw)
        with self.assertRaises(Exception):
            h.open_bundle(self.req,env,self.target,1000,self.fp)
    def test_wrong_recovery_fingerprint(self):
        with self.assertRaises(h.Review):
            h.seal(self.req,self.bundle,1000,"a"*64)
    def test_invalid_identity_verifier(self):
        bundle=copy.deepcopy(self.bundle); bundle["identity_confirmation"]["identity_salt"]="invalid"
        with self.assertRaises(h.Review):
            h.seal(self.req,bundle,1000,self.fp)
    def test_snapshot_readback(self):
        import hashlib, datetime
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);fixture(root)
            files,counts=s.capture(root,live=False)
            raw=p.encode(files,self.recovery.public_key())
            meta={"schema":1,"ciphertext_bytes":len(raw),"ciphertext_sha256":hashlib.sha256(raw).hexdigest(),
                  "key_fingerprint":self.fp,"published_utc":datetime.datetime.now(datetime.timezone.utc).isoformat()}
            with patch.object(h,"RECOVERY_FP",self.fp):
                self.assertEqual(rh.verify_snapshot(raw,h.pack(meta),self.recovery)[0],counts)
                with self.assertRaises(h.Review):
                    rh.verify_snapshot(raw+b" ",h.pack(meta),self.recovery)
