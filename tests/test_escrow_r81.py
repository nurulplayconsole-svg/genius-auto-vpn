import base64
import ctypes
import ctypes.util
import unittest
from unittest.mock import Mock
import escrow_r81 as e

class EscrowTest(unittest.TestCase):
    def test_sealed_box_roundtrip(self):
        lib = ctypes.CDLL(ctypes.util.find_library("sodium"))
        self.assertGreaterEqual(lib.sodium_init(), 0)
        pk, sk = ctypes.create_string_buffer(32), ctypes.create_string_buffer(32)
        self.assertEqual(lib.crypto_box_keypair(pk, sk), 0)
        secret = b"synthetic test secret"
        encrypted = base64.b64decode(e.seal(secret, pk.raw))
        out = ctypes.create_string_buffer(len(secret))
        lib.crypto_box_seal_open.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_void_p]
        self.assertEqual(lib.crypto_box_seal_open(out, encrypted, len(encrypted), pk, sk), 0)
        self.assertEqual(out.raw, secret)
    def test_write_ciphertext_only(self):
        request = Mock(side_effect=[
            dict(id=e.REPO_ID, full_name=e.REPO, private=True, visibility="private"),
            None, dict(key_id="test", key=base64.b64encode(b"x"*32).decode()),
            {}, dict(name=e.SECRET)])
        e.push("test-token", b"synthetic secret", request, lambda m,k:"sealed")
        self.assertEqual(request.call_args_list[3].args[-1],
                         {"encrypted_value":"sealed","key_id":"test"})
    def test_wrong_repo(self):
        request = Mock(return_value={"private":False})
        with self.assertRaises(e.Review):
            e.push("test", b"secret", request)
        self.assertEqual(request.call_count, 1)
    def test_no_overwrite(self):
        request = Mock(side_effect=[
            dict(id=e.REPO_ID, full_name=e.REPO, private=True, visibility="private"),
            dict(name=e.SECRET)])
        with self.assertRaises(e.Review):
            e.push("test", b"secret", request)
        self.assertEqual(request.call_count, 2)
