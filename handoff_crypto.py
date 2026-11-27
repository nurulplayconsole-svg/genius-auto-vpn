"""R81.7 single-target encrypted recovery-key handoff; no I/O."""
import base64
import hashlib
import json
import os
import re
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RECOVERY_FP = "db047c0e9a8f597ddae5489160d8d4b3c32f8b3f1db695ccf088fb0f9145a52e"
MAX_TTL = 1800
READ_ONLY = "read-only-restore-check"
INSTALL = "restore-install"
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
                    label=b"GENIUS-R81-HANDOFF-1")

class Review(RuntimeError):
    pass

def need(ok, code):
    if not ok:
        raise Review(code)

def pack(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")

def b64(raw):
    return base64.b64encode(raw).decode("ascii")

def unb64(s, limit):
    need(isinstance(s, str) and 0 < len(s) <= ((limit+2)//3)*4, "ENCODING_SIZE")
    raw = base64.b64decode(s, validate=True)
    need(len(raw) <= limit, "DECODED_SIZE")
    return raw

def public_der(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

def fingerprint(key):
    pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(pem).hexdigest()

def check_rsa(key):
    need(isinstance(key, rsa.RSAPublicKey) and key.key_size == 3072
         and key.public_numbers().e == 65537, "RSA_TARGET_KEY")

def request(key, now=None, purpose=READ_ONLY):
    now = int(time.time()) if now is None else now
    check_rsa(key)
    need(purpose in (READ_ONLY,INSTALL),"REQUEST_PURPOSE")
    return {"schema": 1, "purpose": purpose,
            "request_id": os.urandom(32).hex(), "expires": now + MAX_TTL,
            "target_public_der": b64(public_der(key))}

def validate_request(req, now=None, purpose=READ_ONLY):
    now = int(time.time()) if now is None else now
    need(isinstance(req, dict) and set(req) ==
         {"schema", "purpose", "request_id", "expires", "target_public_der"}
         and type(req["schema"]) is int and req["schema"] == 1
         and purpose in (READ_ONLY,INSTALL) and req["purpose"] == purpose
         and isinstance(req["request_id"], str)
         and re.fullmatch(r"[a-f0-9]{64}", req["request_id"])
         and type(req["expires"]) is int
         and now < req["expires"] <= now + MAX_TTL + 60, "REQUEST_SHAPE_OR_EXPIRY")
    key = serialization.load_der_public_key(unb64(req["target_public_der"], 1024))
    check_rsa(key)
    need(public_der(key) == unb64(req["target_public_der"], 1024), "PUBLIC_KEY_CANONICAL")
    return key

def validate_bundle(bundle, expected=RECOVERY_FP):
    need(isinstance(bundle, dict) and set(bundle) ==
         {"schema","key_fingerprint","recovery_private_pem","identity_confirmation"}
         and type(bundle["schema"]) is int and bundle["schema"] == 1
         and bundle["key_fingerprint"] == expected, "ESCROW_BUNDLE")
    cfg = bundle["identity_confirmation"]
    need(isinstance(cfg, dict) and set(cfg) == {"schema","identity_salt","identity_verifier"}
         and type(cfg["schema"]) is int and cfg["schema"] == 2
         and all(isinstance(cfg[x], str) and re.fullmatch(r"[a-f0-9]{64}", cfg[x])
                 for x in ("identity_salt","identity_verifier")), "ESCROW_CONFIRMATION")
    pem = bundle["recovery_private_pem"]
    need(isinstance(pem, str) and 0 < len(pem) <= 16384, "ESCROW_PEM")
    private = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    need(isinstance(private, rsa.RSAPrivateKey), "ESCROW_KEY")
    check_rsa(private.public_key())
    need(fingerprint(private.public_key()) == expected, "ESCROW_FINGERPRINT")
    return private, cfg

def seal(req, bundle, now=None, expected=RECOVERY_FP, purpose=READ_ONLY):
    target = validate_request(req, now, purpose)
    validate_bundle(bundle, expected)
    secret = os.urandom(32)
    nonce = os.urandom(12)
    cipher = AESGCM(secret).encrypt(nonce, pack(bundle), pack(req))
    return {"schema": 1, "request_sha256": hashlib.sha256(pack(req)).hexdigest(),
            "wrapped": b64(target.encrypt(secret, OAEP)),
            "nonce": b64(nonce), "cipher": b64(cipher)}

def open_bundle(req, envelope, target, now=None, expected=RECOVERY_FP, purpose=READ_ONLY):
    public = validate_request(req, now, purpose)
    need(isinstance(target, rsa.RSAPrivateKey) and public_der(target.public_key()) == public_der(public),
         "TARGET_PRIVATE_KEY_MISMATCH")
    need(isinstance(envelope, dict) and set(envelope) ==
         {"schema","request_sha256","wrapped","nonce","cipher"}
         and type(envelope["schema"]) is int and envelope["schema"] == 1
         and envelope["request_sha256"] == hashlib.sha256(pack(req)).hexdigest(), "HANDOFF_REQUEST_MISMATCH")
    wrapped = unb64(envelope["wrapped"], 384)
    nonce = unb64(envelope["nonce"], 12)
    cipher = unb64(envelope["cipher"], 24000)
    need(len(wrapped) == 384 and len(nonce) == 12 and len(cipher) > 16, "HANDOFF_SHAPE")
    secret = target.decrypt(wrapped, OAEP)
    need(len(secret) == 32, "HANDOFF_KEY")
    bundle = json.loads(AESGCM(secret).decrypt(nonce, cipher, pack(req)))
    return validate_bundle(bundle, expected)
