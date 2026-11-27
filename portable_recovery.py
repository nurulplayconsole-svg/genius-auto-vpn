#!/usr/bin/env python3
"""Provider-independent encrypted recovery archive. Capture and offline validation only.

Create a recovery key once, keep the private key OFF the source VPS long-term,
then reuse the public key for future captures. No network uploads, service changes,
or live state restoration. The private key grants full recovery access.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import recovery_snapshot as snap

MAX_ENVELOPE = 6 * 1024 * 1024
PRIVATE = "recovery-private.pem"
PUBLIC = "recovery-public.pem"
ARCHIVE = "snapshot.json"


class Review(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Review(reason)


def read_regular(path, limit, secret=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid()
             and not s.st_mode & (0o077 if secret else 0o022)
             and s.st_size <= limit, "INPUT_FILE_SHAPE")
        data = f.read(limit + 1)
        need(len(data) <= limit, "INPUT_FILE_LIMIT")
        return data


def private_dir(path):
    path = Path(path)
    # No creation through a symlink or in an untrusted output directory.
    for p in (path, *path.parents):
        s = p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid in (0, os.geteuid())
             and (not s.st_mode & 0o022 or
                  (s.st_uid == 0 and s.st_mode & stat.S_ISVTX)), "OUTPUT_DIRECTORY")
    s = path.lstat()
    need(s.st_uid == os.geteuid() and not s.st_mode & 0o077, "OUTPUT_PRIVATE_MODE")
    return path


def exclusive_write(path, data):
    path = Path(path)
    private_dir(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        d = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def public_pem(key):
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def fingerprint(key):
    return hashlib.sha256(public_pem(key)).hexdigest()


def load_public(path):
    key = serialization.load_pem_public_key(read_regular(path, 8192, secret=False))
    need(isinstance(key, rsa.RSAPublicKey) and key.key_size == 3072, "PUBLIC_KEY")
    return key


def load_private(path):
    key = serialization.load_pem_private_key(read_regular(path, 16384), password=None)
    need(isinstance(key, rsa.RSAPrivateKey) and key.key_size == 3072, "PRIVATE_KEY")
    return key


def create_key(directory):
    directory = private_dir(directory)
    need(not any(os.path.lexists(directory/n) for n in (PRIVATE, PUBLIC)), "KEY_EXISTS")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    exclusive_write(directory/PRIVATE, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    exclusive_write(directory/PUBLIC, public_pem(key.public_key()))
    return key


def encode(files, key):
    data = json.dumps({"format": "GENIUS-R81-PORTABLE-1",
                       "key_fingerprint": fingerprint(key),
                       "payload": snap.encrypt(files, key)},
                      sort_keys=True, separators=(",", ":")).encode("ascii")
    need(len(data) <= MAX_ENVELOPE, "ARCHIVE_LIMIT")
    return data


def decode(data, key):
    need(len(data) <= MAX_ENVELOPE, "ARCHIVE_LIMIT")
    d = json.loads(data)
    need(isinstance(d, dict) and set(d) == {"format", "key_fingerprint", "payload"}
         and d["format"] == "GENIUS-R81-PORTABLE-1"
         and d["key_fingerprint"] == fingerprint(key.public_key()), "ARCHIVE_KEY_MISMATCH")
    files = snap.decrypt(d["payload"], lambda b: key.decrypt(b, snap.OAEP))
    _, counts = snap.validate(files)
    return files, counts


def capture_to(path, pub, private=None, collect=None):
    path = Path(path)
    private_dir(path.parent)
    need(not os.path.lexists(path), "ARCHIVE_EXISTS")
    collect = snap.capture_retry if collect is None else collect
    files, counts = collect()
    raw = encode(files, pub)
    if private is not None:
        restored, restored_counts = decode(raw, private)
        need(restored == files and restored_counts == counts, "ROUNDTRIP")
    exclusive_write(path, raw)
    stored = read_regular(path, MAX_ENVELOPE)
    need(stored == raw, "ARCHIVE_READBACK")
    # The source only needs the public key on subsequent runs. Only a private-key
    # verification on an independently controlled system proves recoverability.
    return counts, hashlib.sha256(stored).hexdigest(), len(stored)


def report(counts, digest, size):
    print("R81_PORTABLE_COUNTS=" + json.dumps(counts, separators=(",", ":")))
    print("R81_PORTABLE_SHA256=" + digest)
    print("R81_PORTABLE_BYTES=" + str(size))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    create = sub.add_parser("create")
    create.add_argument("--parent", default="/root")
    kg = sub.add_parser("keygen")
    kg.add_argument("--directory", required=True)
    cap = sub.add_parser("capture")
    cap.add_argument("--public-key", required=True)
    cap.add_argument("--output", required=True)
    chk = sub.add_parser("check")
    chk.add_argument("--private-key", required=True)
    chk.add_argument("--snapshot", required=True)
    a = p.parse_args()
    if a.mode == "create":
        parent = private_dir(Path(a.parent))
        directory = Path(tempfile.mkdtemp(prefix="GENIUS_R81_PORTABLE.", dir=parent))
        key = create_key(directory)
        counts, digest, size = capture_to(directory/ARCHIVE, key.public_key(), key)
        report(counts, digest, size)
        print("R81_PRIVATE_KEY_FILE=" + str(directory/PRIVATE))
        print("R81_PUBLIC_KEY_FILE=" + str(directory/PUBLIC))
        print("R81_ENCRYPTED_BACKUP_FILE=" + str(directory/ARCHIVE))
        print("R81_ENCRYPTED_ROUNDTRIP=PASS")
        print("R81_OFFHOST_COPY=REQUIRED")
        print("RESULT=R81_PORTABLE_LOCAL_BACKUP_PASS")
    elif a.mode == "keygen":
        key = create_key(Path(a.directory))
        print("R81_KEY_FINGERPRINT=" + fingerprint(key.public_key()))
        print("RESULT=R81_PORTABLE_KEY_CREATED")
    elif a.mode == "capture":
        counts, digest, size = capture_to(Path(a.output), load_public(a.public_key))
        report(counts, digest, size)
        print("R81_OFFHOST_COPY=REQUIRED")
        print("RESULT=R81_PORTABLE_CIPHERTEXT_CAPTURE_PASS")
    elif a.mode == "check":
        key = load_private(a.private_key)
        raw = read_regular(a.snapshot, MAX_ENVELOPE)
        _, counts = decode(raw, key)
        report(counts, hashlib.sha256(raw).hexdigest(), len(raw))
        print("RESULT=R81_PORTABLE_DECRYPT_REHEARSAL_PASS")


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as e:
        print("R81_PORTABLE_REVIEW=" +
              (str(e) if isinstance(e, (Review, snap.Review)) else type(e).__name__),
              file=sys.stderr)
        raise SystemExit(1) from None
