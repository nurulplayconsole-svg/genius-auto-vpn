#!/usr/bin/env python3
"""Create an ephemeral request and check GitHub backup; no live restore or service writes."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

import github_backup as github
import handoff_crypto as h
import install_gate as gate
import portable_recovery as portable

def create(parent):
    directory = Path(tempfile.mkdtemp(prefix="GENIUS_R81_HANDOFF.", dir=portable.private_dir(Path(parent))))
    key = portable.create_key(directory)
    req = h.request(key.public_key())
    portable.exclusive_write(directory/"request.json", h.pack(req))
    print("R81_HANDOFF_DIRECTORY=" + str(directory))
    print("R81_HANDOFF_REQUEST=" + h.b64(h.pack(req)))
    print("R81_HANDOFF_EXPIRES_UTC=" + datetime.datetime.fromtimestamp(req["expires"], datetime.timezone.utc).isoformat())
    print("RESULT=R81_HANDOFF_REQUEST_READY")

def read_source_backup():
    # Existing source deploy key is capable of writing, but this command never pushes.
    root = portable.private_dir(github.ROOT)
    key = root/"id_ed25519"
    portable.read_regular(key, 65536)
    with tempfile.TemporaryDirectory(prefix="restore-check-", dir=root) as tmp:
        work = Path(tmp)
        known = work/"known_hosts"
        portable.exclusive_write(known, github.HOST)
        env = github.git_env(key, known)
        repo = work/"read.git"
        github.git(["clone","--bare","--depth","1","--single-branch","--branch",github.BRANCH,github.REMOTE,str(repo)],env)
        commit = github.oid(github.git(["rev-parse","HEAD"],env,repo))
        raw = github.git(["show",commit+":"+github.SNAPSHOT],env,repo)
        manifest = github.git(["show",commit+":"+github.MANIFEST],env,repo)
    return raw, manifest, commit

def verify_snapshot(raw, metadata, key):
    h.need(0 < len(raw) <= portable.MAX_ENVELOPE and 0 < len(metadata) <= 4096, "SNAPSHOT_LIMIT")
    d = json.loads(metadata)
    h.need(isinstance(d, dict) and set(d) == {"schema","ciphertext_sha256","ciphertext_bytes","key_fingerprint","published_utc"}
           and type(d["schema"]) is int and d["schema"] == 1
           and type(d["ciphertext_bytes"]) is int and d["ciphertext_bytes"] == len(raw)
           and d["ciphertext_sha256"] == hashlib.sha256(raw).hexdigest()
           and d["key_fingerprint"] == h.RECOVERY_FP, "SNAPSHOT_MANIFEST")
    stamp = datetime.datetime.fromisoformat(d["published_utc"])
    h.need(stamp.tzinfo is not None, "SNAPSHOT_TIMESTAMP")
    age = (datetime.datetime.now(datetime.timezone.utc)-stamp).total_seconds()
    h.need(age >= -300, "SNAPSHOT_FUTURE_TIMESTAMP")
    _, counts = portable.decode(raw, key)
    return counts, d["published_utc"], int(age)

def check(directory, source, snapshot=None, manifest=None, envelope_file=None):
    directory = portable.private_dir(Path(directory))
    req = json.loads(portable.read_regular(directory/"request.json", 4096))
    target = portable.load_private(directory/portable.PRIVATE)
    h.validate_request(req)
    h.need(sys.stdin.isatty() and sys.stderr.isatty(), "INTERACTIVE_TTY_REQUIRED")
    # Only ciphertext, encrypted for this request, is pasted; no actual key on disk.
    envelope_encoded = portable.read_regular(Path(envelope_file), 65536).decode("ascii").strip()
    envelope = json.loads(h.unb64(envelope_encoded, 48000))
    key, config = h.open_bundle(req, envelope, target)
    gate.confirm_identity(config)
    if source:
        raw, meta, commit = read_source_backup()
        print("R81_REMOTE_SNAPSHOT_COMMIT=" + commit)
    else:
        raw = portable.read_regular(Path(snapshot), portable.MAX_ENVELOPE)
        meta = portable.read_regular(Path(manifest), 4096)
    counts, stamp, age = verify_snapshot(raw, meta, key)
    # Remove this one-time receiving private key after success. It is not the recovery key.
    (directory/portable.PRIVATE).unlink()
    print("R81_ESCROW_HANDOFF_DECRYPT=PASS")
    print("R81_IDENTITY_CONFIRMATION=PASS")
    print("R81_REMOTE_SNAPSHOT_DECRYPT=PASS")
    print("R81_RESTORE_COUNTS=" + json.dumps(counts, sort_keys=True))
    print("R81_SNAPSHOT_PUBLISHED_UTC=" + stamp)
    print("R81_SNAPSHOT_AGE_SECONDS=" + str(age))
    print("R81_SNAPSHOT_FRESHNESS=" + ("FRESH" if age <= 3600 else "STALE_REVIEW"))
    print("R81_EPHEMERAL_TARGET_KEY_REMOVED=YES")
    print("PRODUCTION_CONFIGURATION_WRITES=0")
    print("RESULT=R81_OFFHOST_RESTORE_DATA_CHECK_PASS")

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    p = modes.add_parser("request")
    p.add_argument("--parent", default="/root")
    p = modes.add_parser("check")
    p.add_argument("--directory", required=True)
    p.add_argument("--envelope-file", required=True)
    p.add_argument("--source-readonly", action="store_true")
    p.add_argument("--snapshot")
    p.add_argument("--manifest")
    a = parser.parse_args()
    try:
        h.need(os.geteuid() == 0, "ROOT_REQUIRED")
        if a.mode == "request":
            create(a.parent)
        else:
            h.need((a.source_readonly and a.snapshot is None and a.manifest is None)
                   or (not a.source_readonly and a.snapshot and a.manifest), "SNAPSHOT_SOURCE")
            check(a.directory, a.source_readonly, a.snapshot, a.manifest, a.envelope_file)
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        # No secrets, inputs or underlying API error body in the report.
        print("R81_HANDOFF_REVIEW=" + (str(exc) if isinstance(exc,(h.Review,portable.Review,gate.ConfirmationError,github.Review))
                                          else type(exc).__name__), file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
