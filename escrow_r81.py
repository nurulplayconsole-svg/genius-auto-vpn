#!/usr/bin/env python3
"""One-time provisioning of separate private GitHub Actions key escrow.
Never send plaintext recovery material to GitHub's REST endpoint.
Identity confirmation is local only, not a release authorization mechanism.
"""
import argparse
import base64
import ctypes
import ctypes.util
import getpass
import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.request

import install_gate as gate
import portable_recovery as portable

REPO = "nurulplayconsole-svg/genius-auto-vpn-dr-escrow"
REPO_ID = 1474910464
SECRET = "R81_RECOVERY_BUNDLE"
FINGERPRINT = "db047c0e9a8f597ddae5489160d8d4b3c32f8b3f1db695ccf088fb0f9145a52e"
BASE = "https://api.github.com/repos/" + REPO
MAX = 65536

class Review(RuntimeError):
    pass

def need(condition, reason):
    if not condition:
        raise Review(reason)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def api(token, method, suffix, payload=None, allow_missing=False):
    need(suffix in ("", "/actions/secrets/public-key", "/actions/secrets/" + SECRET),
         "API_PATH")
    req = urllib.request.Request(
        BASE + suffix, method=method,
        data=None if payload is None else json.dumps(payload).encode("ascii"),
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28",
                 "Content-Type": "application/json",
                 "User-Agent": "GENIUS-R81-Escrow"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=30) as response:
            status = response.status
            data = response.read(MAX + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404 and allow_missing:
            return None
        raise Review("GITHUB_HTTP_" + str(exc.code)) from None
    need(len(data) <= MAX, "GITHUB_RESPONSE_LIMIT")
    if method == "PUT":
        need(status in (201, 204), "SECRET_WRITE_STATUS")
        return {}
    need(status == 200 and data, "GITHUB_RESPONSE_STATUS")
    return json.loads(data)

def seal(message, key):
    """libsodium sealed box, compatible with GitHub encrypted-secrets API."""
    need(isinstance(key, bytes) and len(key) == 32 and 0 < len(message) <= 48000,
         "SEALED_BOX_INPUT")
    name = ctypes.util.find_library("sodium")
    need(name, "LIBSODIUM_MISSING")
    lib = ctypes.CDLL(name)
    lib.sodium_init.restype = ctypes.c_int
    need(lib.sodium_init() >= 0, "LIBSODIUM_INIT")
    lib.crypto_box_seal.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_ulonglong, ctypes.c_void_p]
    lib.crypto_box_seal.restype = ctypes.c_int
    out = ctypes.create_string_buffer(len(message) + 48)
    need(lib.crypto_box_seal(out, message, len(message), key) == 0,
         "SEALED_BOX_ENCRYPTION")
    return base64.b64encode(out.raw).decode("ascii")

def push(token, bundle, request=api, encrypt=seal):
    repo = request(token, "GET", "")
    need(repo.get("id") == REPO_ID and repo.get("full_name") == REPO
         and repo.get("private") is True and repo.get("visibility") == "private",
         "PRIVATE_REPO_IDENTITY")
    suffix = "/actions/secrets/" + SECRET
    need(request(token, "GET", suffix, allow_missing=True) is None,
         "ESCROW_SECRET_ALREADY_EXISTS")
    public = request(token, "GET", "/actions/secrets/public-key")
    key_id = public.get("key_id")
    need(isinstance(key_id, str) and 0 < len(key_id) <= 128, "GITHUB_KEY_ID")
    key = base64.b64decode(public["key"], validate=True)
    encrypted = encrypt(bundle, key)
    request(token, "PUT", suffix, {"encrypted_value": encrypted, "key_id": key_id})
    result = request(token, "GET", suffix)
    need(result.get("name") == SECRET, "ESCROW_METADATA_READBACK")

def provision(directory):
    need(os.geteuid() == 0 and sys.stdin.isatty() and sys.stderr.isatty(), "ROOT_INTERACTIVE_TTY_REQUIRED")
    directory = portable.private_dir(Path(directory))
    key = portable.load_private(directory / portable.PRIVATE)
    need(portable.fingerprint(key.public_key()) == FINGERPRINT, "RECOVERY_KEY_FINGERPRINT")
    _, counts = portable.decode(portable.read_regular(directory / "snapshot.json",
                                                        portable.MAX_ENVELOPE), key)
    print("R81_LOCAL_RECOVERY_DECRYPT=PASS COUNTS=" + json.dumps(counts, sort_keys=True))
    print("Enter the three exact confirmation fields twice. Input is hidden.")
    identity = gate.make_identity_config(gate.read_identity())
    gate.confirm_identity(identity)
    bundle = json.dumps({"schema": 1,
                         "key_fingerprint": FINGERPRINT,
                         "recovery_private_pem": portable.read_regular(directory / portable.PRIVATE, 16384).decode("ascii"),
                         "identity_confirmation": identity},
                        sort_keys=True, separators=(",", ":")).encode("ascii")
    # Explicitly confirm the scope before asking for the separate token.
    print("Destination: private GitHub Actions secret " + REPO + "/" + SECRET)
    need(input("Store this encrypted recovery key and confirmation verifier? Type YES: ") == "YES", "CANCELLED")
    token = getpass.getpass("One-time fine-grained GitHub token (hidden): ")
    need(token.startswith("github_pat_") and 30 < len(token) <= 1024 and token.isascii()
         and not any(c.isspace() for c in token), "FINE_GRAINED_TOKEN_REQUIRED")
    push(token, bundle)
    print("R81_ESCROW_PUBLIC_FINGERPRINT=" + FINGERPRINT)
    print("R81_ESCROW_SECRET_METADATA_READBACK=PASS")
    print("R81_ESCROW_RUNNER_KEY_READBACK=NOT_YET_VERIFIED")
    print("RESULT=R81_ESCROW_SECRET_STORED_REVOKE_TEMPORARY_TOKEN")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--portable-directory", required=True)
    args = parser.parse_args()
    try:
        provision(args.portable_directory)
    except (Review, portable.Review, gate.ConfirmationError) as exc:
        print("R81_ESCROW_REVIEW=" + str(exc), file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        # Avoid logging API request headers, identity data, or recovery material.
        print("R81_ESCROW_REVIEW=UNEXPECTED_OR_CANCELLED", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
