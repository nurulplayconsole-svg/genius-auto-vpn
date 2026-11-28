#!/usr/bin/env python3
"""R81.19: source-readonly verification of encrypted fleet recovery continuity.

No router API calls, source configuration writes, service restarts, backup
publication or target activation. Decrypted material stays in memory and only
aggregate counts and fixed result categories are printed.
"""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

import handoff_crypto as handoff
import portable_recovery as portable
import recovery_handoff as transport
import recovery_snapshot as snap
import restore_state as restore

DOMAIN = 'bgp.geniusapps.store'
PORT = '51826'
MAX_AGE = 3600


def need(ok, reason):
    if not ok:
        raise snap.Review(reason)


def server_public_key(files):
    # Derive the WireGuard public key from the archived private key without
    # invoking a subprocess or emitting either key.
    raw = base64.b64decode(files[snap.K].strip(), validate=True)
    public = x25519.X25519PrivateKey.from_private_bytes(raw).public_key()
    return base64.b64encode(public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode('ascii')


def audit(files, validate_registry, expected_v7, expected_v6):
    need(type(expected_v7) is int and type(expected_v6) is int and
         0 <= expected_v7 <= 150 and 0 <= expected_v6 <= 150 and
         expected_v7+expected_v6 > 0, 'EXPECTED_FLEET_COUNTS')
    plan = restore.plan(files, validate_registry)
    counts = plan['counts']
    need(counts == {'v7_reservations': expected_v7, 'v7_managed': expected_v7,
                    'v6_active': expected_v6, 'v6_reserved': expected_v6},
         'FLEET_CHANGED')
    need(plan['v7_vaults'] == expected_v7 and plan['v6_vaults'] == expected_v6,
         'VAULT_COVERAGE')
    need(plan['journal_pending'] == 0 and plan['journal_dormant'] == 0,
         'JOURNAL_REVIEW_REQUIRED')
    # The existing restore plan authenticates credentials and validates all
    # journal generations/bindings; additionally require exact coverage of
    # every expected active router, not just the journals which happen to exist.
    v7, v6 = restore.credential_check(files)
    public = server_public_key(files)
    checked_v7 = 0
    for binding in v7:
        path = snap.A+'r55-fleet/'+binding+'/r49-stage.json'
        need(path in files, 'V7_JOURNAL_MISSING')
        j = json.loads(files[path])
        need(j.get('state') == 'OWNED' and 'pending' in j and j['pending'] is None,
             'V7_JOURNAL_NOT_OWNED_CLEAN')
        for field in ('peer', 'original_peer'):
            p = j.get(field)
            need(isinstance(p, dict), 'V7_PEER_JOURNAL_MISSING')
            need(p.get('endpoint-address') == DOMAIN, 'V7_DOMAIN_MISMATCH')
            need(p.get('endpoint-port') == PORT, 'V7_ENDPOINT_PORT_MISMATCH')
            need(p.get('public-key') == public, 'V7_SERVER_IDENTITY_MISMATCH')
        checked_v7 += 1
    checked_v6 = 0
    for slot in v6:
        path = snap.V+'route71-'+str(slot)+'.json'
        need(path in files, 'V6_JOURNAL_MISSING')
        j = json.loads(files[path])
        need('pending' in j and j['pending'] is None, 'V6_JOURNAL_NOT_CLEAN')
        checked_v6 += 1
    need(checked_v7 == expected_v7 and checked_v6 == expected_v6 and
         plan['journals'] == expected_v7+expected_v6, 'JOURNAL_COVERAGE')
    return {'v7_domain_and_server_identity_verified': checked_v7,
            'v6_recovery_journal_verified': checked_v6,
            'v7_vaults': plan['v7_vaults'], 'v6_vaults': plan['v6_vaults'],
            'journal_pending': 0, 'journal_dormant': 0,
            'v6_router_dns_scheduler_in_server_snapshot': False,
            'production_ready': False}


def source_registry_validator():
    # Identical native adapter used by the existing read-only restore check.
    path = Path('/opt/genius-r79-sources/source_config.py')
    spec = importlib.util.spec_from_file_location('r81_source_config', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.validate


def source_check(key_path, expected_v7, expected_v6):
    need(os.geteuid() == 0, 'ROOT_REQUIRED')
    key = portable.load_private(Path(key_path))
    need(portable.fingerprint(key.public_key()) == handoff.RECOVERY_FP,
         'RECOVERY_KEY_FINGERPRINT')
    raw, metadata, commit = transport.read_source_backup()
    counts, stamp, age = transport.verify_snapshot(raw, metadata, key)
    print('R81_REMOTE_SNAPSHOT_COMMIT='+commit, flush=True)
    print('R81_SNAPSHOT_PUBLISHED_UTC='+stamp, flush=True)
    print('R81_SNAPSHOT_AGE_SECONDS='+str(age), flush=True)
    need(-300 <= age <= MAX_AGE, 'SNAPSHOT_STALE_REVIEW')
    files, decoded_counts = portable.decode(raw, key)
    need(decoded_counts == counts, 'COUNTS_CHANGED')
    result = audit(files, source_registry_validator(), expected_v7, expected_v6)
    print('R81_19_ARCHIVE_CONTINUITY='+json.dumps(result,sort_keys=True))
    print('R81_19_ROUTER_CONFIGURATION_WRITES=0')
    print('R81_19_SERVICE_RESTARTS=0')
    print('R81_19_BACKUP_PUBLICATION=NO')
    print('RESULT=R81_19_ENCRYPTED_FLEET_CONTINUITY_PASS')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-check', action='store_true', required=True)
    parser.add_argument('--private-key', required=True)
    parser.add_argument('--expected-v7', type=int, required=True)
    parser.add_argument('--expected-v6', type=int, required=True)
    args = parser.parse_args()
    try:
        source_check(args.private_key, args.expected_v7, args.expected_v6)
    except (Exception, KeyboardInterrupt) as exc:
        msg = str(exc)
        code = msg if isinstance(exc, snap.Review) and re.fullmatch(r'[A-Z0-9_]{1,80}', msg) else type(exc).__name__
        print('RESULT=R81_19_ENCRYPTED_FLEET_CONTINUITY_REVIEW_'+code)
        raise SystemExit(1) from None
