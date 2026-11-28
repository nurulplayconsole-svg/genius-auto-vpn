#!/usr/bin/env python3
"""R81.20: materialize the real encrypted snapshot into a disposable tmpfs tree.

Uses the exact target materializer with synthetic empty seeds. Never installs
software, starts services, activates restored identities or writes live paths.
The production CLI has no destination option; only a private /run temp tree.
"""
import argparse
import base64
import contextlib
import json
import os
from pathlib import Path
import pwd
import re
import resource
import secrets
import signal
import sqlite3
import stat
import subprocess
import tempfile

import backup_domain_audit as continuity
import handoff_crypto as handoff
import portable_recovery as portable
import recovery_handoff as transport
import recovery_snapshot as snap
import restore_materialize as materializer
import restore_state as restore

ACCOUNT = 'geniusautovpn5'
RUN = Path('/run')


def need(ok, code):
    if not ok:
        raise snap.Review(code)


def verify_ram_environment():
    # Never create extra decrypted disk copies. Fail closed if the source
    # has active swap or /run is not the real, root-owned tmpfs mount.
    s = RUN.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
         'RUN_DIRECTORY_UNSAFE')
    fs = subprocess.run(['/usr/bin/stat','-f','-c','%T',str(RUN)],
                        capture_output=True,check=True,timeout=5).stdout.strip()
    need(fs == b'tmpfs', 'RUN_NOT_TMPFS')
    need(len(Path('/proc/swaps').read_text().splitlines()) == 1, 'ACTIVE_SWAP_REVIEW')
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))


def db_bytes(statements):
    with contextlib.closing(sqlite3.connect(':memory:')) as db:
        db.execute('PRAGMA temp_store=MEMORY')
        for sql in statements:
            db.execute(sql)
        db.commit()
        return db.serialize()


def write_seed(root, name, data, uid, gid):
    p = materializer.path(root,name)
    p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    materializer.put(p,data,uid,gid,False)


def seeds(root, uid, gid, root_uid, root_gid):
    # The empty-seed contract is exercised separately from actual systemd,
    # user creation, certificate issuance and panel authentication.
    root_seeds = {
        materializer.MARK: materializer.MARK_VALUE,
        snap.K: base64.b64encode(secrets.token_bytes(32))+b'\n',
        snap.P: db_bytes(['CREATE TABLE reservations(name,ip,public_key)']),
        restore.MONITOR_KEY: secrets.token_bytes(32),
        snap.V+'vault.key': secrets.token_bytes(32),
        snap.V+'fleet.json': b'{"schema":1,"rows":[]}',
        snap.C: b'',
    }
    service_seeds = {
        restore.STAGE: db_bytes(['CREATE TABLE tx(state)']),
        restore.REGISTRY: restore.compact({'schema':1,'revision':'0'*32,'rows':[]}),
        snap.D: db_bytes(['CREATE TABLE rehearsal_new_admin(id INTEGER PRIMARY KEY)']),
    }
    need(set(root_seeds)|set(service_seeds) == set(materializer.SEEDS)|{materializer.MARK,snap.D},
         'REHEARSAL_SEED_CONTRACT')
    for n,b in root_seeds.items():
        write_seed(root,n,b,root_uid,root_gid)
    for n,b in service_seeds.items():
        write_seed(root,n,b,uid,gid)
    return service_seeds[snap.D]


def rehearse_at(root, files, validator, expected_v7, expected_v6,
                uid, gid, root_uid=0, root_gid=0):
    # For testability this helper takes an existing empty private directory.
    # The source CLI always creates that directory itself under /run.
    root = Path(root)
    s = root.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == root_uid and
         stat.S_IMODE(s.st_mode) == 0o700 and root.is_absolute() and
         root.resolve() == root and root != Path('/') and not any(root.iterdir()),
         'REHEARSAL_ROOT_NOT_EMPTY_PRIVATE')
    plan = restore.plan(files,validator)
    need(plan['counts']['v7_managed'] == expected_v7 and
         plan['counts']['v6_active'] == expected_v6, 'FLEET_CHANGED')
    admin = seeds(root,uid,gid,root_uid,root_gid)
    need(admin != files[snap.D], 'REHEARSAL_ADMIN_NOT_DISTINCT')
    result = materializer.materialize(root,files,uid,gid,validator,root_uid,root_gid)
    need(result['counts'] == plan['counts'], 'RESTORE_READBACK_COUNTS')
    actual = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() or p.is_symlink()}
    need(actual == set(plan['entries'])|{snap.D,materializer.MARK}, 'RESTORE_READBACK_FILE_SET')
    # Read all materialized bytes back, verify SHA/owners/modes with the actual
    # materializer and repeat fleet continuity against the restored copy.
    reread = {n:snap.read_file(root,n) for n in plan['entries']}
    need(all(reread[n] == files[n] for n in reread), 'RESTORE_READBACK_BYTES')
    need(snap.read_file(root,snap.D) == admin, 'RESTORE_NEW_ADMIN_CHANGED')
    # The original admin DB was excluded from disk materialization. Supply it
    # in memory only for the archive's structural validation contract.
    reread[snap.D] = files[snap.D]
    proof = continuity.audit(reread,validator,expected_v7,expected_v6)
    return {'restored_files':len(plan['entries']),
            'v7_verified':proof['v7_domain_and_server_identity_verified'],
            'v6_verified':proof['v6_recovery_journal_verified'],
            'byte_owner_mode_readback':'PASS', 'new_admin_preserved':True,
            'old_admin_restored':False, 'production_ready':False}


def source_check(key_path, expected_v7, expected_v6):
    need(os.geteuid() == 0, 'ROOT_REQUIRED')
    verify_ram_environment()
    account = pwd.getpwnam(ACCOUNT)
    need(account.pw_uid > 0 and account.pw_gid > 0, 'SERVICE_ACCOUNT_INVALID')
    key = portable.load_private(Path(key_path))
    need(portable.fingerprint(key.public_key()) == handoff.RECOVERY_FP,
         'RECOVERY_KEY_FINGERPRINT')
    raw, metadata, commit = transport.read_source_backup()
    counts, stamp, age = transport.verify_snapshot(raw,metadata,key)
    need(-300 <= age <= continuity.MAX_AGE, 'SNAPSHOT_STALE_REVIEW')
    files, decoded = portable.decode(raw,key)
    need(counts == decoded, 'COUNTS_CHANGED')
    validator = continuity.source_registry_validator()
    with tempfile.TemporaryDirectory(prefix='genius-r8120-data-',dir=RUN) as directory:
        root = Path(directory)
        summary = rehearse_at(root,files,validator,expected_v7,expected_v6,
                              account.pw_uid,account.pw_gid)
    need(not os.path.lexists(root), 'REHEARSAL_CLEANUP_FAILED')
    print('R81_REMOTE_SNAPSHOT_COMMIT='+commit)
    print('R81_SNAPSHOT_PUBLISHED_UTC='+stamp)
    print('R81_SNAPSHOT_AGE_SECONDS='+str(age))
    print('R81_20_DATA_RESTORE='+json.dumps(summary,sort_keys=True))
    print('R81_20_TMPFS_CLEANUP=PASS')
    print('R81_20_LIVE_CONFIGURATION_WRITES=0')
    print('R81_20_SERVICE_ACTIVATION=NO')
    print('RESULT=R81_20_REAL_ARCHIVE_MATERIALIZATION_PASS')


def interrupted(_signum,_frame):
    raise KeyboardInterrupt


if __name__ == '__main__':
    os.umask(0o077)
    for sig in (signal.SIGTERM,signal.SIGHUP):
        signal.signal(sig,interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-check',action='store_true',required=True)
    parser.add_argument('--private-key',required=True)
    parser.add_argument('--expected-v7',type=int,required=True)
    parser.add_argument('--expected-v6',type=int,required=True)
    args = parser.parse_args()
    try:
        source_check(args.private_key,args.expected_v7,args.expected_v6)
    except (Exception,KeyboardInterrupt) as exc:
        msg = str(exc)
        category = msg if isinstance(exc,snap.Review) and re.fullmatch(r'[A-Z0-9_]{1,80}',msg) else type(exc).__name__
        print('RESULT=R81_20_REAL_ARCHIVE_MATERIALIZATION_REVIEW_'+category)
        raise SystemExit(1) from None
