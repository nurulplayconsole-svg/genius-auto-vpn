"""R81.9 new-host state materialization, never a live-source repair.

Invoked only inside a clean-host installation after empty seed creation and
before any application worker starts. No archive extraction or arbitrary paths.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile

import recovery_snapshot as snap
import restore_state as restore

MARK = 'etc/genius-r81/install-state'
MARK_VALUE = b'INSTALLING_RESTORE_TEST\n'
SEEDS = frozenset((snap.K, snap.P, restore.MONITOR_KEY, restore.STAGE,
                   snap.V+'fleet.json', snap.V+'vault.key', snap.C, restore.REGISTRY))


def need(ok, code):
    if not ok:
        raise snap.Review(code)


def path(root, name):
    p = root
    for part in name.split('/'):
        need(part not in ('', '.', '..'), 'RESTORE_PATH')
        p /= part
        need(not p.is_symlink(), 'RESTORE_SYMLINK')
        if p != root/name and p.exists():
            s = p.lstat()
            need(stat.S_ISDIR(s.st_mode) and not s.st_mode & 0o022, 'RESTORE_PARENT')
    return p


def regular(p, uid, gid):
    s = p.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and
         (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)) == (uid,gid,0o600),
         'RESTORE_FILE_MODE')
    return s


def seed_read(root, uid, gid, validator, root_uid=0, root_gid=0):
    mark = path(root, MARK)
    regular(mark, root_uid, root_gid)
    need(mark.read_bytes() == MARK_VALUE, 'RESTORE_INSTALL_MARKER')
    ids = lambda n: (uid,gid) if n.startswith((snap.A,'var/lib/genius-auto-vpn-r41/',snap.S)) else (root_uid,root_gid)
    seeds={}
    for n in SEEDS:
        p = path(root,n)
        regular(p,*ids(n))
        seeds[n] = snap.read_file(root,n)
    with contextlib.closing(snap.db_from(seeds[snap.P])) as c:
        need(c.execute('SELECT count(*) FROM reservations').fetchone()==(0,), 'RESTORE_SEEDED_PEERS')
    with contextlib.closing(snap.db_from(seeds[restore.STAGE])) as c:
        need(c.execute('SELECT count(*) FROM tx').fetchone()==(0,), 'RESTORE_SEEDED_STAGE')
    need(json.loads(seeds[snap.V+'fleet.json'])=={'schema':1,'rows':[]} and seeds[snap.C]==b'', 'RESTORE_SEEDED_V6')
    validator(json.loads(seeds[restore.REGISTRY]))
    # Seeded admin must be present and must never be touched.
    admin=path(root,snap.D)
    regular(admin,uid,gid)
    # Backup databases are standalone copies; never reuse SQLite WAL/SHM files.
    for n in snap.DBS:
        for suffix in ('-wal','-shm','-journal'):
            need(not os.path.lexists(path(root,n+suffix)), 'RESTORE_DB_SIDECAR')
    return seeds


def fsync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def put(p, data, uid, gid, replace, before=None):
    fd,tmp=tempfile.mkstemp(dir=p.parent,prefix='.r81-restore-')
    tmp=Path(tmp)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchown(f.fileno(),uid,gid)
            os.fchmod(f.fileno(),0o600)
            f.write(data);f.flush();os.fsync(f.fileno())
        if replace:
            regular(p,uid,gid)
            need(p.read_bytes()==before,'RESTORE_SEED_CHANGED')
            os.replace(tmp,p)
        else:
            # Hard link creates the exact missing name without overwriting.
            os.link(tmp,p,follow_symlinks=False)
            tmp.unlink()
        fsync_dir(p.parent)
    finally:tmp.unlink(missing_ok=True)


def materialize(root, files, uid, gid, validator, root_uid=0, root_gid=0):
    root=Path(root)
    p=restore.plan(files,validator)
    seeds=seed_read(root,uid,gid,validator,root_uid,root_gid)
    ids=lambda e:(uid,gid) if e['owner']=='service' else (root_uid,root_gid)
    # Validate all destinations before writing the first byte.
    for n,e in p['entries'].items():
        dest=path(root,n)
        need(len(files[n])==e['bytes'] and hashlib.sha256(files[n]).hexdigest()==e['sha256'], 'RESTORE_PLAN_DIGEST')
        if n not in SEEDS:
            need(not os.path.lexists(dest),'RESTORE_UNEXPECTED_DESTINATION')
        else:
            regular(dest,*ids(e))
    admin_before=snap.read_file(root,snap.D)
    for n,e in p['entries'].items():
        dest=path(root,n)
        owner,group=ids(e)
        missing=[]
        parent=dest.parent
        while not parent.exists():
            missing.append(parent);parent=parent.parent
        for d in reversed(missing):
            d.mkdir(mode=0o700)
            os.chown(d,owner,group)
            fsync_dir(d.parent)
        put(dest,files[n],owner,group,n in SEEDS,seeds.get(n))
    for n,e in p['entries'].items():
        regular(path(root,n),*ids(e))
        need(snap.read_file(root,n)==files[n],'RESTORE_READBACK')
    need(snap.read_file(root,snap.D)==admin_before,'RESTORE_NEW_ADMIN_CHANGED')
    return {k:v for k,v in p.items() if k!='entries'}
