#!/usr/bin/env python3
"""Promote an attested R41 runtime tree into an empty target layout.
No service starts, no unit enabling, no firewall changes. The caller must
supply an isolated destination; live-root installation is not authorized.
"""
import hashlib, os, stat, re, json, tempfile
from pathlib import Path, PurePosixPath
import r39_layout as layout
import r41_bootstrap as boot

# These shared directories are not owned by this installer. Never chown them.
SHARED={'opt','etc','etc/systemd','etc/systemd/system','var','var/lib'}
MAX_BYTES=64*1024*1024
MAX_FILES=4000

def need(ok,code):
    if not ok:raise RuntimeError(code)

def ident(s):return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))
def shape(s):return ident(s)+(s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def scope(n):
    p=layout.safe(n)
    if n.startswith('opt/genius-') and len(p.parts)>=3:return True
    if layout.unit_shape(n):return True
    if n.startswith(('etc/genius-','var/lib/genius-')) and len(p.parts)>=3:return True
    return False

def inventory(root,uid,gid):
    need(root.is_absolute() and root.resolve()==root and root!=Path('/') and root.is_dir(),'PROMOTION_STAGE_ROOT')
    need(root.stat().st_uid==0 and not root.stat().st_mode&0o022,'PROMOTION_STAGE_OWNER')
    dirs={};files={};total=0
    for parent,ds,fs in os.walk(root,followlinks=False):
        for dn in ds:
            p=Path(parent)/dn;n=p.relative_to(root).as_posix();s=p.lstat()
            need(stat.S_ISDIR(s.st_mode) and not s.st_mode&0o022,'PROMOTION_DIRECTORY_SHAPE')
            dirs[n]=ident(s)
        for fn in fs:
            p=Path(parent)/fn;n=p.relative_to(root).as_posix();s=p.lstat()
            need(scope(n) and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not s.st_mode&0o022,'PROMOTION_FILE_SCOPE')
            need((s.st_uid,s.st_gid) in ((0,0),(uid,gid)) and stat.S_IMODE(s.st_mode) in (0o600,0o644,0o700),'PROMOTION_FILE_OWNER')
            need(s.st_size<=MAX_BYTES-total,'PROMOTION_SIZE');total+=s.st_size
            with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
                need(shape(os.fstat(f.fileno()))==shape(s),'PROMOTION_SOURCE_DRIFT')
                b=f.read(s.st_size+1)
                need(len(b)==s.st_size and shape(os.fstat(f.fileno()))==shape(s)==shape(p.lstat()),'PROMOTION_SOURCE_DRIFT')
            files[n]=(b,ident(s));need(len(files)<=MAX_FILES,'PROMOTION_COUNT')
    expected=layout.directory_plan(files)
    need(set(dirs)==set(expected),'PROMOTION_DIRECTORY_SET')
    ids={'root':(0,0),'service':(uid,gid)}
    for n,(owner,group,mode) in expected.items():
        need(dirs[n][2:]==(ids[owner][0],ids[group][1],mode),'PROMOTION_DIRECTORY_OWNER')
    for n,(b,i) in files.items():
        need(not layout.archived_authority(n),'PROMOTION_ARCHIVED_AUTHORITY')
        if n.endswith('.py'):compile(b,n,'exec')
    return dirs,files

def preflight(dest,dirs,files):
    need(dest.is_absolute() and dest.resolve()==dest and dest!=Path('/') and dest.is_dir(),'PROMOTION_DISPOSABLE_DESTINATION_ONLY')
    need(dest.stat().st_uid==0 and not dest.stat().st_mode&0o022,'PROMOTION_DESTINATION_OWNER')
    for n in sorted(dirs,key=lambda s:(s.count('/'),s)):
        p=dest/n;need(p.resolve()==p,'PROMOTION_DESTINATION_SYMLINK')
        if os.path.lexists(p):
            s=p.lstat();need(n in SHARED and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'PROMOTION_DESTINATION_COLLISION')
    for n in files:need(not os.path.lexists(dest/n) and (dest/n).resolve()==dest/n,'PROMOTION_DESTINATION_COLLISION')

def sync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def promote(source,dest,uid,gid,*,after_file=None):
    """Copy exact verified bytes, restore metadata, rollback only owned creations.
    Source and destination must be private, root-owned disposable directories.
    No live-root invocation, no links or replacement, no authority replay.
    """
    need(os.geteuid()==0 and type(uid) is int and type(gid) is int and uid>0 and gid>0,'PROMOTION_ACCOUNT')
    need(not source.is_relative_to(dest) and not dest.is_relative_to(source),'PROMOTION_TREE_OVERLAP')
    dirs,files=inventory(source,uid,gid);preflight(dest,dirs,files)
    created=[];shared={n:ident((dest/n).lstat()) for n in dirs if os.path.lexists(dest/n)}
    try:
        for n,i in sorted(dirs.items(),key=lambda row:(row[0].count('/'),row[0])):
            p=dest/n
            if n in shared:
                need(ident(p.lstat())==shared[n],'PROMOTION_SHARED_DRIFT');continue
            need(p.parent.resolve()==p.parent,'PROMOTION_PARENT_DRIFT')
            # Keep directories root-only until every file is copied and verified.
            p.mkdir(mode=0o700);created.append((p,ident(p.lstat())[:2],True))
        for n,(b,i) in sorted(files.items()):
            p=dest/n;need(p.parent.resolve()==p.parent,'PROMOTION_PARENT_DRIFT')
            fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as f:
                created.append((p,ident(os.fstat(f.fileno()))[:2],False))
                f.write(b);f.flush();os.fchown(f.fileno(),i[2],i[3]);os.fchmod(f.fileno(),i[4]);os.fsync(f.fileno())
            need(ident(p.lstat())[2:]==i[2:] and p.read_bytes()==b,'PROMOTION_FILE_READBACK');sync_dir(p.parent)
            if after_file:after_file(n)
        # Publish service access only after file creation; root-owned parent remains private.
        for n,i in sorted(dirs.items(),key=lambda row:(-row[0].count('/'),row[0])):
            p=dest/n
            if n not in shared:
                os.chown(p,i[2],i[3]);os.chmod(p,i[4]);sync_dir(p);sync_dir(p.parent)
                need(ident(p.lstat())[2:]==i[2:],'PROMOTION_DIRECTORY_READBACK')
        for n,(b,i) in files.items():
            p=dest/n;need(ident(p.lstat())[2:]==i[2:] and p.read_bytes()==b,'PROMOTION_FINAL_READBACK')
        need(all(ident((dest/n).lstat())==i for n,i in shared.items()),'PROMOTION_SHARED_DRIFT')
        return {'promoted_files':len(files),'promoted_directories':len(dirs)-len(shared),'shared_directories_preserved':len(shared),'bytes_and_ownership_verified':True,'live_install':False,'unit_enable':False}
    except BaseException:
        # No recursive deletion. Never delete replaced inode or foreign additions.
        failed=False
        for p,i,d in reversed(created):
            try:
                s=p.lstat()
                if ident(s)[:2]!=i or (d and not stat.S_ISDIR(s.st_mode)) or (not d and not stat.S_ISREG(s.st_mode)):
                    failed=True;continue
                if d:p.rmdir()
                else:p.unlink()
                sync_dir(p.parent)
            except FileNotFoundError:pass
            except OSError:failed=True
        if failed:raise RuntimeError('PROMOTION_ROLLBACK_REVIEW') from None
        raise

def callback(assets,metadata,source_raw,review_raw,base,supp,d,target,templates,public_pem,counts):
    import fresh_install as f,restore_state,recovery_snapshot as snap,panel_config as panel
    import r36_prepare as prep
    import r37_stage as stage
    import r40_integrated as integrated
    import secrets,subprocess
    new,report=prep.overlay(assets,source_raw,review_raw,target)
    need(not report['remaining_marker_review'],'REMAINING_HOST_MARKERS')
    state=prep.state_plan(base,supp,d);new=stage.generated_assets(new,assets,templates,target,public_pem)
    need(subprocess.check_output(['findmnt','-n','-o','FSTYPE','--target','/run'],text=True,timeout=5).strip()=='tmpfs','TMPFS_REQUIRED')
    need(len(Path('/proc/swaps').read_text().splitlines())==1,'ACTIVE_SWAP_REVIEW')
    with tempfile.TemporaryDirectory(prefix='genius-r42-',dir='/run') as tmp:
        root=Path(tmp);registry=root/'registry';registry.mkdir(mode=0o700)
        for n in ('source_config.py','manual_prefix81.py'):
            name='opt/genius-r79-sources/'+n;stage.put(registry,name,new[name])
        plan=restore_state.plan(base,f.validate_registry_at(registry));need(plan['counts']==counts,'RESTORE_COUNTS')
        work=root/'bootstrap';work.mkdir(mode=0o700)
        result=boot.prepare(work,new,base,plan['entries'],supp,target,snap.permitted,panel,65532,65532,secrets.token_urlsafe(32))
        dest=root/'promotion';dest.mkdir(mode=0o700)
        result['promotion']=promote(work/'layout/runtime',dest,65532,65532)
        result['panel_http_auth']=integrated.probe_panel(dest,work,target)
        stage.prior.emit('R42_PROMOTION_REHEARSAL',result);stage.prior.emit('R42_STATE_CLASSIFICATION',state)
    print('RESULT=R42_PROMOTION_REHEARSAL_COMPLETE; NO_LIVE_INSTALL; PRODUCTION_READY=NO',flush=True)

def main():
    import r37_stage as stage
    stage.stage_callback=callback;stage.main()

if __name__=='__main__':
    import resource
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
