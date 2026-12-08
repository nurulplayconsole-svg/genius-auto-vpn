#!/usr/bin/env python3
"""Build and verify a target ownership layout in a disposable directory only.
No install, systemd enable, router I/O, or replay of archived route authority.
"""
import hashlib, os, re, stat
from pathlib import Path, PurePosixPath
import r37_stage as stage

UNIT_ROOT='etc/systemd/system/'
DDOS='opt/genius-auto-vpn-r55/r81-ddos/'
PRIVATE_OPT={'genius-auto-vpn-r8','genius-auto-vpn-r46','genius-l2tp-r70','genius-r81-github-backup'}
SERVICE_DIRS=('var/lib/genius-auto-vpn-r5-admin','var/lib/genius-auto-vpn-r18','var/lib/genius-auto-vpn-r41','var/lib/genius-r79-sources/config')
GROUP_DIRS=('var/lib/genius-auto-vpn-r56','var/lib/genius-r73-telemetry','var/lib/genius-r79-sources','var/lib/genius-r79-sources/report')
OLD_ADMIN='var/lib/genius-auto-vpn-r5-admin/admin.sqlite3'
FLAG_NAMES={'failover-enabled','port-policy-enabled'}
UNIT_RE=re.compile(r'[A-Za-z0-9_.@-]+\.(?:service|timer|socket|path|target)\Z')

def need(ok,code):
    if not ok:raise RuntimeError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def safe(n):
    p=PurePosixPath(n)
    need(bool(p.parts) and str(p)==n and not p.is_absolute() and '..' not in p.parts,'LAYOUT_PATH')
    return p

def archived_authority(n):
    # The live legacy worker interprets JSON adjacent to its source as authority.
    # Preserve them in quarantine, never as active runtime inputs on target.
    return (n.startswith(DDOS) and n.endswith('.json')) or PurePosixPath(n).name in FLAG_NAMES

def unit_shape(n):
    parts=n.removeprefix(UNIT_ROOT).split('/')
    return n.startswith(UNIT_ROOT) and ((len(parts)==1 and UNIT_RE.fullmatch(parts[0])) or (len(parts)==2 and parts[0].endswith('.d') and UNIT_RE.fullmatch(parts[0][:-2]) and parts[1].endswith('.conf')))

def classify(assets,base,entries,supp,permitted):
    need(set(entries)==set(base)-{OLD_ADMIN},'BASE_SCOPE')
    runtime={};quarantine={};roles={}
    for n,b in assets.items():
        p=safe(n);need(isinstance(b,bytes),'ASSET_BYTES')
        need(n.startswith('opt/genius-') or unit_shape(n) or n==stage.TOKEN,'ASSET_SCOPE')
        need(n not in base,'ASSET_STATE_COLLISION')
        if archived_authority(n):quarantine['assets/'+n]=b;continue
        if n.endswith('.py'):compile(b,n,'exec')
        runtime[n]=b
        if n.startswith(UNIT_ROOT):roles[n]=('root',0o644)
        elif n==stage.TOKEN or p.parts[1] in PRIVATE_OPT:roles[n]=('root',0o700 if p.name=='runtime.sh' else 0o600)
        else:roles[n]=('root',0o644)
    for n,e in entries.items():
        safe(n);b=base[n]
        need(permitted(n) and e['sha256']==sha(b) and e['bytes']==len(b) and e['mode']==0o600,'BASE_ENTRY_DIGEST')
        need(e['owner'] in ('root','service'),'BASE_OWNER')
        is_service=any(n.startswith(d+'/') for d in SERVICE_DIRS)
        need((e['owner']=='service')==is_service,'BASE_OWNER_SCOPE')
        runtime[n]=b;roles[n]=(e['owner'],0o600)
    for n,b in supp.items():safe(n);quarantine['supplement/'+n]=b
    return runtime,roles,quarantine

def directory_role(n):
    parts=PurePosixPath(n).parts
    if any(n==d or n.startswith(d+'/') for d in SERVICE_DIRS):return ('service','service',0o700)
    if any(n==d or n.startswith(d+'/') for d in GROUP_DIRS):return ('root','service',0o750)
    if len(parts)>=2 and parts[0]=='opt' and parts[1] in PRIVATE_OPT:return ('root','root',0o700)
    if n in ('etc/genius-auto-vpn-r5-admin','etc/genius-auto-vpn-r18','etc/genius-l2tp-r70','etc/genius-r81','var/lib/genius-l2tp-r70','var/lib/genius-auto-vpn-r46','var/lib/genius-auto-vpn-r55') or n.startswith('etc/genius-l2tp-r70/'):return ('root','root',0o700)
    return ('root','root',0o755)

def directory_plan(runtime):
    dirs=set(SERVICE_DIRS+GROUP_DIRS+('etc/genius-auto-vpn-r5-admin','etc/genius-auto-vpn-r18','etc/genius-l2tp-r70/ppp','var/lib/genius-l2tp-r70','var/lib/genius-auto-vpn-r46','var/lib/genius-auto-vpn-r55'))
    for n in tuple(runtime)+tuple(dirs):
        dirs.update(str(p) for p in PurePosixPath(n).parents if str(p)!='.')
    return {n:directory_role(n) for n in sorted(dirs,key=lambda x:(x.count('/'),x))}

def unit_inventory(runtime):
    units={n.removeprefix(UNIT_ROOT):b.decode() for n,b in runtime.items() if n.startswith(UNIT_ROOT)}
    missing=set(); external=set(); dynamic=0; dependencies=set(); packages=set()
    for n,s in units.items():
        need(unit_shape(UNIT_ROOT+n),'UNIT_PATH')
        for line in s.splitlines():
            if re.match(r'\s*Exec(?:Start(?:Pre|Post)?|Stop(?:Post)?|Reload|Condition)\s*=',line):
                if '%' in line or '$' in line:dynamic+=1
                for p in re.findall(r'(?<![A-Za-z0-9_/])(/opt/genius-[A-Za-z0-9_.@/-]+)',line):
                    q=p.lstrip('/').rstrip('/')
                    if q not in runtime and not any(k.startswith(q+'/') for k in runtime):missing.add(q)
                for p in re.findall(r'(?<![A-Za-z0-9_/])(/(?:usr/)?(?:s?bin)/[A-Za-z0-9_.+-]+)',line):packages.add(p)
            if re.match(r'\s*(?:Requires|Wants|BindsTo|After|Before|Unit)\s*=',line):
                for name in line.split('=',1)[1].split():
                    if name.startswith('genius-') and name not in units:dependencies.add(name)
            if re.match(r'\s*(?:Exec\w+|LoadCredential|ReadWritePaths|ReadOnlyPaths|BindReadOnlyPaths)\s*=',line):
                for p in re.findall(r'(?<![A-Za-z0-9_/])(/etc/genius-[A-Za-z0-9_.@/-]+)',line):
                    q=p.lstrip('/').rstrip('/')
                    if q not in runtime and not any(k.startswith(q+'/') for k in runtime):external.add(q)
    return {'unit_files':len(units),'missing_opt_exec_refs':sorted(missing),'external_config_refs':sorted(external),'missing_project_units':sorted(dependencies),'package_executables':sorted(packages),'dynamic_exec_lines':dynamic,'enable_authority':False}

def write_layout(root,runtime,roles,quarantine,uid,gid):
    need(os.geteuid()==0 and type(uid) is int and type(gid) is int and uid>0 and gid>0,'TARGET_ACCOUNT_IDS')
    need(root.is_absolute() and root.resolve()==root and root!=Path('/') and root.is_dir() and not list(root.iterdir()) and stat.S_IMODE(root.stat().st_mode)==0o700 and root.stat().st_uid==0,'PRIVATE_STAGE_ROOT')
    need(set(roles)==set(runtime),'ROLE_SCOPE')
    # Resolve every path and role before writing anything.
    for n,b in runtime.items():safe(n);need(isinstance(b,bytes) and roles[n][0] in ('root','service') and roles[n][1] in (0o600,0o644,0o700),'FILE_ROLE')
    for n,b in quarantine.items():safe(n);need(isinstance(b,bytes),'QUARANTINE_BYTES')
    r=root/'runtime';r.mkdir(mode=0o700);q=root/'quarantine';q.mkdir(mode=0o700)
    ids={'root':(0,0),'service':(uid,gid)}
    dirs=directory_plan(runtime)
    for n,(owner,group,mode) in dirs.items():
        p=r/n;p.mkdir(mode=mode);os.chown(p,ids[owner][0],ids[group][1]);os.chmod(p,mode)
    for n,b in sorted(runtime.items()):
        role,mode=roles[n];p=r/n
        with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode),'wb') as f:
            os.fchown(f.fileno(),*ids[role]);os.fchmod(f.fileno(),mode);f.write(b);f.flush();os.fsync(f.fileno())
        s=p.lstat();need(stat.S_ISREG(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(*ids[role],mode) and p.read_bytes()==b,'FILE_READBACK')
    for n,b in sorted(quarantine.items()):stage.put(q,n,b)
    for n,(owner,group,mode) in dirs.items():
        s=(r/n).lstat();need(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(ids[owner][0],ids[group][1],mode),'DIR_READBACK')
    for tree,expected in ((r,runtime),(q,quarantine)):
        found={p.relative_to(tree).as_posix() for p in tree.rglob('*') if p.is_file() or p.is_symlink()}
        need(found==set(expected) and all(not (tree/n).is_symlink() and (tree/n).read_bytes()==b for n,b in expected.items()),'TREE_READBACK')
    return {'files':len(runtime),'directories':len(dirs),'quarantine_files':len(quarantine),'uid_gid_remapped':True,'ownership_readback':True,'activation':False,'production_ready':False,**unit_inventory(runtime)}
