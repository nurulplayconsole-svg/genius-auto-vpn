#!/usr/bin/env python3
"""Install a ciphertext-only 30-minute off-host publisher after exact first readback."""
import argparse
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

import portable_recovery as p
import github_backup as g

HERE=Path(__file__).resolve().parent
DEST=Path('/opt/genius-r81-github-backup')
UNITS=Path('/etc/systemd/system')
NAME='genius-r81-github-backup'
HASHES={
    'manual_prefix81.py':'eae761df40e7a62429f3240a8fac263e81d4ec5c0ae1399eefc8fab77cf52cd1',
    'port_config81.py':'5539b369f97b94eb54a8973c3c5de01fac2d264cbbf14e3bda612e774682f451',
    'recovery_snapshot.py':'368727fc73e2c4d336960e540de4b54cdee0c4f5a07e6d57b6c87c42beec0f2d',
    'portable_recovery.py':'8363693c0184b002012fbed0d6b2c67d8a9aca40985c441a03c9969c93ed9f43',
    'github_backup.py':'91094787dc99e40d94c4f51dcbe6fc773a4eb298d7b79274b898cc9b788d2175',
}

SERVICE='''[Unit]
Description=GENIUS routing encrypted GitHub snapshot
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=/usr/bin/python3 -B /opt/genius-r81-github-backup/github_backup.py --public-key /opt/genius-r81-github-backup/recovery-public.pem
TimeoutStartSec=600
Nice=8
IOSchedulingClass=best-effort
IOSchedulingPriority=7
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths=/root/genius-auto-vpn-dr-ssh
PrivateTmp=yes
ReadOnlyPaths=/opt/genius-r81-github-backup
'''
TIMER='''[Unit]
Description=GENIUS routing off-host backup every 30 minutes
[Timer]
OnBootSec=2min
OnActiveSec=1min
OnUnitInactiveSec=30min
AccuracySec=15s
Unit=genius-r81-github-backup.service
[Install]
WantedBy=timers.target
'''

class Review(RuntimeError):
    pass

def need(ok,reason):
    if not ok: raise Review(reason)

def run(*args,timeout=60):
    proc=subprocess.run(args,timeout=timeout)
    need(proc.returncode==0,'COMMAND_'+Path(args[0]).name.upper())

def sources():
    out={}
    for n,h in HASHES.items():
        raw=p.read_regular(HERE/n,256*1024,secret=False)
        need(hashlib.sha256(raw).hexdigest()==h,'SOURCE_HASH')
        out[n]=raw
    return out

def write(path,data,mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())

def install(directory):
    os.umask(0o077)
    need(os.geteuid()==0,'ROOT_REQUIRED')
    p.private_dir(directory)
    src=sources()
    public=directory/p.PUBLIC
    private=directory/p.PRIVATE
    archive=directory/p.ARCHIVE
    service=UNITS/(NAME+'.service')
    timer=UNITS/(NAME+'.timer')
    for path in (DEST,service,timer):
        need(not os.path.lexists(path),'EXISTING_INSTALLATION')
    print('R81_INITIAL_EXISTING_SNAPSHOT_UPLOAD_BEGIN',flush=True)
    g.publish(public,archive,private)
    src[p.PUBLIC]=p.public_pem(p.load_public(public))
    enable_publisher(src)

def enable_publisher(src, *, coexist=False):
    service=UNITS/(NAME+'.service')
    timer=UNITS/(NAME+'.timer')
    for path in (DEST,service,timer):
        need(not os.path.lexists(path),'EXISTING_INSTALLATION')
    if coexist:
        import coexist81 as co
        co.check_namespace(inside=True)
        service_text=SERVICE+co.unit_suffix()
    else:service_text=SERVICE
    created=[]; made_dir=False; enabled=False
    try:
        DEST.mkdir(mode=0o700); made_dir=True
        for n,raw in src.items():
            write(DEST/n,raw,0o600); created.append(DEST/n)
        for path,raw in ((service,service_text),(timer,TIMER)):
            write(path,raw.encode(),0o644); created.append(path)
        run('systemd-analyze','verify',str(service),str(timer))
        run('systemctl','daemon-reload')
        if coexist:
            co.verify_service_scope(NAME+'.service',lambda *a:subprocess.check_output(a,timeout=15))
        enabled=True
        run('systemctl','enable','--now',NAME+'.timer')
        run('systemctl','is-active','--quiet',NAME+'.timer')
        run('systemctl','is-enabled','--quiet',NAME+'.timer')
    except Exception:
        if enabled:
            subprocess.run(['systemctl','disable','--now',NAME+'.timer'],capture_output=True,timeout=45)
            if subprocess.run(['systemctl','is-active','--quiet',NAME+'.service'],timeout=10).returncode==0:
                raise Review('BACKUP_SERVICE_RUNNING_KEEP_FILES') from None
        for path in reversed(created):
            path.unlink()
        if made_dir: DEST.rmdir()
        subprocess.run(['systemctl','daemon-reload'],capture_output=True,timeout=45)
        raise
    print('R81_GITHUB_BACKUP_TIMER=ACTIVE')
    print('R81_GITHUB_BACKUP_INTERVAL_MINUTES=30')
    print('R81_RECOVERY_PRIVATE_KEY_OFFHOST=NOT_VERIFIED')
    print('VPN_ROUTING_SERVICES_RESTARTED=NO')
    print('RESULT=R81_GITHUB_BACKUP_TIMER_INSTALLED')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply',action='store_true',required=True)
    parser.add_argument('--portable-directory',type=Path,required=True)
    a=parser.parse_args()
    try: install(a.portable_directory)
    except (Exception,KeyboardInterrupt) as e:
        print('R81_GITHUB_INSTALL_REVIEW='+ (str(e) if isinstance(e,(Review,g.Review,p.Review)) else type(e).__name__),file=sys.stderr)
        raise SystemExit(1) from None
