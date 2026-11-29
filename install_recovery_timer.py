#!/usr/bin/env python3
"""Install only the R81 snapshot publisher on the existing source VPS.
First proves exact private cloud storage readback. No existing service restarts.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

HERE=Path(__file__).resolve().parent
DEST=Path('/opt/genius-r81-recovery')
UNITS=Path('/etc/systemd/system')
NAME='genius-r81-backup'
HASHES={
    'manual_prefix81.py':'eae761df40e7a62429f3240a8fac263e81d4ec5c0ae1399eefc8fab77cf52cd1',
    'port_config81.py':'5539b369f97b94eb54a8973c3c5de01fac2d264cbbf14e3bda612e774682f451',
    'recovery_snapshot.py':'368727fc73e2c4d336960e540de4b54cdee0c4f5a07e6d57b6c87c42beec0f2d',
    'recovery_cloud.py':'11ebd3b46dff9b44e03d1a1f2d4419ea08cb7245cdbb7b87b62671bdd756b8e8',
}
SERVICE='''[Unit]
Description=GENIUS R81 encrypted off-host recovery snapshot
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=/usr/bin/python3 -B /opt/genius-r81-recovery/recovery_cloud.py --publish
TimeoutStartSec=480
Nice=8
IOSchedulingClass=best-effort
IOSchedulingPriority=7
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=/opt/genius-r81-recovery
'''
TIMER='''[Unit]
Description=GENIUS R81 private recovery backup every ten minutes
[Timer]
OnActiveSec=10min
OnUnitInactiveSec=10min
AccuracySec=10s
Unit=genius-r81-backup.service
[Install]
WantedBy=timers.target
'''


class Review(Exception):pass


def need(ok,reason):
    if not ok:raise Review(reason)


def run(*args,timeout=60):
    p=subprocess.run(args,timeout=timeout)
    need(p.returncode==0,'COMMAND_'+Path(args[0]).name.upper())


def sources():
    result={}
    for name,h in HASHES.items():
        p=HERE/name
        s=p.lstat()
        need(stat.S_ISREG(s.st_mode) and not s.st_mode&0o022 and s.st_uid==0,'SOURCE_MODE')
        raw=p.read_bytes()
        need(hashlib.sha256(raw).hexdigest()==h,'SOURCE_HASH')
        result[name]=raw
    return result


def exclusive(path,data,mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())


def install():
    os.umask(0o077)
    need(os.geteuid()==0,'ROOT_REQUIRED')
    src=sources()
    service=UNITS/(NAME+'.service');timer=UNITS/(NAME+'.timer')
    for p in (DEST,service,timer):
        need(not os.path.lexists(p),'EXISTING_R81_INSTALLATION')
    print('R81_FIRST_OFFHOST_BACKUP_BEGIN',flush=True)
    # Execute only the hash-attested top-level modules.
    run('/usr/bin/python3','-B',str(HERE/'recovery_cloud.py'),'--publish',timeout=480)
    print('R81_FIRST_OFFHOST_BACKUP_VERIFIED',flush=True)
    created=[]
    directory=False
    try:
        DEST.mkdir(mode=0o700);directory=True
        for name,raw in src.items():
            exclusive(DEST/name,raw,0o600);created.append(DEST/name)
        exclusive(service,SERVICE.encode(),0o644);created.append(service)
        exclusive(timer,TIMER.encode(),0o644);created.append(timer)
        run('systemd-analyze','verify',str(service),str(timer))
        run('systemctl','daemon-reload')
        run('systemctl','enable','--now',NAME+'.timer')
        run('systemctl','is-active','--quiet',NAME+'.timer')
        run('systemctl','is-enabled','--quiet',NAME+'.timer')
    except Exception:
        # Never touch existing routing services. Only exact files created here.
        subprocess.run(['systemctl','disable','--now',NAME+'.timer'],capture_output=True,timeout=45)
        if subprocess.run(['systemctl','is-active','--quiet',NAME+'.service'],timeout=10).returncode==0:
            raise Review('BACKUP_SERVICE_RUNNING_KEEP_FILES') from None
        for p in reversed(created):p.unlink()
        if directory:DEST.rmdir()
        subprocess.run(['systemctl','daemon-reload'],capture_output=True,timeout=45)
        raise
    print('R81_AUTOMATIC_BACKUP_TIMER=ACTIVE')
    print('R81_BACKUP_INTERVAL_MINUTES=10')
    print('VPN_ROUTING_SERVICES_RESTARTED=NO')
    print('RESULT=R81_OFFHOST_BACKUP_TIMER_INSTALLED')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--apply',action='store_true',required=True)
    p.parse_args()
    try:install()
    except Exception as e:
        print('R81_TIMER_REVIEW='+ (str(e) if isinstance(e,Review) else type(e).__name__))
        raise SystemExit(1) from None
