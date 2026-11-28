#!/usr/bin/env python3
"""Owner-authorized clean VPS recovery candidate (never run on old VPS)."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import fresh_install as f
import owner_recovery as auth
import private_config as private
import render_payload as render
import restore_state as restore
import activate81 as activation
import target_backup as backup
import coexist81 as co

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan',action='store_true')
    mode.add_argument('--apply',action='store_true')
    parser.add_argument('--coexist-public',help=argparse.SUPPRESS)
    a=parser.parse_args()
    if a.coexist_public:
        co.check_namespace(inside=True)
        co.public_ipv4(a.coexist_public)
    f.require(os.geteuid()==0 and sys.stdin.isatty() and sys.stderr.isatty(),'ROOT_INTERACTIVE_REQUIRED')
    manifest=render.check_payload(f.HERE/'payload')
    f.check_clean({'coexist':True} if a.coexist_public else {},manifest)
    with auth.session() as gh:
        cfg,files,counts,stamp,age,pub,commit=auth.recover(gh)
        opts={'coexist_public':a.coexist_public} if a.coexist_public else {}
        p=f.probe(private.validate(cfg),plan_only=a.plan,**opts)
        f.check_clean(p,manifest)
        f.say('R81_SNAPSHOT_PUBLISHED_UTC='+stamp)
        f.say('R81_SNAPSHOT_AGE_SECONDS='+str(age))
        if a.apply:
            f.require(input('Old VPS fenced/offline; its backup publisher stopped? Type SOURCE OFFLINE: ')=='SOURCE OFFLINE','SOURCE_NOT_CONFIRMED_OFFLINE')
            if age>3600:f.require(input('Backup older than one hour. Type ACCEPT to restore this point: ')=='ACCEPT','STALE_POINT_NOT_ACCEPTED')
            owner,password=f.panel.credentials()
        else:owner,password='restore_plan',None
        p['owner']=owner
        with tempfile.TemporaryDirectory(prefix='genius-r81-target-',dir='/run') as tmp:
            stage=Path(tmp)/'root'
            render.render(f.HERE/'payload',stage,p)
            validator=f.validate_registry_at(stage)
            plan=restore.plan(files,validator)
            f.require(plan['counts']==counts,'RESTORE_PLAN_COUNTS')
            plan.pop('entries')
            f.say('R81_TARGET_RESTORE_PLAN='+json.dumps(plan,sort_keys=True))
            if a.plan:
                if p.get('coexist'):f.say('R81_21_COEXIST_NAMESPACE_PLAN=PASS')
                f.say('R81_TARGET_PLAN_DNS_VALIDATION=DEFERRED_TO_APPLY')
                f.say('R81_TARGET_PLAN_LIVE_FEED_VALIDATION=DEFERRED_TO_APPLY')
                f.say('R81_TARGET_PLAN_PRODUCTION_READY=NO')
                f.say('R81_TARGET_SERVICE_ACTIVATION=NO')
                f.say('RESULT=R81_INDEPENDENT_TARGET_PLAN_PASS')
                return
            f.require(gh.head(auth.DATA)==commit,'BACKUP_SOURCE_ADVANCED')
            f.apply(p,stage,owner,password,restore_files=files)
            del password
            # Backups must be re-established before opening customer routing.
            backup.provision(gh,pub,commit,counts,validator,**({'coexist':True} if p.get('coexist') else {}))
            activation.prepare(p,counts)
            f.say('PANEL_URL=https://'+f.h.DOMAIN)
            f.say('RESULT=R81_RESTORED_INSTALL_CANDIDATE_WAITING_FOR_ROUTER_SYNC')

if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        msg=str(e)
        f.say('RESULT=R81_TARGET_REVIEW_'+(msg if re.fullmatch('[A-Z0-9_]{1,120}',msg) else type(e).__name__))
        raise SystemExit(1) from None
