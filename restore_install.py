#!/usr/bin/env python3
"""R81.9 management-only restoration test on a clean, independently authorized VPS.

This is not a production bootstrap. The read-only GitHub handoff must not be
reused as install authorization. This entry point takes already authorized
private recovery inputs, never downloads credentials or uses source SSH keys.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile

import fresh_install as fresh
import install_gate as gate
import portable_recovery as portable
import recovery_handoff as handoff
import restore_state as state
import recovery_snapshot as snapshot
import render_payload as render


def load_inputs(args):
    config=fresh.private_settings(args)
    key=portable.load_private(Path(args.private_key))
    fresh.require(portable.fingerprint(key.public_key())==handoff.h.RECOVERY_FP,
                  "RECOVERY_KEY_FINGERPRINT")
    raw=portable.read_regular(Path(args.snapshot),portable.MAX_ENVELOPE)
    manifest=portable.read_regular(Path(args.snapshot_manifest),4096)
    counts,stamp,age=handoff.verify_snapshot(raw,manifest,key)
    files,actual=portable.decode(raw,key)
    fresh.require(actual==counts,"RECOVERY_COUNTS_CHANGED")
    return config,files,counts,stamp,age


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--plan",action="store_true")
    modes.add_argument("--apply-management-test",action="store_true")
    config=parser.add_mutually_exclusive_group(required=True)
    config.add_argument("--config-file")
    config.add_argument("--config-uri")
    parser.add_argument("--snapshot",required=True)
    parser.add_argument("--snapshot-manifest",required=True)
    parser.add_argument("--private-key",required=True)
    args=parser.parse_args()
    try:
        # Even the plan requires legitimate access to the recovery inputs.
        fresh.require(os.geteuid()==0,"ROOT_REQUIRED")
        fresh.require(sys.stdin.isatty() and sys.stderr.isatty(),"INTERACTIVE_TERMINAL_REQUIRED")
        authorized,files,counts,stamp,age=load_inputs(args)
        gate.confirm_identity(authorized)
        fresh.say("R81_IDENTITY_CONFIRMATION=PASS")
        p=fresh.probe(authorized)
        payload=fresh.HERE/"payload"
        manifest=render.check_payload(payload)
        fresh.check_clean(p,manifest)
        fresh.say("R81_SNAPSHOT_PUBLISHED_UTC="+stamp)
        fresh.say("R81_SNAPSHOT_AGE_SECONDS="+str(age))
        if args.apply_management_test:
            # Two identical server keys must not be live on separate hosts.
            fresh.require(input("Old routing VPS fenced/offline and production domain assigned to this VPS? Type SOURCE OFFLINE: ")=="SOURCE OFFLINE","SOURCE_NOT_CONFIRMED_OFFLINE")
            if age>3600:
                fresh.require(input("Backup is older than one hour. Accept this recovery point? Type ACCEPT: ")=="ACCEPT","STALE_POINT_NOT_ACCEPTED")
            owner,password=fresh.panel.credentials()
        else:
            owner,password="restore_plan",None
        p["owner"]=owner
        with tempfile.TemporaryDirectory(prefix="genius-r81-restore-stage-") as tmp:
            stage=Path(tmp)/"root"
            render.render(payload,stage,p)
            plan=state.plan(files,fresh.validate_registry_at(stage))
            fresh.require(plan["counts"]==counts,"RECOVERY_PLAN_COUNTS")
            plan.pop("entries")
            fresh.say("R81_TARGET_RESTORE_PLAN="+json.dumps(plan,sort_keys=True))
            if args.plan:
                fresh.say("RESULT=R81_CLEAN_TARGET_RESTORE_PLAN_PASS")
                return
            fresh.apply(p,stage,owner,password,restore_files=files)
    except (Exception,KeyboardInterrupt) as e:
        category=str(e) if isinstance(e,(fresh.Review,snapshot.Review)) and re.fullmatch(r'[A-Z0-9_]{1,120}',str(e)) else type(e).__name__
        fresh.say("RESULT=R81_TARGET_RESTORE_REVIEW_"+category)
        raise SystemExit(1) from None


if __name__=="__main__":main()
