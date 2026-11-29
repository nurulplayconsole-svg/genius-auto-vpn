#!/usr/bin/env python3
"""R81.8 restore-state readiness: validate the actual encrypted recovery data,
credential vaults and journal identities without printing or writing plaintext.

This module provides an explicit new-host file plan, not a live restore.
"""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import handoff_crypto as handoff
import portable_recovery as portable
import recovery_handoff as transport
import recovery_snapshot as snap

MONITOR_KEY = 'etc/genius-auto-vpn-r18/monitor.key'
STAGE = 'var/lib/genius-auto-vpn-r41/staging.sqlite3'
REGISTRY = snap.S+'sources.json'
LEGACY = snap.A+'r53-stage/r49-stage.json'
V7_JOURNAL = re.compile(re.escape(snap.A)+r'r55-fleet/([0-9a-f]{64})/r49-stage\.json')
V6_JOURNAL = re.compile(re.escape(snap.V)+r'route71-([0-9]+)\.json')
GENERATION = re.compile(r'[0-9a-f]{32}\Z')


def need(ok, reason):
    if not ok:
        raise snap.Review(reason)


def compact(items):
    return json.dumps(items, separators=(',', ':')).encode()


def port(p):
    need(type(p) is int and 1 <= p <= 65535 and p != 8729, 'API_PORT')


def creds(value, v6=False):
    need(isinstance(value, list) and len(value) == 2 and
         all(isinstance(s, str) and s for s in value), 'API_CREDENTIAL_SHAPE')
    user, password = value
    if v6:
        need(len(user)<=128 and len(password)<=128 and
             all(32 <= ord(c) != 127 for c in user+password),
             'V6_CREDENTIAL_SHAPE')
    else:
        need(len(user.encode())<=128 and len(password.encode())<=512 and
             not any(ord(c)<32 for c in user) and '\0' not in password,
             'V7_CREDENTIAL_SHAPE')


def credential_check(files):
    v7 = {}
    with contextlib.closing(snap.db_from(files[snap.M])) as db:
        db.row_factory=sqlite3.Row
        for row in db.execute('SELECT * FROM managed'):
            port(row['port'])
            need(GENERATION.fullmatch(row['generation']) is not None and
                 isinstance(row['nonce'], bytes) and len(row['nonce']) == 12 and
                 isinstance(row['cipher'],bytes) and len(row['cipher'])>16,
                 'V7_VAULT_SHAPE')
            aad=compact(['r18-v1',row['name'],row['ip'],row['peer'],
                         row['port'],row['generation']])
            try:
                value=json.loads(AESGCM(files[MONITOR_KEY]).decrypt(
                    row['nonce'],row['cipher'],aad))
            except Exception:
                raise snap.Review('V7_VAULT_AUTHENTICATION') from None
            creds(value)
            bid=hashlib.sha256((row['ip']+'\n'+row['peer']).encode()).hexdigest()
            generation=hashlib.sha256(compact([row[k] for k in
                ('name','ip','peer','port','generation','identity','version','board')])).hexdigest()
            v7[bid]=(row['ip'],generation)
    v6={}
    for row in json.loads(files[snap.V+'fleet.json'])['rows']:
        a=row.get('api')
        if a is None:
            continue
        need(a.get('transport')=='plain-api-v1' and 'pin' not in a and
             GENERATION.fullmatch(a['gen']) is not None,'V6_VAULT_SHAPE')
        port(a['port'])
        aad=compact(['r70',row['slot'],row['name'],'10.253.247.'+str(row['slot']),
                     a['port'],a['gen'],a['transport']])
        try:
            value=json.loads(AESGCM(files[snap.V+'vault.key']).decrypt(
                bytes.fromhex(a['nonce']),bytes.fromhex(a['cipher']),aad))
        except Exception:
            raise snap.Review('V6_VAULT_AUTHENTICATION') from None
        creds(value,True)
        v6[row['slot']]=[row['slot'],row['name'],a['transport'],a['identity'],a['board']]
    return v7,v6


def port_journal(j,version):
    """Validate envelope without dropping any recovery intent or credentials."""
    p=j.get('port81')
    if p is None:return None
    need(isinstance(p,dict) and p.get('schema')==1 and p.get('version')==version
         and isinstance(p.get('tag'),str) and re.fullmatch(r'g8125-[0-9a-f]{12}',p['tag']) is not None
         and p.get('phase') in ('PREPARE','ACTIVE','WITHDRAW')
         and isinstance(p.get('objects'),list) and isinstance(p.get('entries'),dict)
         and isinstance(p.get('coverage'),list) and 'pending' in p
         and (p['pending'] is None or isinstance(p['pending'],dict))
         and type(p.get('expanded')) is bool,'PORT_JOURNAL_SCHEMA')
    return p


def plan(files, validate_registry):
    _, counts = snap.validate(files)
    v7, v6 = credential_check(files)
    with contextlib.closing(snap.db_from(files[STAGE])) as db:
        need(db.execute("SELECT count(*) FROM tx WHERE state IS NULL OR state!='CLEAN'").fetchone()==(0,),
             'R41_PENDING')
    if LEGACY in files:
        need(json.loads(files[LEGACY]).get('state')=='CLEAN','R53_PENDING')
    registry=validate_registry(json.loads(files[REGISTRY]))
    need(registry['rows'] and any(r['enabled'] for r in registry['rows']),
         'NO_ENABLED_SOURCE_REVIEW')
    pending=0
    journals=0
    dormant=0
    ports={str(v):{'journals':0,'active':0,'pending':0,'dormant':0} for v in (6,7)}
    for path,data in files.items():
        m=V7_JOURNAL.fullmatch(path)
        n=V6_JOURNAL.fullmatch(path)
        if not (m or n):continue
        j=json.loads(data)
        need(isinstance(j,dict) and j.get('schema')==1,'JOURNAL_SCHEMA')
        known=False
        if m:
            need(j.get('binding')==m[1],'V7_JOURNAL_BINDING')
            if m[1] in v7:
                known=True
                need((j.get('ip'),j.get('generation'))==v7[m[1]],'V7_JOURNAL_GENERATION')
            else:dormant+=1
        else:
            slot=int(n[1])
            if slot in v6:
                known=True
                need(j.get('binding')==v6[slot],'V6_JOURNAL_BINDING')
            else:dormant+=1
        p=port_journal(j,7 if m else 6)
        if p is not None:
            d=ports['7' if m else '6'];d['journals']+=1
            d['active']+=int(known and p['phase']=='ACTIVE' and p['pending'] is None)
            d['pending']+=int(p['pending'] is not None or p['phase']!='ACTIVE')
            d['dormant']+=int(not known)
        if j.get('pending') is not None or (p is not None and p['pending'] is not None):pending+=1
        journals+=1
    # No old administrators or sessions are activated. New owner is initialized
    # separately. No old host firewall state, leases, runtime status or caches
    # are copied. All journals (including dormant and pending) are preserved.
    entries={}
    for path,data in sorted(files.items()):
        if path==snap.D:continue
        owner='service' if path.startswith((snap.A,'var/lib/genius-auto-vpn-r41/',snap.S)) else 'root'
        entries[path]={'owner':owner,'mode':0o600,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
    return {'counts':counts,'v7_vaults':len(v7),'v6_vaults':len(v6),
            'journals':journals,'journal_pending':pending,'journal_dormant':dormant,
            'port_journals':ports,
            'manual_prefixes': len(snap.manual_prefix81.validate(json.loads(files[snap.S+'manual-prefixes.json']))['prefixes']) if snap.S+'manual-prefixes.json' in files else 0,
            'additional_ports':len(snap.port_config81.validate(json.loads(files[snap.A+'port-policy.json']))) if snap.A+'port-policy.json' in files else 0,
            'sources':len(registry['rows']),'enabled_sources':sum(r['enabled'] for r in registry['rows']),
            'admin_reset_required':True,'entries':entries}


def source_check(private_key):
    # Existing source deploy key performs only clone/show; release key stays
    # local; no production reads beyond the encrypted remote snapshot.
    key=portable.load_private(Path(private_key))
    need(portable.fingerprint(key.public_key())==handoff.RECOVERY_FP,'RECOVERY_KEY_FINGERPRINT')
    raw,metadata,commit=transport.read_source_backup()
    counts,stamp,age=transport.verify_snapshot(raw,metadata,key)
    files,_=portable.decode(raw,key)
    # The running registry's exact native adapter validates the old registry.
    # An independently rendered target must repeat the same validation.
    import importlib.util
    path=Path('/opt/genius-r79-sources/source_config.py')
    spec=importlib.util.spec_from_file_location('r81_source_config',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    result=plan(files,module.validate)
    need(result['counts']==counts,'COUNTS_CHANGED')
    result.pop('entries') # Never print per-file hashes (credential verifiers).
    print('R81_REMOTE_SNAPSHOT_COMMIT='+commit)
    print('R81_SNAPSHOT_PUBLISHED_UTC='+stamp)
    print('R81_SNAPSHOT_AGE_SECONDS='+str(age))
    print('R81_RESTORE_PLAN='+json.dumps(result,sort_keys=True))
    print('R81_OLD_ADMIN_SESSION_RESTORE=NO')
    print('R81_HOST_FIREWALL_STATE_RESTORE=NO')
    print('PRODUCTION_CONFIGURATION_WRITES=0')
    print('RESULT=R81_RESTORE_STATE_READINESS_PASS')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-check',action='store_true',required=True)
    parser.add_argument('--private-key',required=True)
    args=parser.parse_args()
    try:source_check(args.private_key)
    except (Exception,KeyboardInterrupt) as exc:
        # Only our fixed category; never raw exception messages or secrets.
        code=str(exc) if isinstance(exc,snap.Review) and re.fullmatch(r'[A-Z0-9_]{1,80}',str(exc)) else type(exc).__name__
        print('RESULT=R81_RESTORE_STATE_REVIEW_'+code)
        raise SystemExit(1) from None
