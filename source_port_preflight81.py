#!/usr/bin/env python3
"""R81.25 source compatibility inventory for port routing. No mutation.

Read the current per-router journal bindings, actual nft rule shapes, and
recent fleet status. Do not read customer packet/connection contents, router
credentials, destination IP feeds into output, or write any service state.
This is NOT an end-to-end port-routing acceptance or deployment.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import time

import r8125_port_policy as policy
import source_acceptance81 as src

V7_STATE = Path('/var/lib/genius-auto-vpn-r18/r55-fleet')
V6_STATE = Path('/var/lib/genius-l2tp-r70')
def require(ok, code):
    if not ok:
        raise ValueError(code)

def read_journal(path, uid):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == uid
                and not s.st_mode & 0o077 and s.st_size <= 16*1024*1024,
                'JOURNAL_FILE')
        raw = f.read(16*1024*1024 + 1)
        after = path.lstat()
        require(len(raw) == s.st_size and
                (s.st_dev,s.st_ino,s.st_mtime_ns,s.st_ctime_ns,s.st_size) ==
                (after.st_dev,after.st_ino,after.st_mtime_ns,after.st_ctime_ns,after.st_size),
                'JOURNAL_CHANGED')
    return json.loads(raw), hashlib.sha256(raw).hexdigest()

def v7_summary(j, bid, ip):
    require(j.get('binding') == bid and j.get('ip') == ip
            and j.get('state') == 'OWNED' and 'pending' in j and j['pending'] is None,
            'V7_JOURNAL_NOT_CLEAN')
    # The deployed Router.scope() explicitly defaults pre-R67 journals
    # without a lan_scope key to {'list':'LAN'}. Accept that legacy shape
    # only when the journal's existing owned mangle selectors prove it.
    # Explicit null or malformed scope is still a review, not a fallback.
    objects = j.get('objects')
    require(isinstance(objects,list) and
            any(x.get('kind') == 'MANGLE' for x in objects) and
            any(x.get('kind') == 'ROUTE' for x in objects), 'V7_OWNERSHIP')
    legacy_implicit = 'lan_scope' not in j
    scope = j.get('lan_scope', {'list':'LAN'})
    if legacy_implicit:
        mangle=[x.get('fields',{}) for x in objects if x.get('kind')=='MANGLE']
        require(all(f.get('in-interface-list')=='LAN' and not f.get('in-interface')
                    and f.get('chain')=='prerouting' for f in mangle)
                and {(f.get('action'),f.get('protocol')) for f in mangle}==
                    {(a,p) for a in ('mark-connection','mark-routing') for p in ('tcp','udp')},
                'V7_LEGACY_SCOPE_OWNERSHIP')
    require(isinstance(scope,dict) and
            (scope == {'list':'LAN'} or isinstance(scope.get('interfaces'),list)
             and 1 <= len(scope['interfaces']) <= 8), 'V7_LAN_SCOPE')
    peer = j.get('peer', {})
    allowed = peer.get('allowed-address','').split(',')
    require('0.0.0.0/0' not in allowed and '10.253.246.1/32' in allowed, 'V7_PEER_REVIEW')
    return {'legacy_scope_inferred_from_owned_rules':legacy_implicit,
            'scope': 'lan-list' if scope == {'list':'LAN'} else 'scoped',
            'fasttrack_rule_present': j.get('fasttrack') is not None,
            'peer_default_allowed': False,
            'owned_routes': sum(x.get('kind') == 'ROUTE' for x in objects)}

def v6_summary(j, slot):
    require(isinstance(j.get('binding'),list) and j['binding'][0] == slot
            and 'pending' in j and j['pending'] is None, 'V6_JOURNAL_NOT_CLEAN')
    scope = j.get('scope')
    require(isinstance(scope,list) and 1 <= len(scope) <= 16 and all(
        isinstance(x,list) and len(x)==2 for x in scope), 'V6_LAN_SCOPE')
    objects=j.get('objects')
    require(isinstance(objects,dict) and any(
        x.get('path') == '/ip/firewall/mangle/' for x in objects.values()) and any(
        x.get('path') == '/ip/route/' for x in objects.values()), 'V6_OWNERSHIP')
    return {'scoped_lan_entries':len(scope),
            'owned_routes':sum(x.get('path') == '/ip/route/' for x in objects.values())}

def host_shape(v7, v6):
    def rules(rows, expected):
        found = [x['rule'] for x in rows if x.get('rule',{}).get('comment') in expected]
        require(len(found)==len(expected) and {r['comment'] for r in found} == set(expected),
                'HOST_ADMISSION_RULES')
        return {x['comment']:x for x in found}
    r7=rules(v7, ('GENIUS-R55-NEW','GENIUS-R55-RETRY'))
    r6=rules(v6, ('R71-NEW','R71-OUT','R71-BACK'))
    for r in r7.values():
        require('@r55_destinations' in json.dumps(r['expr']) and
                '@r55_sources' in json.dumps(r['expr']), 'V7_PREFIX_GATE_SHAPE')
    for r in r6.values():
        require('@targets' in json.dumps(r['expr']) and '@bound' in json.dumps(r['expr']) and
                '@ready' in json.dumps(r['expr']), 'V6_PREFIX_GATE_SHAPE')
    f6=[r['rule'] for r in v6 if r.get('rule',{}).get('chain','').startswith('r77_')
        and '@targets' in json.dumps(r.get('rule',{}).get('expr',[]))
        and any('drop' in e for e in r['rule'].get('expr',[]))]
    require(bool(f6), 'V6_FASTPATH_TARGET_FENCE_NOT_FOUND')
    return {'v7_prefix_admission_rules':len(r7), 'v6_prefix_admission_rules':len(r6),
            'v6_fastpath_prefix_fence_present':True,
            'port_admission_activation_proven':False}

def main():
    require(os.geteuid()==0,'ROOT_REQUIRED')
    require(Path('/proc/1/ns/net').stat().st_ino==Path('/proc/self/ns/net').stat().st_ino,
            'HOST_NETWORK_REQUIRED')
    # Existing live telemetry, not a repeat of TLS checks or packet lab.
    _,t=src.collect_fleet(seconds=30)
    v7_ips={x['ip'] for x in t['rows'] if x['version']=='7'}
    v6_slots={int(x['ip'].split('.')[-1]) for x in t['rows'] if x['version']=='6'}
    uid=pwd.getpwnam('geniusautovpn5').pw_uid
    checks=[]; found={}
    for path in sorted(V7_STATE.glob('*/r49-stage.json')):
        bid=path.parent.name
        require(re.fullmatch('[a-f0-9]{64}',bid),'V7_JOURNAL_PATH')
        require(path.parent.lstat().st_uid==uid and stat.S_ISDIR(path.parent.lstat().st_mode),
                'V7_JOURNAL_DIRECTORY')
        j,digest=read_journal(path,uid)
        peer=j.get('ip')
        if peer not in v7_ips:
            continue
        require(peer not in found,'V7_DUPLICATE_JOURNAL')
        found[peer]=v7_summary(j,bid,peer);checks.append((path,uid,digest))
    require(set(found)==v7_ips,'V7_JOURNAL_COVERAGE')
    six=[]
    for slot in sorted(v6_slots):
        path=V6_STATE/('route71-%d.json'%slot)
        j,digest=read_journal(path,0)
        six.append(v6_summary(j,slot));checks.append((path,0,digest))
    def table(name):
        return json.loads(src.run('nft','-j','-s','list','table','inet',name))['nftables']
    host=host_shape(table('genius_auto_vpn_r8'),table('genius_l2tp_r70'))
    for path,owner,digest in checks:
        require(read_journal(path,owner)[1]==digest,'JOURNAL_CHANGED_RETRY')
    print('R81_25_PORT_POLICY='+json.dumps(policy.intent(),sort_keys=True),flush=True)
    print('R81_25_SOURCE_JOURNALS='+json.dumps({'v7':len(found),'v6':len(six),
        'v7_lan_list':sum(x['scope']=='lan-list' for x in found.values()),
        'v7_scoped':sum(x['scope']=='scoped' for x in found.values()),
        'v7_legacy_implicit':sum(x['legacy_scope_inferred_from_owned_rules'] for x in found.values()),
        'v7_fasttrack_rules':sum(x['fasttrack_rule_present'] for x in found.values()),
        'v7_owned_routes':sum(x['owned_routes'] for x in found.values()),
        'v6_owned_routes':sum(x['owned_routes'] for x in six),
        'v6_lan_scopes':sum(x['scoped_lan_entries'] for x in six)},sort_keys=True),flush=True)
    print('R81_25_SOURCE_HOST='+json.dumps(host,sort_keys=True),flush=True)
    print('ROUTER_CONFIGURATION_WRITES=0\nPRODUCTION_FIREWALL_WRITES=0\nSERVICE_RESTARTS=0')
    print('RESULT=R81_25_PORT_PREFLIGHT_ONLY_PASS')

if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as e:
        code=str(e)
        if not re.fullmatch('[A-Z][A-Z0-9_]{0,100}',code):
            code=type(e).__name__
        print('RESULT=R81_25_PORT_PREFLIGHT_REVIEW_'+code,flush=True)
        raise SystemExit(2) from None
