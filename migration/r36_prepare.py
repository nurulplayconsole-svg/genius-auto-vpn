#!/usr/bin/env python3
"""R36 exact dependency overlay and current backup decoder for target planning.
No service enable, no file restoration, no RouterOS I/O.
"""
import argparse, base64, hashlib, io, json, os, re, stat, sys, types, zipfile
from pathlib import Path, PurePosixPath
import r34_target_plan as prior
import r33_render as r33
import r32_migration_plan as r32

REVIEW_COMMIT='589a4a22a9389ad02b1ea0f690cfe6854ec30f47'
REVIEW_SHA='4a59ed3833c0126093d19d803f5ffb6b602ce4058f351aa727c06c33ddfe0449'
EXTRA=('opt/genius-r81-ddos-inputs/snapshot.py','opt/genius-r81-health/source_failover_health_service81.py','opt/genius-r81-health/source_failover_probe81.py','opt/genius-r81-port-monitor/port_monitor81.py')
BACKUP='opt/genius-r81-github-backup/'
MANUAL='var/lib/genius-r79-sources/config/manual-prefixes.json'
PORT='var/lib/genius-auto-vpn-r18/port-policy.json'
WITHHELD='etc/systemd/system/genius-auto-vpn-r5-backend.service'
FIXTURE=('opt/genius-auto-vpn-r41/test_gate.py','opt/genius-auto-vpn-r41/test_r41.py')
PUBLIC={'opt/genius-auto-vpn-r41/enrollment.py':1,'opt/genius-auto-vpn-r8/enrollment.py':1,'opt/genius-l2tp-r70/fleet.py':1,'opt/genius-r79-sources/base_feed.py':1,'opt/genius-r79-sources/feeds79.py':1}
WAN={'opt/genius-auto-vpn-r41/gate_attest.py':3,'opt/genius-l2tp-r70/fleet.py':5,'opt/genius-l2tp-r70/sync71.py':1,'opt/genius-r73-telemetry/telemetry73.py':3}
FEED='opt/genius-auto-vpn-r46/feed_policy.py'
BASELINE='opt/genius-fast77/forward-baseline.json'
QUARANTINE={'etc/systemd/system/genius-r81-sni.service','etc/systemd/system/genius-r81-bgp-renew.service','etc/systemd/system/genius-r81-bgp-renew.timer'}

def need(ok,code):
    if not ok:raise RuntimeError(code)
def sha(b):return hashlib.sha256(b).hexdigest()

def review(raw):
    need(sha(raw)==REVIEW_SHA,'R35_ARCHIVE_HASH')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist();names=[x.filename for x in infos]
        need(len(names)==97 and len(set(names))==97 and sum(x.file_size for x in infos)<24*1024*1024,'R35_ARCHIVE_COUNT')
        for x in infos:
            p=PurePosixPath(x.filename)
            need(not p.is_absolute() and str(p)==x.filename and '..' not in p.parts and not x.is_dir() and not stat.S_ISLNK(x.external_attr>>16) and x.file_size<=4*1024*1024,'R35_ARCHIVE_PATH')
        m=json.loads(z.read('REVIEW_MANIFEST.json'))
        need(m['schema']==1 and m['scope']=='SOURCE_REVIEW_ONLY_NOT_RESTORE' and len(m['files'])==96 and set(names)==set(m['files'])|{'REVIEW_MANIFEST.json'},'R35_MANIFEST')
        need(m['withheld_secret_screen']==[WITHHELD] and len(m['link_paths'])==26,'R35_REVIEW_SCOPE')
        files={}
        for n,v in m['files'].items():
            b=z.read(n);need(len(b)==v['bytes'] and sha(b)==v['sha256'] and not v['mode']&0o022,'R35_FILE_DIGEST')
            if n.endswith('.py'):compile(b,n,'exec')
            files[n]=b
        need(set(EXTRA)<=set(files),'R35_MISSING_SOURCE')
    return files,m

def overlay(assets,source_raw,review_raw,target):
    reviewed,m=review(review_raw)
    # All non-extra review bytes must agree with the authenticated R31 archive.
    for n,b in reviewed.items():
        if n not in EXTRA:need(assets.get(n)==b,'R35_R31_PREIMAGE_DRIFT')
        else:need(n not in assets or assets[n]==b,'R35_EXTRA_COLLISION')
    new,report=r33.overlay(assets,source_raw,public=target['public_ipv4'],local=target['local_ipv4'],gateway=target['wan_gateway'],wan=target['wan'],collector=target['collector_url'])
    p,l,g,w,c=r33.settings(target['public_ipv4'],target['local_ipv4'],target['wan_gateway'],target['wan'],target['collector_url'])
    for n in EXTRA:new[n]=reviewed[n]
    for n in sorted(set(PUBLIC)|set(WAN)|{FEED}):
        need(new.get(n)==reviewed.get(n) and n in reviewed,'R36_PREIMAGE')
        s=new[n].decode()
        if n in PUBLIC:s=r33.exact(s,r33.OLD_PUBLIC,p,PUBLIC[n])
        if n in WAN:s=r33.exact(s,r33.OLD_WAN,w,WAN[n])
        if n=='opt/genius-l2tp-r70/fleet.py':s=r33.exact(s,r33.OLD_LOCAL,l,1)
        if n==FEED:
            s=r33.exact(s,'https://'+r33.OLD_PUBLIC+'/collector/history.json',c,1)
            s=r33.exact(s,"    if name=='collector': args+=['--connect-to','"+r33.OLD_PUBLIC+":443:"+r33.OLD_LOCAL+":443']\n",'',1)
            s=r33.exact(s,r33.OLD_PUBLIC+'/32',p+'/32',1)
        b=s.encode();compile(b,n,'exec')
        need(not any(x.encode() in b for x in (r33.OLD_PUBLIC,r33.OLD_LOCAL,r33.OLD_GATEWAY)),'R36_OLD_IP')
        if w!=r33.OLD_WAN:need(not r33.MARKER.search(b),'R36_OLD_WAN')
        new[n]=b
    # Regenerate these on the target; never deploy captured host rules, gate attestations or fastpath shape.
    removed=set(prior.REGEN)|{BASELINE,'opt/genius-fast77/production-shape.sha256','opt/genius-auto-vpn-r41/guard.original.nft','opt/genius-auto-vpn-r55/guard.original.nft'}|QUARANTINE|{WITHHELD}
    withheld=sorted(removed&set(new))
    for n in withheld:new.pop(n)
    remaining=sorted(n for n in report['unreviewed_asset_markers'] if n not in removed and n not in set(PUBLIC)|set(WAN)|{FEED}|set(FIXTURE))
    report.update({'additional_adapted':sorted(set(PUBLIC)|set(WAN)|{FEED}),'additional_source_files':len(EXTRA),'withheld_host_or_foreign_assets':withheld,'remaining_marker_review':remaining,'backend_unit':'REGENERATE_WITH_NEW_PROXY_CREDENTIAL','source_sni':'REPLACE_WITH_DEDICATED_TARGET_TLS','backup_reader':'R35_EXACT_CURRENT_SOURCE','asset_files_after_withholding':len(new),'production_installer_ready':False})
    return new,report

def install_current_readers(reviewed,owner=None):
    """Use exact reviewed current decoder, including its own schema validation.
    Only for this isolated target-plan Python process; no system files changed.
    """
    names=('port_config81','manual_prefix81','recovery_snapshot','portable_recovery')
    need(not any(n in sys.modules for n in ('port_config81','manual_prefix81','restore_state','restore_materialize','fresh_install')),'RECOVERY_READER_ALREADY_IMPORTED')
    need(owner is not None or not any(n in sys.modules for n in names),'RECOVERY_READER_ALREADY_IMPORTED')
    for n in names:
        path=BACKUP+n+'.py';b=reviewed[path]
        mod=types.ModuleType(n);mod.__file__='/'+path;sys.modules[n]=mod
        exec(compile(b,mod.__file__,'exec'),mod.__dict__)
    snap=sys.modules['recovery_snapshot'];need(snap.permitted(MANUAL) and snap.permitted(PORT),'CURRENT_READER_POLICY')
    if owner is not None:
        # owner_recovery imports recovery_handoff and portable before login.
        # Replace both known decoder references in this one isolated process.
        owner.portable=sys.modules['portable_recovery']
        owner.transport.portable=sys.modules['portable_recovery']
    return snap

def fetch_review(g):
    r=json.loads(g.api('repos/'+r32.REPO))
    need(r.get('private') is True and r.get('id')==r32.REPO_ID and r.get('full_name')==r32.REPO,'PRIVATE_RUNTIME_REPO')
    b=g.api('repos/'+r32.REPO+'/contents/runtime/GENIUS_R35_DEPENDENCY_REVIEW.zip.b64?ref='+REVIEW_COMMIT,raw=True)
    need(len(b)==200845,'R35_REMOTE_SIZE')
    raw=base64.b64decode(b''.join(b.split()),validate=True)
    need(sha(raw)==REVIEW_SHA,'R35_REMOTE_HASH')
    return raw

def state_plan(base,supp,d):
    check=r32.compare_state(base,supp,d)
    need(not any(check[k] for k in ('stage_pending','pair_pending','group_pending')) and check['pair_phase']!='REVIEW' and check['group_phase']!='REVIEW','STATE_TRANSITION_REVIEW')
    overlap=set(base)&set(supp);need(d+'r49-stage.json' in overlap and overlap<={d+'r49-stage.json',MANUAL},'STATE_OVERLAP_REVIEW')
    # The later authenticated main backup is authoritative for existing manual prefixes.
    # Do not resurrect deleted entries from the older supplement.
    need(MANUAL in base,'CURRENT_MANUAL_PREFIX_BACKUP_REQUIRED')
    out=prior_state_plan(base,{n:b for n,b in supp.items() if n!=MANUAL},d)
    out['supplement_count']=len(supp);out['groups']['base_current']+=1
    out['manual_prefix_source']='MAIN_BACKUP';out['manual_prefix_exact_bytes']=base[MANUAL]==supp.get(MANUAL)
    return out
prior_state_plan=prior.state_plan

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--review-archive');parser.add_argument('--target-plan',action='store_true',required=True);args=parser.parse_args()
    need(os.geteuid()==0 and sys.stdin.isatty() and sys.stderr.isatty(),'ROOT_INTERACTIVE_REQUIRED')
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));need(Path('/proc/swaps').read_text().strip().count('\n')==0,'ACTIVE_SWAP_REVIEW')
    import owner_recovery as owner
    with owner.session() as g:
        raw=Path(args.review_archive).read_bytes() if args.review_archive else fetch_review(g)
        reviewed,m=review(raw);install_current_readers(reviewed,owner)
        print('R36_DEPENDENCY_REVIEW=96/96 PASS',flush=True)
        prior.build_assets=lambda assets,source,templates,target:overlay(assets,source,raw,target)
        prior.state_plan=state_plan
        prior.target_plan(g)
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
