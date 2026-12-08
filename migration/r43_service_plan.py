#!/usr/bin/env python3
"""R43: stage the current backup publisher's migration CAS and exact service phases.
The output is a review plan, not systemd start/enable authority. No live install.
"""
import hashlib, json, os, re, secrets, subprocess, sys, tempfile
from pathlib import Path
import r42_promotion as promotion
import r41_bootstrap as boot
import r39_layout as layout
import r37_stage as stage
import r36_prepare as prep

PUBLISHER='opt/genius-r81-github-backup/github_backup.py'
PUBLISHER_SHA='a8af91218ef59ae09cd9a93a8a6c92fca68e55157af05aa33204ccdeea4297eb'
UNIT=layout.UNIT_ROOT
# Phase definitions are derived from the R35 enabled links, not all captured units.
# Oneshoot dependencies and socket-activated service instances are not enabled.
PHASES={
 'management_after_source_fence_and_closed_perimeter':(
  'genius-auto-vpn-r8-v7.service','genius-auto-vpn-r15-broker.service',
  'genius-r70-l2tp.service','genius-r70-v6.socket',
  'genius-auto-vpn-r5-backend.service','genius-auto-vpn-r5-https.service'),
 'fresh_policy_and_monitoring':(
  'genius-auto-vpn-r46-feed.timer','genius-auto-vpn-r18-monitor.timer',
  'genius-r70-refresh.timer','genius-r70-monitor.timer','genius-r73-telemetry.service',
  'genius-r81-port-monitor.service','genius-r81-health.service'),
 'normal_routing_after_fresh_policy_and_restore_ownership':(
  'genius-r41-gate.socket','genius-r41-recovery.timer','genius-r71-route.timer',
  'genius-auto-vpn-r55.service'),
 'owner_only_emergency_integration_pending':(
  'genius-r81-opss-catalog-watch.service','genius-r81-ddos-discovery.timer',
  'genius-r81-ddos-status.timer','genius-opss-r14r12r9-status-refresh.path',
  'genius-r81-emergency178-qa-refresh.timer','genius-r81-emergency178-refresh.timer'),
 'backup_after_source_publisher_fence':('genius-r81-github-backup.timer',),
 'replaced_foreign_sni_and_renewal':('genius-r81-sni.service','genius-r81-bgp-renew.timer'),
}
STAGE53='var/lib/genius-auto-vpn-r18/r53-stage/r49-stage.json'
BACKUP_KEY='root/genius-auto-vpn-dr-ssh/id_ed25519'

def need(ok,code):
    if not ok:raise RuntimeError(code)

def patch_publisher(raw):
    """Keep ordinary timer publication behavior, add migration-only compare-and-swap."""
    need(hashlib.sha256(raw).hexdigest()==PUBLISHER_SHA,'PUBLISHER_PREIMAGE')
    old=b'def send(raw, public, work, env, remote=REMOTE, now=None):'
    new=b'def send(raw, public, work, env, remote=REMOTE, now=None, *, expected_parent=None):'
    anchor=b"    parent=oid(git(['rev-parse','HEAD'],env,repo))\n"
    check=b"    if expected_parent is not None:\n        need(isinstance(expected_parent,str) and re.fullmatch(r'[a-f0-9]{40}',expected_parent) is not None,'EXPECTED_PARENT_SHAPE')\n        need(parent==expected_parent,'BACKUP_SOURCE_ADVANCED')\n"
    need(raw.count(old)==raw.count(anchor)==1,'PUBLISHER_PATCH_ANCHORS')
    result=raw.replace(old,new).replace(anchor,anchor+check)
    compile(result,PUBLISHER,'exec');return result

def enabled_names(metadata,review_meta):
    links=metadata['links'];need(isinstance(links,dict),'ENABLED_LINK_SCHEMA')
    need(set(links)==set(review_meta['link_paths']),'ENABLED_LINK_DRIFT')
    names=set()
    for n,target in links.items():
        p=Path(n);need(len(p.parts)==5 and n.startswith(UNIT) and p.parent.name.endswith('.wants') and layout.UNIT_RE.fullmatch(p.name),'ENABLED_LINK_SCOPE')
        need(isinstance(target,str) and target in ('/etc/systemd/system/'+p.name,'../'+p.name),'ENABLED_LINK_TARGET_REVIEW')
        need(p.name not in names,'ENABLED_LINK_DUPLICATE');names.add(p.name)
    expected=[n for group in PHASES.values() for n in group]
    need(len(expected)==len(set(expected))==26 and names==set(expected),'ENABLED_PHASE_SCOPE')
    return names

def service_plan(root,metadata,review_meta):
    """Report dependencies and explicit blockers. Never write or invoke systemd."""
    need(root.is_absolute() and root!=Path('/') and root.resolve()==root and root.is_dir(),'PLAN_STAGE_ROOT')
    enabled=enabled_names(metadata,review_meta)
    units={p.relative_to(root).as_posix():p.read_bytes() for p in (root/UNIT).rglob('*') if p.is_file() and not p.is_symlink()}
    replaced=set(PHASES['replaced_foreign_sni_and_renewal'])
    need(all(UNIT+n in units for n in enabled-replaced),'ENABLED_UNIT_MISSING')
    need(all(UNIT+n not in units for n in replaced|{'genius-r81-bgp-renew.service'}),'FOREIGN_UNIT_PRESENT')
    need(all(layout.unit_shape(n) for n in units),'PLAN_UNIT_SCOPE')
    need(not any(p.is_symlink() for p in (root/UNIT).rglob('*')),'PLAN_UNIT_SYMLINK')
    # Inspect every captured unit and drop-in. Not a replacement for systemd-analyze.
    missing=set(); runtime_dirs=set(); package_exec=set(); unresolved=set(); config_refs=set()
    for n,b in units.items():
        for line in b.decode().splitlines():
            if re.match(r'\s*Exec(?:Start(?:Pre|Post)?|Stop(?:Post)?|Reload|Condition)\s*=',line):
                for q in re.findall(r'(?<![A-Za-z0-9_/])(/opt/genius-[A-Za-z0-9_.@/-]+)',line):
                    if not (root/q.lstrip('/')).exists():missing.add(q)
                for q in re.findall(r'(?<![A-Za-z0-9_/])(/(?:usr/)?(?:s?bin)/[A-Za-z0-9_.+-]+)',line):package_exec.add(q)
            if re.match(r'\s*(?:ReadWritePaths|ReadOnlyPaths|LoadCredential|EnvironmentFile)\s*=',line):
                for q in re.findall(r'(?<![A-Za-z0-9_/])(/(?:etc|opt|var/lib|root)/genius-[A-Za-z0-9_.@/-]+)',line):
                    if not (root/q.lstrip('/')).exists():config_refs.add(q)
            if line.startswith('RuntimeDirectory='):runtime_dirs.update(line.split('=',1)[1].split())
            if re.match(r'\s*(?:Requires|Wants|BindsTo|After|Before|Unit)\s*=',line):
                for q in line.split('=',1)[1].split():
                    if q.startswith('genius-') and UNIT+q not in units:unresolved.add(q)
    # No authority is inferred from the old enabled links or the archive's timestamps.
    p=root/STAGE53;stage53='MISSING'
    if p.is_file() and not p.is_symlink():
        try:stage53='CLEAN' if json.loads(p.read_bytes()).get('state')=='CLEAN' else 'REVIEW'
        except (ValueError,AttributeError):stage53='REVIEW'
    blockers=['SOURCE_ROUTING_AND_BACKUP_FENCE','CURRENT_BACKUP_HEAD_AND_STATE_READBACK','TARGET_PACKAGES_AND_SYSTEMD_VERIFY','CLOSED_TARGET_PERIMETER','TARGET_DNS_AND_TRUSTED_TLS','BACKUP_NEW_DEPLOY_KEY_AND_FIRST_CIPHERTEXT_CAS','OPSS_PERSISTENT_OWNER_ONLY_OFF_INTEGRATION','LIVE_ROUTER_ENDPOINT_AND_POLICY_ACCEPTANCE']
    if stage53!='CLEAN':blockers.append('R53_RECOVERY_JOURNAL_'+stage53)
    if missing:blockers.append('MISSING_OPT_EXEC')
    if config_refs:blockers.append('MISSING_UNIT_CONFIG_OR_STATE_PATHS')
    if unresolved:blockers.append('MISSING_PROJECT_UNIT')
    return {'source_enabled_units':len(enabled),'phase_plan':{k:list(v) for k,v in PHASES.items()},'staged_unit_files':len(units),'missing_opt_exec':sorted(missing),'external_config_or_state_refs':sorted(config_refs),'missing_project_units':sorted(unresolved),'runtime_directory_directives':sorted(runtime_dirs),'package_executables':sorted(package_exec),'r53_journal':stage53,'blockers':blockers,'systemd_verified':False,'start_enable_authority':False,'production_ready':False}

def callback(assets,metadata,source_raw,review_raw,base,supp,d,target,templates,public_pem,counts):
    import fresh_install as f,restore_state,recovery_snapshot as snap,panel_config as panel
    import r40_integrated as integrated
    _,review_meta=prep.review(review_raw)
    enabled_names(metadata,review_meta)
    new,report=prep.overlay(assets,source_raw,review_raw,target)
    need(not report['remaining_marker_review'],'REMAINING_HOST_MARKERS')
    new[PUBLISHER]=patch_publisher(new[PUBLISHER])
    state=prep.state_plan(base,supp,d);new=stage.generated_assets(new,assets,templates,target,public_pem)
    need(subprocess.check_output(['findmnt','-n','-o','FSTYPE','--target','/run'],text=True,timeout=5).strip()=='tmpfs','TMPFS_REQUIRED')
    need(len(Path('/proc/swaps').read_text().splitlines())==1,'ACTIVE_SWAP_REVIEW')
    with tempfile.TemporaryDirectory(prefix='genius-r43-',dir='/run') as tmp:
        root=Path(tmp);registry=root/'registry';registry.mkdir(mode=0o700)
        for n in ('source_config.py','manual_prefix81.py'):
            name='opt/genius-r79-sources/'+n;stage.put(registry,name,new[name])
        plan=restore_state.plan(base,f.validate_registry_at(registry));need(plan['counts']==counts,'RESTORE_COUNTS')
        work=root/'bootstrap';work.mkdir(mode=0o700)
        result=boot.prepare(work,new,base,plan['entries'],supp,target,snap.permitted,panel,65532,65532,secrets.token_urlsafe(32))
        dest=root/'promotion';dest.mkdir(mode=0o700)
        result['promotion']=promotion.promote(work/'layout/runtime',dest,65532,65532)
        result['panel_http_auth']=integrated.probe_panel(dest,work,target)
        result['service_plan']=service_plan(dest,metadata,review_meta)
        stage.prior.emit('R43_INTEGRATED_REHEARSAL',result);stage.prior.emit('R43_STATE_CLASSIFICATION',state)
    print('RESULT=R43_SERVICE_PLAN_REHEARSAL_COMPLETE; NO_LIVE_INSTALL; PRODUCTION_READY=NO',flush=True)

def main():
    stage.stage_callback=callback;stage.main()

if __name__=='__main__':
    import resource
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
