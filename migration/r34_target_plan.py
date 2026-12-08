#!/usr/bin/env python3
"""R34 scoped deployment preparation. Source inventory or owner-authenticated target plan.
Never installs, restores live files, activates a service or issues router API commands.
"""
import argparse, hashlib, ipaddress, json, os, re, resource, stat, sys, time
from pathlib import Path, PurePosixPath
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
sys.path.insert(1,str(HERE.parent))
import r31_assets as a31
import r32_migration_plan as a32
import r33_render as a33
from cryptography.hazmat.primitives.asymmetric import rsa

MARK=re.compile(rb'(?<![0-9])(?:34\.2\.142\.71|10\.148\.0\.[13])(?![0-9])|(?<![A-Za-z0-9_])ens4(?![A-Za-z0-9_])')
OPTREF=re.compile(r'(?<![A-Za-z0-9_/])(/opt/genius-[A-Za-z0-9_.@/-]+)')
HOST_KEYS={'__R81_WAN__':('ens4','wan'),'__R81_PUBLIC_IPV4__':('34.2.142.71','public_ipv4'),'__R81_LOCAL_IPV4__':('10.148.0.3','local_ipv4'),'__R81_WAN_GATEWAY__':('10.148.0.1','wan_gateway')}
UNKNOWN_MARKER=re.compile(r'__R81_[A-Z0-9_]+__')
REGEN={'opt/genius-auto-vpn-r8/guard.nft','opt/genius-auto-vpn-r41/gate.sha256','opt/genius-auto-vpn-r55/gate.sha256'}

def need(ok,code):
    if not ok:raise RuntimeError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def emit(k,v):print(k+'='+json.dumps(v,sort_keys=True,separators=(',',':')),flush=True)

def template_render(old,template,target):
    """Apply only a known host marker, with an exact rendered-old preimage.
    No interpretation of arbitrary archived systemd environment or scripts.
    """
    try:s=template.decode('utf-8')
    except UnicodeDecodeError:return None
    markers=set(UNKNOWN_MARKER.findall(s))
    if not markers or not markers<=set(HOST_KEYS):return None
    prev=UNKNOWN_MARKER.sub(lambda m:HOST_KEYS[m.group()][0],s).encode()
    if prev!=old:return None
    return UNKNOWN_MARKER.sub(lambda m:target[HOST_KEYS[m.group()][1]],s).encode()

def build_assets(assets,source_raw,templates,target):
    new,report=a33.overlay(assets,source_raw,public=target['public_ipv4'],local=target['local_ipv4'],gateway=target['wan_gateway'],wan=target['wan'],collector=target['collector_url'])
    remaining=[];adapted=[]
    # Never restore a live host firewall or old gate attestation as authoritative.
    for n in sorted(REGEN & set(new)):new.pop(n)
    for n in report['unreviewed_asset_markers']:
        if n in REGEN:continue
        b=templates.get(n)
        rendered=template_render(assets[n],b,target) if b is not None else None
        if rendered is None:remaining.append(n);continue
        if n.endswith('.py'):compile(rendered,n,'exec')
        new[n]=rendered;adapted.append(n)
    report['template_adapted_assets']=adapted
    report['unreviewed_asset_markers']=remaining
    report['withheld_generated_assets']=sorted(REGEN & set(assets))
    report['asset_files_after_withholding']=len(new)
    return new,report

def unit_inventory(assets,metadata):
    """Conservative inventory, not a complete systemd parser or enable plan."""
    units={n:b for n,b in assets.items() if n.startswith('etc/systemd/system/')}
    missing=set(); exec_units=0; namespace_units=0; dynamic_refs=0; unit_names=set()
    for n,b in units.items():
        text=b.decode('utf-8');name=n.split('/')[-1]
        if name.endswith(('.service','.timer','.socket','.path','.target')):unit_names.add(name)
        # Only inspect Exec directives; do not print command lines or environment values.
        exec_lines=re.findall(r'(?m)^\s*Exec(?:Start(?:Pre|Post)?|Stop(?:Post)?|Reload|Condition)\s*=([^\n]*(?:\\\n[^\n]*)*)',text)
        if exec_lines:exec_units+=1
        if re.search(r'(?m)^\s*(?:NetworkNamespacePath|PrivateNetwork|JoinsNamespaceOf)\s*=',text):namespace_units+=1
        for cmd in exec_lines:
            if '%' in cmd or '$' in cmd:dynamic_refs+=1
            for p in OPTREF.findall(cmd):
                q=p.lstrip('/').rstrip('/')
                if q not in assets and not any(k.startswith(q+'/') for k in assets):missing.add(q)
    links=metadata['links'];excluded=metadata['excluded'];link_units=0;other_links=0
    for n in links:
        if n.startswith('etc/systemd/system/') and n.rsplit('/',1)[-1] in unit_names:link_units+=1
        else:other_links+=1
    # Only scoped relative paths are emitted; no archived config values or raw link targets.
    return {'unit_files':len(units),'unit_exec_files':exec_units,'unit_namespace_directives':namespace_units,'dynamic_exec_lines':dynamic_refs,'missing_opt_exec_refs':sorted(missing),'known_unit_link_refs':link_units,'other_link_refs':other_links,'excluded_paths_count':len(excluded),'enable_authority':False,'namespace_and_external_executables_review_required':True}

def state_plan(base,supp,d):
    check=a32.compare_state(base,supp,d)
    need(not any(check[k] for k in ('stage_pending','pair_pending','group_pending')) and check['pair_phase']!='REVIEW' and check['group_phase']!='REVIEW','STATE_TRANSITION_REVIEW')
    # Current base snapshot wins for the overlapping r49-stage journal. All
    # other state is classified but cannot be activated without live proof.
    need(set(base)&set(supp)=={d+'r49-stage.json'},'STATE_OVERLAP_REVIEW')
    groups={'base_current':1,'router_ownership_reconcile':0,'authority_requalify':0,'manual_prefix_policy_review':0,'host_policy_requalify':0,'historical_observation_review':0}
    for n in supp:
        if n==d+'r49-stage.json':continue
        if n.startswith(a32.AUTH):group='authority_requalify'
        elif n==a32.FIXED[-1]:group='manual_prefix_policy_review'
        elif n.startswith(d):group='router_ownership_reconcile' if n.rsplit('/',1)[-1] in a32.REQUIRED else 'historical_observation_review'
        elif n in a32.OPTIONAL:group='host_policy_requalify'
        else:raise RuntimeError('SUPPLEMENT_CLASSIFICATION')
        groups[group]+=1
    need(sum(groups.values())==len(supp),'SUPPLEMENT_CLASSIFICATION_COUNT')
    return {'supplement_count':len(supp),'groups':groups,'stage_exact_bytes':check['stage_exact_bytes'],'restore_authority':False,'lease_replay':False,'authority_replay':False}

def get_templates():
    import render_payload as r
    root=HERE.parent/'payload'
    return {n:(root/n).read_bytes() for n in r.check_payload(root)}

def source_review():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    raw=Path('/root/GENIUS_R28_RUNTIME_SOURCE.zip').read_bytes();original=a33.source_files(raw)
    assets,meta=a31.capture(Path('/'),{n:sha(b) for n,b in original.items()})
    # Synthetic non-routed settings for offline rendering; no requests to these IPs.
    target={'public_ipv4':'93.184.216.34','local_ipv4':'10.50.0.2','wan_gateway':'10.50.0.1','wan':'g34review0','collector_url':'https://cdn.geniusapps.store/collector/history.json'}
    new,report=build_assets(assets,raw,get_templates(),target)
    emit('R34_SOURCE_ASSET_COUNTS',{'files':len(assets),'units':sum(n.startswith('etc/systemd/') for n in assets),'source_pins':len(original)})
    emit('R34_RENDER_REVIEW',report)
    emit('R34_UNIT_REVIEW',unit_inventory(new,meta))
    print('RESULT=R34_SOURCE_INVENTORY_COMPLETE; NOT_INSTALLER; NO_ROUTER_WRITE; NO_RESTART',flush=True)


def target_plan(g):
    from r32_migration_plan import REPO,REPO_ID,COMMIT,SUP_SHA,source_check,fetch_assets,asset_check,open_supplement,compare_state,obj
    import owner_recovery as a
    import handoff_crypto as h
    import recovery_handoff as transport
    import portable_recovery as portable
    import install_gate
    import restore_state
    repo=a.json_obj(g.api('repos/'+REPO));need(repo.get('private') is True and repo.get('id')==REPO_ID and repo.get('full_name')==REPO,'PRIVATE_RUNTIME_REPO')
    raw=g.api('repos/'+REPO+'/contents/runtime/GENIUS_R28_RUNTIME_SOURCE.zip?ref='+COMMIT,raw=True)
    print('SOURCE_HASH_COMPILE='+str(source_check(raw))+'/158 PASS',flush=True)
    source_raw=raw
    asset_blob=fetch_assets(g)
    print('ASSET_CIPHERTEXT_READBACK=PASS',flush=True)
    blob=g.api('repos/'+REPO+'/contents/recovery-supplement/'+SUP_SHA+'.json?ref='+COMMIT,raw=True)
    need(sha(blob)==SUP_SHA,'REMOTE_SUPPLEMENT_HASH')
    # Same owner-authenticated handoff as the pinned installer. No restore writes.
    target=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    request=h.request(target.public_key(),purpose=h.INSTALL);digest=sha(h.pack(request));head=g.head(a.ESCROW)
    need(head==a.ESCROW_COMMIT,'ESCROW_WORKFLOW_COMMIT_REVIEW')
    g.api('repos/'+a.ESCROW+'/actions/workflows/'+a.WORKFLOW+'/dispatches',method='POST',body={'ref':'main','inputs':{'target_request':h.b64(h.pack(request)),'request_sha256':digest}})
    print('OWNER_AUTHORIZED_HANDOFF=REQUESTED',flush=True);run_id=None
    while time.time()<request['expires']-30:
        data=a.json_obj(g.api('repos/'+a.ESCROW+'/actions/workflows/'+a.WORKFLOW+'/runs?event=workflow_dispatch&branch=main&per_page=30'))
        runs=[r for r in data['workflow_runs'] if a.matching_run(r,digest,head)]
        need(len(runs)<=1,'DUPLICATE_HANDOFF_RUN')
        if runs and runs[0].get('status')=='completed':
            need(runs[0].get('conclusion')=='success','OWNER_HANDOFF_FAILED');run_id=runs[0]['id'];break
        time.sleep(8)
    need(run_id is not None,'OWNER_HANDOFF_TIMEOUT')
    key,config=h.open_bundle(request,a.extract_envelope(g.run('run','view',str(run_id),'--repo',a.ESCROW,'--log',timeout=90),digest),target,purpose=h.INSTALL)
    install_gate.confirm_identity(config)
    report=asset_check(asset_blob,key,source_raw)
    print('ASSET_DECRYPT_AND_SOURCE_PINS=PASS')
    print('ASSET_REPORT='+json.dumps(report,sort_keys=True))
    commit=g.head(a.DATA);raw=g.file(a.DATA,commit,'snapshot.json');meta=g.file(a.DATA,commit,'snapshot-manifest.json')
    counts,stamp,age=transport.verify_snapshot(raw,meta,key);base,actual=portable.decode(raw,key);need(actual==counts,'RESTORE_COUNTS')
    supp,d,captured=open_supplement(blob,key);need(len(supp)==19,'SUPPLEMENT_COUNT')
    result=compare_state(base,supp,d)
    v7,v6=restore_state.credential_check(base)
    binding=d.rstrip('/').rsplit('/',1)[1];stage=obj(supp[d+'r49-stage.json'])
    need(v7.get(binding)==(stage['ip'],stage['generation']),'VAULT_STAGE_IDENTITY')
    print('MAIN_BACKUP_DECRYPT=PASS');print('MAIN_BACKUP_AGE_SECONDS='+str(age));print('SUPPLEMENT_DECRYPT=19/19 PASS');print('SUPPLEMENT_CAPTURE_AGE_SECONDS='+str(int(time.time())-captured));print('STATE_COMPATIBILITY='+json.dumps(result,sort_keys=True))
    print('VAULT_IDENTITY_CHECK=PASS')
    need(age<=3600 and not any(result[n] for n in ('stage_pending','pair_pending','group_pending')) and result['pair_phase']!='REVIEW' and result['group_phase']!='REVIEW','STATE_FRESHNESS_OR_TRANSITION_REVIEW')
    # Same recovery key and authenticated assets; do not reopen owner handoff.
    import fresh_install as f
    import render_payload as render
    import private_config as private
    assets,metadata=a31.open_archive(asset_blob,key,a32.ASSET_SHA)
    target=f.probe(private.validate(config),plan_only=True)
    target['owner']='restore_plan'
    new,report=build_assets(assets,source_raw,get_templates(),target)
    base_manifest=render.check_payload(HERE.parent/'payload')
    # Include every archived application/unit path in target collision checks.
    f.check_clean(target,{**base_manifest,**{n:sha(b) for n,b in assets.items()}})
    emit('R34_RENDER_REVIEW',report)
    emit('R34_UNIT_REVIEW',unit_inventory(new,metadata))
    emit('R34_STATE_PLAN',state_plan(base,supp,d))
    # Validate the base snapshot against the trusted baseline registry adapter.
    validator=f.validate_registry_at(HERE.parent/'payload')
    result=restore_state.plan(base,validator);need(result['counts']==counts,'RESTORE_COUNTS')
    result.pop('entries');emit('R34_BASE_RESTORE_PLAN',result)
    print('RESULT=R34_TARGET_PLAN_COMPLETE; NO_INSTALL; PRODUCTION_READY=NO',flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--source-review',action='store_true');mode.add_argument('--target-plan',action='store_true');args=p.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    if args.source_review:source_review();return
    need(os.geteuid()==0 and sys.stdin.isatty() and sys.stderr.isatty(),'ROOT_INTERACTIVE_REQUIRED')
    need(Path('/proc/swaps').read_text().strip().count('\n')==0,'ACTIVE_SWAP_REVIEW')
    import owner_recovery as owner
    with owner.session() as g:target_plan(g)
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
