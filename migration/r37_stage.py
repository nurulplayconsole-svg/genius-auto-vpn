#!/usr/bin/env python3
"""Authenticated R36 migration: materialize and read back a disposable target tree.
No live installation, unit enable, firewall apply or RouterOS operation.
"""
import argparse, hashlib, json, os, re, resource, secrets, stat, subprocess, sys, tempfile
from pathlib import Path, PurePosixPath
import r36_prepare as r36
import r34_target_plan as prior
import r32_migration_plan as a32
from cryptography.hazmat.primitives.asymmetric import rsa

BACKEND='etc/systemd/system/genius-auto-vpn-r5-backend.service'
HTTPS='etc/systemd/system/genius-auto-vpn-r5-https.service'
TOKEN='etc/genius-auto-vpn-r5-admin/proxy-token'
ADMIN='opt/genius-auto-vpn-r5-admin/admin_panel.py'
PUB='opt/genius-r81-github-backup/recovery-public.pem'
BASES=tuple('opt/genius-auto-vpn-'+n+'/' for n in ('r41','r55'))
BASELINE=b'''add table inet genius_auto_vpn_r8
add chain inet genius_auto_vpn_r8 input { type filter hook input priority -10; policy accept; }
add rule inet genius_auto_vpn_r8 input iifname "g-auto-v7" ct state established,related return
add rule inet genius_auto_vpn_r8 input iifname "g-auto-v7" drop
add chain inet genius_auto_vpn_r8 forward { type filter hook forward priority -10; policy accept; }
add rule inet genius_auto_vpn_r8 forward iifname "g-auto-v7" drop
add rule inet genius_auto_vpn_r8 forward oifname "g-auto-v7" drop
'''

def need(ok,code):
    if not ok:raise RuntimeError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def git_blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()

def safe_name(n):
    p=PurePosixPath(n)
    need(n and p.parts and not p.is_absolute() and str(p)==n and all(x not in ('','.','..') for x in p.parts),'STAGE_PATH')
    return p

def put(root,n,b,mode=0o600):
    safe_name(n);need(isinstance(b,bytes),'STAGE_BYTES')
    p=root/n;p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    need(p.resolve()==p and p.parent.is_relative_to(root),'STAGE_SYMLINK')
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode),'wb') as f:
        f.write(b);f.flush();os.fsync(f.fileno())
    need(p.read_bytes()==b and stat.S_IMODE(p.stat().st_mode)==mode,'STAGE_READBACK')

def backend_unit(new,templates,target):
    t=templates[BACKEND];need(git_blob(t)=='dfbe8f2cfc78ed00cd707da2deae330af4afd7e1','BACKEND_TEMPLATE_PIN')
    admin=new[ADMIN].decode();public=target['public_ipv4']
    need("p.add_argument('--direct-host')" not in admin and "p.add_argument('--host')" in admin and "p.add_argument('--proxy-file')" in admin,'BACKEND_CLI_REVIEW')
    need("if host=='"+public+":18644' else (host,)" in admin,'BACKEND_HOST_BINDING')
    old='--host bgp.geniusapps.store --direct-host __R81_PUBLIC_IPV4__:18644'
    need(t.count(old.encode())==1,'BACKEND_TEMPLATE_ARGS')
    return t.replace(old.encode(),('--host '+public+':18644').encode())

def generated_assets(new,old,templates,target,public_pem):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key=serialization.load_pem_public_key(public_pem)
    need(isinstance(key,rsa.RSAPublicKey) and key.key_size==3072 and sha(key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))==r36.r32.FP,'RECOVERY_PUBLIC_KEY')
    out=dict(new)
    for prefix in BASES:
        n=prefix+'guard.original.nft'
        need(templates.get(n)==BASELINE,'GUARD_TEMPLATE_REVIEW')
        need(old.get(n)==BASELINE,'GUARD_ORIGINAL_DRIFT')
        out[n]=BASELINE
    need(BACKEND not in out and TOKEN not in out and PUB not in out,'GENERATED_COLLISION')
    out[BACKEND]=backend_unit(out,templates,target)
    b=out[HTTPS];orig=b'/opt/genius-auto-vpn-nginx/usr/sbin/nginx'
    need(b.count(orig)==2,'HTTPS_EXEC_PREIMAGE')
    out[HTTPS]=b.replace(orig,b'/usr/sbin/nginx')
    out[TOKEN]=(secrets.token_hex(32)+'\n').encode()
    out[PUB]=public_pem
    return out

# Pinned and previously compiled gate modules expose pure generators. Never run nft.
GATE_CODE='import sys,hashlib,json;sys.path.insert(0,sys.argv[1]);import gate,gate_attest;assert gate.BASE.encode()==open(sys.argv[1]+"/guard.original.nft","rb").read();print(json.dumps([gate.texts(sys.argv[2])[1],hashlib.sha256(gate_attest.normalize(gate_attest.canonical_table()).encode()).hexdigest()]))'

def guards(root,wan):
    need(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',wan) is not None,'WAN')
    result=[]
    for prefix in BASES:
        p=root/prefix
        r=subprocess.run([sys.executable,'-I','-B','-c',GATE_CODE,str(p),wan],cwd=root,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},capture_output=True,timeout=10,check=True)
        b,h=json.loads(r.stdout);need(isinstance(b,str) and re.fullmatch('[a-f0-9]{64}',h) is not None,'GATE_GENERATOR_OUTPUT')
        result.append((b,h))
    need(result[0]==result[1],'GATE_GENERATOR_DIVERGENCE')
    b,h=result[0];need('iifname "g-auto-v7" drop' in b and 'oifname "g-auto-v7" drop' in b and '@r36_armed' in b,'GATE_CLOSED_SHAPE')
    return {'opt/genius-auto-vpn-r8/guard.nft':b.encode(),**{p+'gate.sha256':(h+'\n').encode() for p in BASES}}

def materialize(root,assets,base,entries,supp,target):
    """Only a newly created private directory, never the live root.
    Entries come from pinned restore_state.plan after credentials and DB checks.
    Supplement is quarantined, not a source of activation authority.
    """
    need(root.is_absolute() and root.resolve()==root and root!=Path('/') and root.is_dir() and not list(root.iterdir()) and stat.S_IMODE(root.stat().st_mode)==0o700,'STAGE_ROOT')
    runtime=root/'runtime';runtime.mkdir(mode=0o700)
    archive=root/'quarantine';archive.mkdir(mode=0o700)
    # Restrict asset paths even though upstream archive verifier already validated them.
    for n,b in assets.items():
        need(n.startswith(('opt/genius-','etc/systemd/system/')) or n==TOKEN,'ASSET_SCOPE')
        if n.endswith('.py'):compile(b,n,'exec')
        put(runtime,n,b)
    generated=guards(runtime,target['wan'])
    need(not set(generated)&set(assets),'GUARD_COLLISION')
    for n,b in generated.items():put(runtime,n,b)
    # Preserve the new base backup; never restore old admin/session DB.
    import recovery_snapshot as snap
    need(set(entries)==set(base)-{snap.D} and not set(entries)&(set(assets)|set(generated)),'BASE_ENTRY_SCOPE')
    for n,e in entries.items():
        need(snap.permitted(n) and e['sha256']==sha(base[n]) and e['bytes']==len(base[n]) and e['mode']==0o600 and e['owner'] in ('root','service'),'BASE_ENTRY_DIGEST')
        put(runtime,n,base[n])
    for n,b in supp.items():put(archive,n,b)
    # Independently read back complete trees; no unit links or old authority in live namespace.
    expected={**assets,**generated,**{n:base[n] for n in entries}}
    for tree,rows in ((runtime,expected),(archive,supp)):
        actual={p.relative_to(tree).as_posix() for p in tree.rglob('*') if p.is_file() or p.is_symlink()}
        need(actual==set(rows) and all(not (tree/n).is_symlink() and (tree/n).read_bytes()==b for n,b in rows.items()),'STAGE_TREE_READBACK')
    return {'runtime_assets':len(assets)+len(generated),'base_state_files':len(entries),'quarantined_supplement':len(supp),'generated_guard_files':len(generated),'unit_files':sum(n.startswith('etc/systemd/') for n in assets),'base_state_readback':True,'old_admin_restored':False,'unit_enable':False,'router_write':False,'production_ready':False}

def stage_callback(assets,metadata,source_raw,review_raw,base,supp,d,target,templates,public_pem,counts):
    import fresh_install as f
    import restore_state
    new,report=r36.overlay(assets,source_raw,review_raw,target)
    need(not report['remaining_marker_review'],'REMAINING_HOST_MARKERS')
    state=r36.state_plan(base,supp,d)
    new=generated_assets(new,assets,templates,target,public_pem)
    # Validate registry with the same rendered source, not old public source adapter.
    need(subprocess.check_output(['findmnt','-n','-o','FSTYPE','--target','/run'],text=True,timeout=5).strip()=='tmpfs','TMPFS_REQUIRED')
    need(len(Path('/proc/swaps').read_text().splitlines())==1,'ACTIVE_SWAP_REVIEW')
    with tempfile.TemporaryDirectory(prefix='genius-r37-',dir='/run') as tmp:
        root=Path(tmp);probe=root/'registry-probe';probe.mkdir(mode=0o700)
        n='opt/genius-r79-sources/source_config.py';put(probe,n,new[n])
        # Exact validator requires its adjacent manual-prefix module.
        n='opt/genius-r79-sources/manual_prefix81.py';put(probe,n,new[n])
        validator=f.validate_registry_at(probe);plan=restore_state.plan(base,validator)
        need(plan['counts']==counts,'RESTORE_COUNTS')
        work=root/'stage';work.mkdir(mode=0o700)
        r=materialize(work,new,base,plan['entries'],supp,target)
        prior.emit('R37_STAGE_READBACK',r);prior.emit('R37_STATE_CLASSIFICATION',state)
        prior.emit('R37_UNIT_REVIEW',prior.unit_inventory(new,metadata))
    print('RESULT=R37_TARGET_STAGE_REHEARSAL_COMPLETE; NO_INSTALL; PRODUCTION_READY=NO',flush=True)

def target_stage(g,review_raw):
    from r32_migration_plan import REPO,REPO_ID,COMMIT,SUP_SHA,source_check,fetch_assets,asset_check,open_supplement,compare_state,obj
    import owner_recovery as a
    import time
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
    assets,metadata=prior.a31.open_archive(asset_blob,key,a32.ASSET_SHA)
    target=f.probe(private.validate(config),plan_only=True)
    target['owner']='restore_plan'
    from cryptography.hazmat.primitives import serialization
    base_manifest=render.check_payload(prior.HERE.parent/'payload')
    f.check_clean(target,{**base_manifest,**{n:sha(b) for n,b in assets.items()}})
    public_pem=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    stage_callback(assets,metadata,source_raw,review_raw,base,supp,d,target,prior.get_templates(),public_pem,counts)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--target-rehearsal',action='store_true',required=True);parser.parse_args()
    need(os.geteuid()==0 and sys.stdin.isatty() and sys.stderr.isatty(),'ROOT_INTERACTIVE_REQUIRED')
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));need(len(Path('/proc/swaps').read_text().splitlines())==1,'ACTIVE_SWAP_REVIEW')
    import owner_recovery as owner
    with owner.session() as g:
        raw=r36.fetch_review(g);reviewed,_=r36.review(raw);r36.install_current_readers(reviewed,owner)
        target_stage(g,raw)
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
