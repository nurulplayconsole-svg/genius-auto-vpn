#!/usr/bin/env python3
"""Read-only independent recovery qualification for R22 + R29, not an installer."""
import base64, hashlib, io, json, os, re, resource, stat, sys, time, zipfile
from pathlib import PurePosixPath
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO='nurulplayconsole-svg/genius-auto-vpn-runtime-private'
REPO_ID=1488199991
COMMIT='a1a8cc7d8097c456fc8549bd2eae7e169c9439ef'
SOURCE_SHA='09e11e3db887b384ff7e77d72f708fe8d9d0670b4f958d78eb24ad52dcc4cfc3'
SUP_SHA='11b348e750f775fb5148685ac263df98e0147ace91cddc75a8c9460045f8ac17'
FP='db047c0e9a8f597ddae5489160d8d4b3c32f8b3f1db695ccf088fb0f9145a52e'
AAD=b'GENIUS-R29-OPSS-SUPPLEMENT-1'
FLEET='var/lib/genius-auto-vpn-r18/r55-fleet/'
AUTH='etc/genius-r81-emergency178/'
FIXED=tuple(AUTH+n for n in ('seed.json','seed-evidence.json','qualified.json','qa-seed.json','qa-qualified.json'))+('var/lib/genius-r79-sources/config/manual-prefixes.json',)
OPTIONAL=(AUTH+'qa-current-evidence.json','etc/genius-r81/port-policy-enabled','etc/genius-r81-v7-domain-migration.json')
REQUIRED=('r49-stage.json','r81-warp-router-pilot.json','r81-opss-pair.json','r81-opss-group-v163.json')
EXTRA=('r81-opss-pair-recovery-attempt.json','r81-opss-extra-attempt.json','r81-opss-growth-observation174.json','r81-opss-growth-confirmed174.json','r81-opss-group-growth-attempt.json','r81-opss-drift172.json')
ABSENT=('var/lib/genius-auto-vpn-r5-admin/opss-emergency178.sqlite3','var/lib/genius-auto-vpn-r5-admin/warp81-policy.sqlite3','var/lib/genius-auto-vpn-r18/port-policy.json')
ROOTS=('opt/genius-auto-vpn-r55/','opt/genius-fast77/','opt/genius-auto-vpn-r5-admin/','opt/genius-r81-ddos-status/')

def need(ok,code):
    if not ok: raise RuntimeError(code)
def sha(b): return hashlib.sha256(b).hexdigest()
def obj(b):
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,'DUPLICATE_JSON_KEY');d[k]=v
        return d
    d=json.loads(b,object_pairs_hook=unique);need(type(d) is dict,'JSON_SHAPE');return d

def zip_entries(raw,limit):
    need(len(raw)<=limit,'ZIP_LIMIT')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        need(len(infos)<=160 and len(names)==len(set(names)),'ZIP_DUPLICATE')
        need(sum(i.file_size for i in infos)<=16*1024*1024,'ZIP_RAW_LIMIT')
        for i in infos:
            p=PurePosixPath(i.filename)
            need(not p.is_absolute() and str(p)==i.filename and '..' not in p.parts and not i.is_dir() and not stat.S_ISLNK(i.external_attr>>16) and i.file_size<=4*1024*1024,'ZIP_PATH')
        return {i.filename:z.read(i) for i in infos}

def source_check(raw,expected=SOURCE_SHA):
    need(sha(raw)==expected,'SOURCE_ARCHIVE_HASH')
    entries=zip_entries(raw,2*1024*1024);manifest=entries.pop('SHA256SUMS');seen=set()
    for line in manifest.decode().splitlines():
        digest,n=line.split('  ',1)
        need(n not in seen and n.startswith(ROOTS) and n.endswith('.py') and n in entries and sha(entries[n])==digest,'SOURCE_MANIFEST')
        compile(entries[n],n,'exec');seen.add(n)
    need(len(seen)==158 and seen==set(entries),'SOURCE_COUNT')
    return len(entries)

def open_supplement(blob,key,expected=SUP_SHA,fp=FP):
    need(0<len(blob)<=900000 and sha(blob)==expected,'SUPPLEMENT_HASH')
    need(isinstance(key,rsa.RSAPrivateKey) and key.key_size==3072,'KEY_SHAPE')
    need(sha(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))==fp,'KEY_FINGERPRINT')
    e=obj(blob);need(set(e)=={'schema','type','fingerprint','key','nonce','ciphertext'} and type(e['schema']) is int and e['schema']==1 and e['type']==AAD.decode() and e['fingerprint']==fp,'ENVELOPE_SHAPE')
    dec=lambda v:base64.b64decode(v,validate=True)
    wrapped,nonce,cipher=(dec(e[n]) for n in ('key','nonce','ciphertext'))
    need(len(wrapped)==384 and len(nonce)==12 and len(cipher)>16,'ENVELOPE_LENGTH')
    k=key.decrypt(wrapped,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=AAD));need(len(k)==32,'DATA_KEY')
    entries=zip_entries(AESGCM(k).decrypt(nonce,cipher,AAD),900000)
    m=obj(entries.pop('manifest.json'))
    need(set(m)=={'schema','captured_at','scope','files','absent'} and type(m['schema']) is int and m['schema']==1 and m['scope']=='R22_OPSS_OFF_SUPPLEMENT_NOT_RESTORE_AUTHORITY' and m['absent']==list(ABSENT),'SUPPLEMENT_MANIFEST')
    need(type(m['captured_at']) is int and 0<m['captured_at']<=time.time()+300,'CAPTURE_TIME')
    need(type(m['files']) is dict and set(m['files'])==set(entries),'MANIFEST_SCOPE')
    pilots=[n for n in entries if re.fullmatch(re.escape(FLEET)+r'[a-f0-9]{64}/r81-warp-router-pilot\.json',n)]
    need(len(pilots)==1,'PILOT_COUNT');d=pilots[0].rsplit('/',1)[0]+'/'
    req=set(FIXED)|{d+n for n in REQUIRED};allowed=req|set(OPTIONAL)|{d+n for n in EXTRA}
    need(req<=set(entries)<=allowed,'SUPPLEMENT_PATH_SCOPE')
    for n,b in entries.items():
        row=m['files'][n];need(type(row) is dict and set(row)=={'sha256','mode','source_uid','source_gid'} and sha(b)==row['sha256'],'MANIFEST_DIGEST')
        need(all(type(row[x]) is int and row[x]>=0 for x in ('mode','source_uid','source_gid')) and row['mode']<=0o777 and not row['mode']&0o022 and len(b)<=2*1024*1024,'MANIFEST_MODE')
        if n.endswith('.json'):obj(b)
    return entries,d,m['captured_at']

def compare_state(base,supp,d):
    stage=d+'r49-stage.json';need(stage in base,'BASE_STAGE_MISSING')
    b,s=obj(base[stage]),obj(supp[stage]);binding=d.rstrip('/').rsplit('/',1)[1]
    need(all(b.get(n)==s.get(n) and s.get(n) is not None for n in ('binding','generation','ip')) and s['binding']==binding,'STAGE_IDENTITY')
    pair=obj(supp[d+'r81-opss-pair.json']);group=obj(supp[d+'r81-opss-group-v163.json'])
    need(pair.get('binding')==group.get('binding')==binding and pair.get('nonce')==group.get('nonce') and pair.get('nonce') is not None and pair.get('digest')==group.get('digest') and pair.get('digest') is not None,'PAIR_GROUP_IDENTITY')
    return {'stage_exact_bytes':base[stage]==supp[stage],'stage_pending':b.get('pending') is not None or s.get('pending') is not None,'pair_pending':pair.get('pending') is not None,'group_pending':group.get('pending') is not None,'pair_phase':pair.get('phase') if pair.get('phase') in ('ACTIVE','READY','RESTORED') else 'REVIEW','group_phase':group.get('phase') if group.get('phase') in ('ACTIVE','READY','RESTORED') else 'REVIEW'}

def run(g):
    import owner_recovery as a
    import handoff_crypto as h
    import recovery_handoff as transport
    import portable_recovery as portable
    import install_gate
    import restore_state
    repo=a.json_obj(g.api('repos/'+REPO));need(repo.get('private') is True and repo.get('id')==REPO_ID and repo.get('full_name')==REPO,'PRIVATE_RUNTIME_REPO')
    raw=g.api('repos/'+REPO+'/contents/runtime/GENIUS_R28_RUNTIME_SOURCE.zip?ref='+COMMIT,raw=True)
    print('SOURCE_HASH_COMPILE='+str(source_check(raw))+'/158 PASS',flush=True)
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
    print('RESULT=R30_BACKUP_CRYPTO_AND_IDENTITY_PASS; PRODUCTION_INSTALLER_READY=NO')

def main():
    need(os.geteuid()==0 and sys.stdin.isatty() and sys.stderr.isatty(),'ROOT_INTERACTIVE_REQUIRED')
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));need(open('/proc/swaps').read().strip().count('\n')==0,'ACTIVE_SWAP_REVIEW')
    import owner_recovery as a
    with a.session() as g:run(g)
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
