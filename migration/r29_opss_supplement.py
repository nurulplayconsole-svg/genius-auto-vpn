#!/usr/bin/env python3
"""Capture bounded OPSS OFF-state recovery supplement; no restore or router I/O."""
import base64, contextlib, fcntl, hashlib, importlib.util, io, json, os, re, stat, time, zipfile
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FP='db047c0e9a8f597ddae5489160d8d4b3c32f8b3f1db695ccf088fb0f9145a52e'
PUB='opt/genius-r81-github-backup/recovery-public.pem'
HELPER_SHA='3c00193a73dda89af25b0558c6bd2b6da5d014575396590f96bf858840305bad'
FLEET='var/lib/genius-auto-vpn-r18/r55-fleet'
AUTH='etc/genius-r81-emergency178/'
REQUIRED=('r49-stage.json','r81-warp-router-pilot.json','r81-opss-pair.json','r81-opss-group-v163.json')
EXTRA=('r81-opss-pair-recovery-attempt.json','r81-opss-extra-attempt.json','r81-opss-growth-observation174.json','r81-opss-growth-confirmed174.json','r81-opss-group-growth-attempt.json','r81-opss-drift172.json')
FIXED=tuple(AUTH+n for n in ('seed.json','seed-evidence.json','qualified.json','qa-seed.json','qa-qualified.json'))+('var/lib/genius-r79-sources/config/manual-prefixes.json',)
OPTIONAL=(AUTH+'qa-current-evidence.json','etc/genius-r81/port-policy-enabled','etc/genius-r81-v7-domain-migration.json')
ABSENT=('var/lib/genius-auto-vpn-r5-admin/opss-emergency178.sqlite3','var/lib/genius-auto-vpn-r5-admin/warp81-policy.sqlite3','var/lib/genius-auto-vpn-r18/port-policy.json')
LOCKS=('run/lock/genius-r81-emergency178-r14.lock','run/lock/genius-r81-emergency178-qa.lock')
AAD=b'GENIUS-R29-OPSS-SUPPLEMENT-1'
MAX=2*1024*1024

def need(ok,code):
    if not ok: raise RuntimeError(code)
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(',',':')).encode()
def path(root,n):
    p=root/n
    need(p.resolve()==p,'PATH_SYMLINK')
    return p
def read(root,n):
    p=path(root,n)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and not s.st_mode&0o022 and s.st_nlink==1 and s.st_size<=MAX,'FILE_SHAPE')
        b=f.read(MAX+1)
        t=os.fstat(f.fileno()); q=p.stat()
        sig=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(len(b)==s.st_size and sig(s)==sig(t)==sig(q),'FILE_CHANGED')
        return b,stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid

def lock(root,n,stack):
    fd=os.open(path(root,n),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    stack.callback(os.close,fd)
    s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and not s.st_mode&0o077,'LOCK_SHAPE')
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)

def discover(root):
    fleet=path(root,FLEET)
    dirs=[]
    for p in fleet.glob('*/r81-warp-router-pilot.json'):
        need(re.fullmatch('[a-f0-9]{64}',p.parent.name) is not None,'FLEET_BINDING')
        dirs.append(p.parent.relative_to(root).as_posix())
    need(len(dirs)==1,'PILOT_COUNT')
    d=dirs[0]
    need(not any(os.path.lexists(path(root,n)) for n in ABSENT+(d+'/r81-opss-emergency-v178.json',)),'OFF_BASELINE_CHANGED')
    req=FIXED+tuple(d+'/'+n for n in REQUIRED)
    opt=OPTIONAL+tuple(d+'/'+n for n in EXTRA)
    return d,tuple(sorted(req+tuple(n for n in opt if path(root,n).is_file())))

def capture(root):
    d,_=discover(root)
    with contextlib.ExitStack() as st:
        for n in sorted(LOCKS+(d+'/r49-stage.lock',)):lock(root,n,st)
        d2,names=discover(root);need(d2==d,'BINDING_CHANGED')
        items={n:read(root,n) for n in names}
        for n,(b,mode,uid,gid) in items.items():
            if n.endswith('.json'):need(isinstance(json.loads(b),dict),'JSON_SHAPE')
        need(discover(root)==(d,names) and all(read(root,n)==v for n,v in items.items()),'CAPTURE_DRIFT')
        # Only immutable source state snapshot. No replay of time-bound authority is authorized.
        return items

def pack(items):
    out=io.BytesIO()
    manifest={'schema':1,'captured_at':int(time.time()),'scope':'R22_OPSS_OFF_SUPPLEMENT_NOT_RESTORE_AUTHORITY','files':{n:{'sha256':sha(v[0]),'mode':v[1],'source_uid':v[2],'source_gid':v[3]} for n,v in items.items()},'absent':list(ABSENT)}
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        for n,v in items.items():z.writestr(n,v[0])
        z.writestr('manifest.json',canon(manifest))
    return out.getvalue()
def seal(raw,key):
    k=os.urandom(32); nonce=os.urandom(12)
    enc=AESGCM(k).encrypt(nonce,raw,AAD)
    need(AESGCM(k).decrypt(nonce,enc,AAD)==raw,'ENCRYPT_READBACK')
    wrapped=key.encrypt(k,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=AAD))
    b64=lambda b:base64.b64encode(b).decode('ascii')
    return canon({'schema':1,'type':AAD.decode(),'fingerprint':sha(key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)),'key':b64(wrapped),'nonce':b64(nonce),'ciphertext':b64(enc)})
def publish(blob,helper):
    branch=helper.private_repo(False)
    name='recovery-supplement/'+sha(blob)+'.json'
    endpoint='repos/'+helper.REPO+'/contents/'+name
    from urllib.parse import quote
    read_endpoint=endpoint+'?ref='+quote(branch,safe='')
    need(len(blob)<=900000,'CIPHERTEXT_SIZE_LIMIT')
    if helper.gh(read_endpoint,allow404=True) is None:
        helper.gh(endpoint,'PUT',{'message':'Archive encrypted OPSS migration supplement','branch':branch,'content':base64.b64encode(blob).decode()})
    got=helper.gh(read_endpoint)
    need(base64.b64decode(got['content'])==blob,'REMOTE_READBACK')
    print('PRIVATE_ENCRYPTED_SUPPLEMENT_READBACK=PASS')
    print('CIPHERTEXT_SHA256='+sha(blob))
def main():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    root=Path('/')
    helper_path=Path('/root/r28_migration_source.py')
    need(helper_path.resolve()==helper_path and sha(helper_path.read_bytes())==HELPER_SHA,'MIRROR_HELPER_HASH')
    spec=importlib.util.spec_from_file_location('r28mirror',helper_path);helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
    helper.verify(read(root,'root/GENIUS_R28_RUNTIME_SOURCE.zip')[0],live=True)
    key=serialization.load_pem_public_key(read(root,PUB)[0]);need(isinstance(key,rsa.RSAPublicKey) and key.key_size==3072 and sha(key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))==FP,'RECOVERY_KEY_FINGERPRINT')
    for attempt in range(30):
        try:items=capture(root);break
        except BlockingIOError:
            if attempt==29:raise RuntimeError('CAPTURE_LOCK_BUSY')
            time.sleep(2)
    print('SUPPLEMENT_FILES='+str(len(items)))
    blob=seal(pack(items),key)
    publish(blob,helper)
    print('RESULT=R29_OPSS_SUPPLEMENT_ARCHIVED; RESTORE_NOT_QUALIFIED')
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
