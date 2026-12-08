#!/usr/bin/env python3
"""Archive current routing deployment assets, not executable target configuration.
Only encrypted asset bytes leave the source; no restart, API, or restore.
"""
import base64, hashlib, importlib.util, io, json, os, re, stat, time, zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import quote
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOTS=tuple('opt/'+n for n in ('genius-auto-vpn-r8','genius-auto-vpn-r41','genius-auto-vpn-r46','genius-auto-vpn-r5-admin','genius-auto-vpn-r55','genius-fast77','genius-l2tp-r70','genius-r73-telemetry','genius-r79-sources','genius-r81-ddos-status','genius-r81-ddos-discovery','genius-r81-opss-catalog','genius-r81-recovery','genius-r81-github-backup'))
REQUIRED=ROOTS[:10]
UNIT=re.compile(r'(?:genius-auto-vpn-r(?:8|15|18|41|46|5|55)(?:-|(?=\.))|genius-r(?:41|70|71|73|79|81|8125)-|genius-opss-)[A-Za-z0-9_.@-]*\.(?:service|timer|socket|path|target)\Z')
# These are assets, not runtime state, databases, private keys, or recovery login material.
EXT={'.py','.sh','.js','.css','.html','.svg','.json','.nft','.conf','.ini','.txt','.sha256','.service','.timer','.socket','.path','.target','.md'}
SPECIAL={'failover-enabled','port-policy-enabled'}
SECRET=re.compile(r'(?:^|[-_.])(?:secret|secrets|password|passwd|token|private|credential|credentials|id_ed25519|key|keys|vault)(?:$|[-_.])',re.I)
SKIPDIR={'__pycache__','.git','.venv','venv','node_modules','backup','backups','logs','cache','tmp','state','data'}
HOST_MARKERS=re.compile(rb'(?<![0-9])(?:34\.2\.142\.71|10\.148\.0\.3)(?![0-9])|(?<![A-Za-z0-9_])ens4(?![A-Za-z0-9_])')
HELPER_SHA='3c00193a73dda89af25b0558c6bd2b6da5d014575396590f96bf858840305bad'
FP='db047c0e9a8f597ddae5489160d8d4b3c32f8b3f1db695ccf088fb0f9145a52e'
REPO_ID=1488199991
AAD=b'GENIUS-R31-DEPLOYMENT-ASSETS-1'
MAX_FILE=4*1024*1024; MAX_TOTAL=24*1024*1024; MAX_FILES=1500; CHUNK=450000

def need(ok,code):
    if not ok: raise RuntimeError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(o):return json.dumps(o,sort_keys=True,separators=(',',':')).encode()
def sig(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid,s.st_gid)
def safe(root,n):
    p=PurePosixPath(n);need(not p.is_absolute() and str(p)==n and '..' not in p.parts,'PATH_SCOPE')
    q=root/n;need(q.resolve()==q,'PATH_SYMLINK');return q

def read(root,n):
    p=safe(root,n)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not s.st_mode&0o022 and s.st_size<=MAX_FILE,'FILE_SHAPE')
        b=f.read(MAX_FILE+1);need(len(b)==s.st_size and sig(s)==sig(os.fstat(f.fileno()))==sig(p.stat()),'FILE_DRIFT')
    return b,{'uid':s.st_uid,'gid':s.st_gid,'mode':stat.S_IMODE(s.st_mode),'bytes':len(b),'sha256':sha(b),'host_bound_hint':bool(HOST_MARKERS.search(b))}

def discover(root):
    found=set(); excluded=set(); links={}
    def add(p,kind):
        n=p.relative_to(root).as_posix()
        if p.is_symlink():
            # Record only link metadata; never follow or restore it.
            links[n]=os.readlink(p);return
        if not p.is_file():return
        if kind=='asset' and (SECRET.search(p.name) or (p.suffix not in EXT and p.name not in SPECIAL)):
            excluded.add(n);return
        found.add(n)
    for n in ROOTS:
        d=safe(root,n)
        if not d.exists():
            need(n not in REQUIRED,'REQUIRED_ASSET_ROOT_ABSENT');continue
        need(d.is_dir(),'ASSET_ROOT_SHAPE')
        for parent,dirs,files in os.walk(d,followlinks=False):
            parent=Path(parent)
            for dn in list(dirs):
                p=parent/dn
                if dn in SKIPDIR or SECRET.search(dn) or p.is_symlink():
                    if p.is_symlink():links[p.relative_to(root).as_posix()]=os.readlink(p)
                    else:excluded.add(p.relative_to(root).as_posix()+'/')
                    dirs.remove(dn)
            for f in files:add(parent/f,'asset')
    d=safe(root,'etc/systemd/system');need(d.is_dir(),'UNIT_ROOT')
    for p in d.iterdir():
        if UNIT.fullmatch(p.name):add(p,'unit')
        elif p.name.endswith('.d') and UNIT.fullmatch(p.name[:-2]):
            if p.is_symlink():links[p.relative_to(root).as_posix()]=os.readlink(p);continue
            if p.is_dir():
                for f in p.iterdir():
                    if f.suffix=='.conf':add(f,'unit')
                    else:excluded.add(f.relative_to(root).as_posix())
        elif p.name.endswith(('.wants','.requires')) and p.is_dir() and not p.is_symlink():
            for f in p.iterdir():
                if UNIT.fullmatch(f.name) and f.is_symlink():links[f.relative_to(root).as_posix()]=os.readlink(f)
    need(0<len(found)<=MAX_FILES and len(excluded)+len(links)<=5000,'ASSET_COUNT')
    need('etc/systemd/system/genius-auto-vpn-r55.service' in found,'CONTROLLER_UNIT_ABSENT')
    return tuple(sorted(found)),tuple(sorted(excluded)),dict(sorted(links.items()))

def capture(root,source_manifest):
    names,excluded,links=discover(root); items={}; meta={}; total=0
    for n in names:
        b,m=read(root,n);total+=len(b);need(total<=MAX_TOTAL,'TOTAL_LIMIT')
        if n.endswith('.py'):compile(b,n,'exec')
        items[n]=b;meta[n]=m
    # Previously mirrored source must match exact bytes and be complete.
    for n,h in source_manifest.items():need(n in items and sha(items[n])==h,'PINNED_SOURCE_DRIFT')
    need(discover(root)==(names,excluded,links),'ASSET_SET_DRIFT')
    for n,b in items.items():need(read(root,n)==(b,meta[n]),'ASSET_CAPTURE_DRIFT')
    manifest={'schema':1,'scope':'DEPLOYMENT_ASSET_REFERENCE_ONLY','captured_at':int(time.time()),'files':meta,'excluded':excluded,'links':links,'source_pin_count':len(source_manifest)}
    return items,manifest

def pack(items,m):
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        for n,b in sorted(items.items()):z.writestr(n,b)
        z.writestr('manifest.json',canon(m))
    return out.getvalue()

def seal(raw,key):
    k=os.urandom(32);nonce=os.urandom(12);enc=AESGCM(k).encrypt(nonce,raw,AAD)
    need(AESGCM(k).decrypt(nonce,enc,AAD)==raw,'ENCRYPT_READBACK')
    wrapped=key.encrypt(k,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=AAD))
    # Single binary envelope; parts are individually hash-bound by the published index.
    return b'R31\x00'+wrapped+nonce+enc

def open_archive(blob,key,expected):
    need(0<len(blob)<=MAX_TOTAL+2*1024*1024 and sha(blob)==expected and blob[:4]==b'R31\x00','ARCHIVE_HASH_OR_SHAPE')
    need(isinstance(key,rsa.RSAPrivateKey) and key.key_size==3072,'KEY_SHAPE')
    k=key.decrypt(blob[4:388],padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=AAD))
    raw=AESGCM(k).decrypt(blob[388:400],blob[400:],AAD)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        info=z.infolist();names=[i.filename for i in info]
        need(len(names)==len(set(names)) and 1<len(names)<=MAX_FILES+1 and sum(i.file_size for i in info)<=MAX_TOTAL+2*1024*1024,'ARCHIVE_LIMIT')
        need(all(not i.is_dir() and not stat.S_ISLNK(i.external_attr>>16) for i in info),'ARCHIVE_TYPE')
        m=json.loads(z.read('manifest.json'));need(m.get('schema')==1 and m.get('scope')=='DEPLOYMENT_ASSET_REFERENCE_ONLY' and set(names)==set(m['files'])|{'manifest.json'},'MANIFEST_SCOPE')
        items={}
        for n,row in m['files'].items():
            p=PurePosixPath(n);need(not p.is_absolute() and str(p)==n and '..' not in p.parts,'ARCHIVE_PATH')
            is_asset=any(n.startswith(r+'/') for r in ROOTS)
            tail=n.removeprefix('etc/systemd/system/')
            is_unit=tail!=n and (UNIT.fullmatch(tail) or (len(tail.split('/'))==2 and tail.split('/')[0].endswith('.d') and UNIT.fullmatch(tail.split('/')[0][:-2]) and p.suffix=='.conf'))
            need(is_asset or is_unit,'ARCHIVE_PATH_SCOPE')
            need(not is_asset or (not SECRET.search(p.name) and (p.suffix in EXT or p.name in SPECIAL)),'ARCHIVE_ASSET_TYPE')
            need(z.getinfo(n).file_size<=MAX_FILE,'ARCHIVE_FILE_LIMIT')
            b=z.read(n);need(len(b)==row['bytes'] and sha(b)==row['sha256'] and type(row['mode']) is int and 0<=row['mode']<=0o777 and not row['mode']&0o022,'ARCHIVE_FILE_DIGEST')
            if n.endswith('.py'):compile(b,n,'exec')
            items[n]=b
    return items,m

def publish(blob,h):
    branch=h.private_repo(False);need(branch=='main','BRANCH_REVIEW')
    repo=h.gh('repos/'+h.REPO);need(repo.get('id')==REPO_ID and repo.get('private') is True,'PRIVATE_REPO_ID')
    digest=sha(blob);prefix='deployment-assets/'+digest+'/'
    def put(name,b):
        endpoint='repos/'+h.REPO+'/contents/'+name;rd=endpoint+'?ref='+quote(branch,safe='')
        if h.gh(rd,allow404=True) is None:
            h.gh(endpoint,'PUT',{'message':'Archive encrypted deployment assets','branch':branch,'content':base64.b64encode(b).decode()})
        got=h.gh(rd);need(base64.b64decode(got['content'],validate=False)==b,'REMOTE_READBACK')
    parts=[]
    for i,start in enumerate(range(0,len(blob),CHUNK)):
        b=blob[start:start+CHUNK];name='part-%04d.bin'%i;put(prefix+name,b);parts.append({'name':name,'bytes':len(b),'sha256':sha(b)})
    index=canon({'schema':1,'type':AAD.decode(),'sha256':digest,'bytes':len(blob),'parts':parts,'key_fingerprint':FP})
    put(prefix+'index.json',index)
    print('PRIVATE_DEPLOYMENT_ASSETS_READBACK=PASS');print('ASSET_CIPHERTEXT_SHA256='+digest);print('ASSET_PARTS='+str(len(parts)))

def main():
    need(os.geteuid()==0,'ROOT_REQUIRED');root=Path('/')
    p=Path('/root/r28_migration_source.py');need(p.resolve()==p and sha(p.read_bytes())==HELPER_SHA,'MIRROR_HELPER_HASH')
    spec=importlib.util.spec_from_file_location('r28mirror',p);h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
    raw=Path('/root/GENIUS_R28_RUNTIME_SOURCE.zip').read_bytes();h.verify(raw,live=True)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:sm={n:s for s,n in (l.split('  ',1) for l in z.read('SHA256SUMS').decode().splitlines())}
    pub=Path('/opt/genius-r81-github-backup/recovery-public.pem');need(pub.resolve()==pub,'PUBLIC_KEY_PATH')
    key=serialization.load_pem_public_key(pub.read_bytes());need(isinstance(key,rsa.RSAPublicKey) and key.key_size==3072 and sha(key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))==FP,'KEY_FINGERPRINT')
    items,m=capture(root,sm);print('ASSET_FILES='+str(len(items)));print('UNIT_FILES='+str(sum(n.startswith('etc/systemd/') for n in items)));print('HOST_BOUND_HINTS='+str(sum(x['host_bound_hint'] for x in m['files'].values())));print('EXCLUDED_PATHS='+str(len(m['excluded'])));print('LINK_REFERENCES='+str(len(m['links'])))
    publish(seal(pack(items,m),key),h)
    print('RESULT=R31_DEPLOYMENT_ASSETS_ARCHIVED; NOT_INSTALLER; NO_ROUTER_WRITE; NO_RESTART')
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
