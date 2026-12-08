#!/usr/bin/env python3
"""Review-only dependency source export. No live config/backup changes or uploads."""
import hashlib, io, json, os, re, stat, sys, zipfile
from pathlib import Path
import r31_assets as a

RAW_SHA='09e11e3db887b384ff7e77d72f708fe8d9d0670b4f958d78eb24ad52dcc4cfc3'
EXTRA=('opt/genius-r81-ddos-inputs','opt/genius-r81-health','opt/genius-r81-port-monitor')
REQUIRED=tuple(r+'/'+n for r,n in zip(EXTRA,('snapshot.py','source_failover_health_service81.py','port_monitor81.py')))
PUB='opt/genius-r81-github-backup/recovery-public.pem'
NGINX='opt/genius-auto-vpn-nginx/usr/sbin/nginx'
MAX=24*1024*1024
# Conservative screen; source may still contain secrets. Operator must review before sharing.
SECRET_LITERAL=re.compile(rb'''(?im)(?:password|passwd|private[_-]?key|secret|api[_-]?key|access[_-]?token|authorization|bearer|proxy[_-]?token)\s*[=:]\s*["']?[A-Za-z0-9_+/.-]{12,}|-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}''')
SENSITIVE_UNIT=re.compile(rb'(?im)^\s*(?:SetCredential(?:Encrypted)?|Environment)\s*=.*(?:password|secret|token|key|credential|authorization)',re.M)

def need(ok, code):
    if not ok: raise RuntimeError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def original(raw):
    need(sha(raw)==RAW_SHA,'R28_ARCHIVE_HASH')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        m={}
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,n=line.split('  ',1);need(n not in m and n.endswith('.py'),'SOURCE_MANIFEST');m[n]=h
        need(len(m)==158 and set(z.namelist())==set(m)|{'SHA256SUMS'} and len(z.namelist())==159,'SOURCE_COUNT')
        need(all(sha(z.read(n))==h for n,h in m.items()),'SOURCE_HASH')
    return m

def select(n):
    # No JSON runtime state, database, credentials, firewall baseline or keys.
    if n.startswith('etc/systemd/system/'):return True
    p=Path(n)
    return p.suffix in ('.py','.sh','.js','.css','.html','.svg') and not a.SECRET.search(p.name)

def extra(root):
    found={}
    for n in EXTRA:
        d=a.safe(root,n);need(d.is_dir(),'EXTRA_ROOT_MISSING')
        for parent,dirs,files in os.walk(d,followlinks=False):
            p=Path(parent)
            dirs[:]=[x for x in dirs if x not in a.SKIPDIR and not a.SECRET.search(x) and not (p/x).is_symlink()]
            for f in files:
                q=p/f;n=q.relative_to(root).as_posix()
                if q.is_symlink() or not select(n):continue
                b,m=a.read(root,n)
                if n.endswith('.py'):compile(b,n,'exec')
                found[n]=(b,m)
    need(set(REQUIRED)<=set(found),'REQUIRED_EXTRA_SOURCE_MISSING')
    return found

def build(root,raw):
    pins=original(raw);assets,meta=a.capture(root,pins);additional=extra(root)
    items={}; withheld=[];inventory={};total=0
    for n,(b,m) in sorted({**{n:(b,meta['files'][n]) for n,b in assets.items() if n not in pins},**additional}.items()):
        if not select(n):continue
        if SECRET_LITERAL.search(b) or (n.startswith('etc/systemd/') and SENSITIVE_UNIT.search(b)):
            withheld.append(n);continue
        total+=len(b);need(total<=MAX,'EXPORT_SIZE_LIMIT');items[n]=b;inventory[n]=m
    # Public key and bundled Nginx executable are inventory only, never shared.
    external={}
    for n in (PUB,NGINX):
        p=root/n
        if p.resolve()!=p:
            external[n]={'kind':'symlink_reference_only'};continue
        if not p.exists():
            external[n]={'kind':'absent'};continue
        s=p.stat();need(stat.S_ISREG(s.st_mode) and s.st_size<=64*1024*1024,'EXTERNAL_SHAPE')
        with p.open('rb') as f:h=hashlib.file_digest(f,'sha256').hexdigest()
        external[n]={'bytes':s.st_size,'sha256':h,'mode':stat.S_IMODE(s.st_mode)}
    need(extra(root)==additional,'EXTRA_SOURCE_DRIFT')
    # Omit link targets and environment values from inventory. Link semantics
    # need separate review before enable, not blind restoration.
    report={'schema':1,'scope':'SOURCE_REVIEW_ONLY_NOT_RESTORE','files':inventory,'withheld_secret_screen':withheld,'excluded_paths':meta['excluded'],'link_paths':sorted(meta['links']),'external_file_inventory':external,'unshared_state_asset_paths':sorted(n for n in assets if n not in pins and not select(n))}
    return items,report

def main():
    need(os.geteuid()==0,'ROOT_REQUIRED');os.umask(0o077)
    items,m=build(Path('/'),Path('/root/GENIUS_R28_RUNTIME_SOURCE.zip').read_bytes())
    out=Path('/root/GENIUS_R35_DEPENDENCY_REVIEW.zip')
    with out.open('xb') as f:
        with zipfile.ZipFile(f,'w',zipfile.ZIP_DEFLATED) as z:
            for n,b in items.items():z.writestr(n,b)
            z.writestr('REVIEW_MANIFEST.json',json.dumps(m,sort_keys=True,indent=2))
    print('REVIEW_FILES='+str(len(items)))
    print('WITHHELD_SECRET_SCREEN='+str(len(m['withheld_secret_screen'])))
    print('EXTRA_REQUIRED_SOURCE_INCLUDED='+str(sum(n in items for n in REQUIRED))+'/3')
    print('ZIP='+str(out));print('SHA256='+sha(out.read_bytes()))
    print('RESULT=R35_DEPENDENCY_REVIEW_EXPORT_COMPLETE; NOT_INSTALLER; NO_ROUTER_WRITE; NO_RESTART; NO_UPLOAD')
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));sys.exit(2)
