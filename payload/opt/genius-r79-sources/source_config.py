"""Shared narrow data-only feed registry. No command or fetch execution."""
import ipaddress, json, os, re, stat, tempfile, uuid, fcntl
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit
MAX_SOURCES=15
MAX_BYTES=65536
BASE=Path('/var/lib/genius-r79-sources')
CONFIG=BASE/'config'/'sources.json'
REPORT=BASE/'report'/'status.json'
ORIGINALS={
    'collector': '__R81_COLLECTOR_URL__',
    'AS36131': 'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS36131',
    'AS212879': 'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS212879',
}
def native_key(row):
    return next((k for k,v in ORIGINALS.items() if row['url']==v and not row['selector']),None)
def migrate(old):
    old=validate(old)
    # Never guess how to resolve a prior custom duplicate or name collision.
    defaults=[{'id':uuid.uuid5(uuid.NAMESPACE_URL,'GENIUS-R80:'+url).hex,
               'name':key,'url':url,'selector':'','enabled':True}
              for key,url in ORIGINALS.items()]
    return validate({'schema':1,'revision':uuid.uuid4().hex,'rows':defaults+old['rows']})
@contextmanager
def locked(path=None,create=False):
    lock=(CONFIG if path is None else path).with_name('sources.lock')
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    if create:flags|=os.O_CREAT
    fd=os.open(lock,flags,0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):raise ValueError('UNSAFE_LOCK')
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:os.close(fd)

ID=re.compile(r'[a-f0-9]{32}\Z')
NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}\Z')
HOST=re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z')
SELECTOR=re.compile(r'(?:\$\.)?[A-Za-z0-9_-]+(?:\[\*\])?(?:\.[A-Za-z0-9_-]+(?:\[\*\])?)*\Z')
def url_parts(url):
    if not isinstance(url,str) or not 1<=len(url)<=1500 or not url.isascii() or any(ord(c)<=32 or ord(c)==127 or c=='\\' for c in url):
        raise ValueError('INVALID_URL')
    try:
        p=urlsplit(url)
        if p.scheme not in ('http','https') or not p.hostname or p.username is not None or p.password is not None or p.fragment or p.port not in (None,80,443):
            raise ValueError('INVALID_URL')
        if p.port is not None and p.port != (443 if p.scheme=='https' else 80):raise ValueError('INVALID_PORT')
        if not HOST.fullmatch(p.hostname) or ('.' not in p.hostname):raise ValueError('INVALID_HOST')
        if p.hostname.endswith(('.localhost','.local','.internal','.home.arpa')):raise ValueError('PRIVATE_HOST')
        # A numeric literal must be an ordinary public IPv4 address.
        try:ip=ipaddress.ip_address(p.hostname)
        except ValueError:ip=None
        if ip is not None and (ip.version!=4 or not ip.is_global or ip.is_multicast or ip.is_reserved):raise ValueError('PRIVATE_HOST')
        return p
    except (ValueError,UnicodeError) as e:raise ValueError('INVALID_OR_PRIVATE_URL') from e
def validate_row(r):
    if not isinstance(r,dict) or set(r)!={'id','name','url','selector','enabled'} or not isinstance(r['id'],str) or not ID.fullmatch(r['id']) or not isinstance(r['name'],str) or not NAME.fullmatch(r['name']) or type(r['enabled']) is not bool:raise ValueError('INVALID_SOURCE')
    url_parts(r['url'])
    if not isinstance(r['selector'],str) or len(r['selector'])>160 or (r['selector'] and not SELECTOR.fullmatch(r['selector'])):raise ValueError('INVALID_JSON_PATH')
    if r['url'] in ORIGINALS.values() and r['selector']:raise ValueError('NATIVE_SOURCE_AUTO_FORMAT')
    return r
def validate(d):
    if not isinstance(d,dict) or set(d)!={'schema','revision','rows'} or d['schema']!=1 or not isinstance(d['revision'],str) or not ID.fullmatch(d['revision']) or not isinstance(d['rows'],list) or len(d['rows'])>MAX_SOURCES:raise ValueError('INVALID_REGISTRY')
    for r in d['rows']:validate_row(r)
    for k in ('id','url','name'):
        if len({r[k].casefold() if k=='name' else r[k] for r in d['rows']})!=len(d['rows']):raise ValueError('DUPLICATE_SOURCE')
    return d
def read(path,limit=MAX_BYTES):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size>limit:raise ValueError('UNSAFE_FILE')
        raw=f.read(limit+1)
        if len(raw)>limit:raise ValueError('FILE_LIMIT')
        return json.loads(raw)
def load(path=CONFIG):
    return validate(read(path))
def atomic(path,d,mode=0o600,group=None):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.r79-')
    try:
        os.fchmod(fd,mode)
        if group is not None:os.fchown(fd,-1,group)
        with os.fdopen(fd,'w') as f:
            json.dump(d,f,separators=(',',':'),ensure_ascii=True);f.write('\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def fingerprint(r):
    import hashlib
    return hashlib.sha256(json.dumps([r['url'],r['selector']],separators=(',',':')).encode()).hexdigest()
def mutate(d,action,fields):
    d=json.loads(json.dumps(validate(d)))
    if fields['revision']!=d['revision']:raise ValueError('CONFIG_CHANGED_REFRESH')
    if action=='add':
        d['rows'].append({'id':uuid.uuid4().hex,'name':fields['name'],'url':fields['url'],'selector':fields['selector'],'enabled':True})
    else:
        row=next((r for r in d['rows'] if r['id']==fields['id']),None)
        if row is None:raise ValueError('SOURCE_NOT_FOUND')
        if action=='edit':
            row.update(name=fields['name'],url=fields['url'],selector=fields['selector'])
        elif action=='enable':row['enabled']=True
        elif action=='disable':row['enabled']=False
        elif action=='delete':d['rows'].remove(row)
        else:raise ValueError('INVALID_ACTION')
    d['revision']=uuid.uuid4().hex
    return validate(d)
