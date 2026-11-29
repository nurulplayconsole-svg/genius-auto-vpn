"""Append-only, bounded global IPv4 TCP/UDP destination port configuration."""
import fcntl,json,os,pwd,re,stat,tempfile
from pathlib import Path
PORTS = (
    88, 434, 3478, 3479, 3480, 3482, 3484, 3544, 4244, 5060,
    5061, 5064, 5190, 5222, 5223, 5228, 5229, 5230, 5242, 5246,
    5247, 5282, 5349, 5552, 6587, 7777, 8191, 8199, 8222, 8443,
    8883, 9344, 9665, 9785, 27526, 34784, 35393, 35574, 36535, 40002,
    40003, 40005, 40007, 40008, 40012, 40317, 41107, 41260, 41285, 43984,
    45395, 46416, 47811, 48157, 49207, 49984, 50318, 50927, 51727, 53297,
    54005, 54106, 55607, 56110, 57604, 57915, 59234, 60198, 60312, 62334,
    63339,
)
# Security-critical management/tunnel/DNS and explicitly excluded general web port.
BLOCKED=frozenset((22,53,80,443,445,500,1701,4500,8080,8728,8729,18644,18645,51824,51826))
MAX_EXTRA=128
PATH=Path('/var/lib/genius-auto-vpn-r18/port-policy.json')
def validate(d):
    if not isinstance(d,dict) or set(d)!={'schema','extra'} or type(d['schema']) is not int or d['schema']!=1 or not isinstance(d['extra'],list):
        raise ValueError('PORT_CONFIG_SCHEMA')
    a=d['extra']
    if len(a)>MAX_EXTRA or any(type(p) is not int or not 1<=p<=65535 or p in BLOCKED or p in PORTS for p in a) or a!=sorted(set(a)):
        raise ValueError('PORT_CONFIG_VALUES')
    return tuple(a)
def read():
    try:fd=os.open(PATH,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:return ()
    with os.fdopen(fd,'r') as f:
        s=os.fstat(f.fileno());uid=pwd.getpwnam('geniusautovpn5').pw_uid
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=uid or s.st_mode&0o077 or s.st_size>4096:
            raise ValueError('PORT_CONFIG_FILE')
        return validate(json.load(f))
def current_ports():
    return tuple(sorted((*PORTS,*read())))
def parse(raw):
    if not isinstance(raw,str) or len(raw)>2048 or not re.fullmatch(r'[0-9,\s]+',raw,flags=re.ASCII):
        raise ValueError('Enter comma-separated port numbers.')
    tokens=re.split(r'[,\s]+',raw.strip())
    if not tokens or any(not t or len(t)>5 or not 1<=int(t)<=65535 for t in tokens):
        raise ValueError('Ports must be between 1 and 65535.')
    ports=set(map(int,tokens))
    if ports&BLOCKED:raise ValueError('Protected infrastructure ports cannot be added.')
    return ports
def append(raw):
    requested=parse(raw)
    fd=os.open(PATH.with_suffix('.lock'),os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:raise ValueError('PORT_CONFIG_LOCK')
        fcntl.flock(fd,fcntl.LOCK_EX)
        old=set(read())
        added=requested-old-set(PORTS)
        if not added:return (),tuple(sorted(requested))
        new=sorted(old|added)
        validate({'schema':1,'extra':new})
        f,name=tempfile.mkstemp(dir=PATH.parent,prefix='.port-policy-')
        try:
            with os.fdopen(f,'w') as out:
                json.dump({'schema':1,'extra':new},out,separators=(',',':'));out.flush();os.fsync(out.fileno())
            os.replace(name,PATH)
            d=os.open(PATH.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(d)
            finally:os.close(d)
        finally:Path(name).unlink(missing_ok=True)
        return tuple(sorted(added)),tuple(sorted(requested-added))
    finally:os.close(fd)
