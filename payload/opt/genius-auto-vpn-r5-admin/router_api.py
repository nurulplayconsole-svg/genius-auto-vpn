"""RouterOS v7 API read-only test over an already enrolled WireGuard tunnel."""
import socket,struct,time,re
from enrollment import address,GATEWAY
MAX_WORD=4096

def encode_len(n):
    if not 0<=n<=MAX_WORD:raise ValueError('Word too large')
    if n<0x80:return bytes([n])
    return struct.pack('!H',n|0x8000)
def read_exact(s,n,deadline):
    b=bytearray()
    while len(b)<n:
        left=deadline-time.monotonic()
        if left<=0:raise TimeoutError('API timeout')
        s.settimeout(min(2,left));x=s.recv(n-len(b))
        if not x:raise ValueError('API closed')
        b.extend(x)
    return bytes(b)
def read_word(s,deadline):
    a=read_exact(s,1,deadline)[0]
    if a<128:n=a
    elif a<192:n=((a&63)<<8)|read_exact(s,1,deadline)[0]
    else:raise ValueError('Unsupported word length')
    if n>MAX_WORD:raise ValueError('Word too large')
    return read_exact(s,n,deadline).decode('utf-8') if n else None
def exchange(s,words,deadline):
    payload=b''
    for w in words:
        v=w.encode();payload+=encode_len(len(v))+v
    s.sendall(payload+b'\0');rows=[]
    for _ in range(16):
        sentence=[]
        for __ in range(32):
            w=read_word(s,deadline)
            if w is None:break
            sentence.append(w)
        else:raise ValueError('API sentence too long')
        if not sentence:raise ValueError('Empty reply')
        kind=sentence[0]; fields={}
        for w in sentence[1:]:
            if w.startswith('=') and '=' in w[1:]:
                k,v=w[1:].split('=',1);fields[k]=v
        if kind in ('!trap','!fatal'):raise ValueError('Router API rejected request')
        if kind=='!done':
            if 'ret' in fields:raise ValueError('Legacy challenge login not supported')
            return rows
        if kind!='!re':raise ValueError('Unexpected API reply')
        rows.append(fields)
    raise ValueError('API response limit')
def api_port(value=8728):
    if type(value) is int:port=value
    elif isinstance(value,str) and re.fullmatch(r'[0-9]{1,5}',value):port=int(value)
    else:raise ValueError('Invalid API port')
    if not 1<=port<=65535:raise ValueError('Invalid API port')
    if port==8729:raise ValueError('API-SSL requires a separate TLS implementation')
    return port

def probe(row,user,password,port=8728):
    port=api_port(port)
    ip=address(row['ip'])
    if row['state']!='Recent handshake':raise ValueError('VPN handshake required')
    if not isinstance(user,str) or not 1<=len(user.encode())<=128 or any(ord(c)<32 for c in user):raise ValueError('Invalid username')
    if not isinstance(password,str) or not 1<=len(password.encode())<=512 or '\0' in password:raise ValueError('Invalid password')
    deadline=time.monotonic()+8
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(3)
        # Refuse to connect if interface binding is not supported/permitted.
        s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'g-auto-v7\0')
        s.bind((GATEWAY,0));s.connect((ip,port))
        exchange(s,['/login','=name='+user,'=password='+password],deadline)
        i=exchange(s,['/system/identity/print','=.proplist=name'],deadline)
        r=exchange(s,['/system/resource/print','=.proplist=version,board-name'],deadline)
    if len(i)!=1 or len(r)!=1 or not r[0].get('version','').startswith('7.'):raise ValueError('Unexpected RouterOS identity/version')
    return {'identity':i[0].get('name','')[:128],'version':r[0]['version'][:128],'board':r[0].get('board-name','')[:128]}
