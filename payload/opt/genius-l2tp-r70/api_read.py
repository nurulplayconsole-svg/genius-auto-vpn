"""RouterOS v7 API read-only test over an already enrolled WireGuard tunnel."""
import socket,struct,time,re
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

