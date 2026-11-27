"""Bounded read-only proof of which managed IPv4 connections prevent pruning.
The caller must independently fence old-only new-flow admission on *both* sides,
verify desired routes, bind the exact router, and hold its controller lock.
No raw connection addresses or packet data are emitted.
"""
import ipaddress,re,time
from reconcile import canonical,ReviewRequired
MAX_CONNECTIONS=8192
MAX_BYTES=4*1024*1024

def destination(value):
    if not isinstance(value,str):raise ReviewRequired('UNKNOWN_CONNECTION_DESTINATION')
    try:
        # RouterOS can return bare IPv4 or IPv4:port. Drain is IP-prefix
        # based; the port is not used, but must remain valid if supplied.
        if ':' not in value:return ipaddress.IPv4Address(value)
        ip,port=value.rsplit(':',1)
        if not port.isascii() or not port.isdecimal() or not 0<=int(port)<=65535:raise ValueError()
        return ipaddress.IPv4Address(ip)
    except ValueError:raise ReviewRequired('UNKNOWN_CONNECTION_DESTINATION') from None

def assess(rows,tag,old_routes,desired):
    if not re.fullmatch(r'g47-[0-9a-f]{16}',tag):raise ReviewRequired('TAG')
    if len(rows)>MAX_CONNECTIONS:raise ReviewRequired('CONNECTION_LIMIT')
    old=tuple(map(ipaddress.IPv4Network,canonical(old_routes)))
    new=tuple(map(ipaddress.IPv4Network,canonical(desired)))
    blocked=0
    ids=set()
    for row in rows:
        if set(row)!={'.id','connection-mark','dst-address','protocol'} or row['connection-mark']!=tag or row['protocol'] not in ('tcp','udp'):raise ReviewRequired('CONNECTION_PROJECTION')
        oid=row['.id']
        if not re.fullmatch(r'\*[0-9a-fA-F]+',oid) or oid in ids:raise ReviewRequired('CONNECTION_ID')
        ids.add(oid)
        ip=destination(row['dst-address'])
        if not any(ip in n for n in old):raise ReviewRequired('MARKED_FLOW_OUTSIDE_OWNED_ROUTES')
        if not any(ip in n for n in new):blocked+=1
    return {'marked':len(rows),'withdrawn_busy':blocked,'drained':blocked==0}

def read_managed_connections(s,tag,deadline):
    import router_api as api
    if not re.fullmatch(r'g47-[0-9a-f]{16}',tag):raise ReviewRequired('TAG')
    words=['/ip/firewall/connection/print','=.proplist=.id,connection-mark,dst-address,protocol','?connection-mark='+tag]
    s.sendall(b''.join(api.encode_len(len(w.encode()))+w.encode() for w in words)+b'\0')
    rows=[];used=0;empty=False
    for _ in range(MAX_CONNECTIONS+2):
        sentence=[]
        for _ in range(12):
            word=api.read_word(s,deadline)
            if word is None:break
            used+=len(word.encode())
            if used>MAX_BYTES:raise ReviewRequired('CONNECTION_BYTE_LIMIT')
            sentence.append(word)
        else:raise ReviewRequired('CONNECTION_SENTENCE_LIMIT')
        if not sentence:raise ReviewRequired('CONNECTION_EMPTY_REPLY')
        kind=sentence[0]
        if kind=='!done':return rows
        if kind=='!empty':
            if rows or empty or len(sentence)!=1:raise ReviewRequired('CONNECTION_EMPTY_INVALID')
            empty=True;continue
        if kind!='!re' or empty or len(rows)>=MAX_CONNECTIONS:raise ReviewRequired('CONNECTION_REPLY_REVIEW')
        row={}
        for word in sentence[1:]:
            if not word.startswith('=') or '=' not in word[1:]:raise ReviewRequired('CONNECTION_FIELD')
            k,v=word[1:].split('=',1)
            if k in row:raise ReviewRequired('CONNECTION_FIELD_DUPLICATE')
            row[k]=v
        if row.get('connection-mark')!=tag:raise ReviewRequired('CONNECTION_MARK_MISMATCH')
        rows.append(row)
    raise ReviewRequired('CONNECTION_LIMIT')
