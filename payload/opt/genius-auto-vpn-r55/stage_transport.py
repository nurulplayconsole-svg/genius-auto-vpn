"""Narrow disabled-only staging transport. No activation, peer or firewall edit."""
import re
import router_api as api
from reconcile import ReviewRequired
from router_executor import PATH

def allowed_command(words,tag):
    if not re.fullmatch(r'g47-[0-9a-f]{16}',tag):raise ReviewRequired('TAG')
    if not isinstance(words,list) or not words or len(words)>32:raise ReviewRequired('COMMAND')
    paths={v+k:(kind,k) for kind,v in PATH.items() if kind in ('TABLE','ROUTE','MANGLE','NAT') for k in ('add','remove')}
    if words[0] not in paths:raise ReviewRequired('COMMAND_NOT_ALLOWED')
    kind,op=paths[words[0]];f={}
    for w in words[1:]:
        if not w.startswith('=') or '=' not in w[1:]:raise ReviewRequired('FIELD')
        k,v=w[1:].split('=',1)
        if k in f:raise ReviewRequired('DUPLICATE_FIELD')
        f[k]=v
    if op=='remove':
        if set(f)!={'.id'} or not re.fullmatch(r'\*[0-9a-fA-F]+',f['.id']):raise ReviewRequired('REMOVE_FIELDS')
        # Ownership verification is mandatory in the caller, not just this syntax guard.
        return
    if kind=='TABLE':
        if f!={'name':tag,'fib':'yes'}:raise ReviewRequired('TABLE_FIELDS')
    elif f.get('disabled')!='yes' or not f.get('comment','').startswith(tag+'-'):
        raise ReviewRequired('DISABLED_OWNED_ONLY')
    elif kind=='ROUTE':
        if set(f)!={'dst-address','gateway','routing-table','comment','disabled'} or f['routing-table']!=tag or f['gateway']!='genius-auto-vpn-r16':raise ReviewRequired('ROUTE_FIELDS')
    elif kind=='MANGLE':
        if f.get('action') not in ('mark-connection','mark-routing') or f.get('chain')!='prerouting' or f.get('in-interface-list')!='LAN' or f.get('protocol') not in ('tcp','udp'):raise ReviewRequired('MANGLE_FIELDS')
        if f['action']=='mark-connection':
            if set(f)!={'chain','action','in-interface-list','dst-address-type','connection-state','connection-mark','new-connection-mark','dst-address-list','protocol','passthrough','comment','disabled'} or f['new-connection-mark']!=tag or f['dst-address-list']!=tag+'-dst':raise ReviewRequired('MANGLE_FIELDS')
        elif set(f)!={'chain','action','in-interface-list','dst-address-type','connection-mark','new-routing-mark','protocol','passthrough','comment','disabled'} or f['connection-mark']!=tag or f['new-routing-mark']!=tag:raise ReviewRequired('MANGLE_FIELDS')
    elif kind=='NAT':
        if set(f)!={'chain','action','out-interface','connection-mark','protocol','to-addresses','comment','disabled','place-before'} or f['chain']!='srcnat' or f['action']!='src-nat' or f['connection-mark']!=tag or f['out-interface']!='genius-auto-vpn-r16' or f['protocol'] not in ('tcp','udp') or not re.fullmatch(r'\*[0-9a-fA-F]+',f['place-before']):raise ReviewRequired('NAT_FIELDS')

def read_named_list(s,name,deadline):
    if not re.fullmatch(r'(?:g47-[0-9a-f]{16}-dst(?:-b)?|g8125-[0-9a-f]{12}-admit)',name):raise ReviewRequired('LIST_NAME')
    words=['/ip/firewall/address-list/print','=.proplist=.id,list,address,comment,timeout,dynamic,disabled','?list='+name]
    s.sendall(b''.join(api.encode_len(len(w.encode()))+w.encode() for w in words)+b'\0')
    rows=[];empty=False
    limit=2048 if name.startswith('g8125-') else 256
    for _ in range(limit+2):
        sentence=[]
        for _ in range(16):
            w=api.read_word(s,deadline)
            if w is None:break
            sentence.append(w)
        else:raise ReviewRequired('LIST_SENTENCE_LIMIT')
        if not sentence:raise ReviewRequired('LIST_EMPTY_REPLY')
        kind=sentence[0]
        if kind=='!done':return rows
        if kind=='!empty' and not rows and not empty and len(sentence)==1:empty=True;continue
        if kind!='!re' or empty or len(rows)>=limit:raise ReviewRequired('LIST_REPLY')
        row={}
        for w in sentence[1:]:
            if not w.startswith('=') or '=' not in w[1:]:raise ReviewRequired('LIST_FIELD')
            k,v=w[1:].split('=',1)
            if k in row:raise ReviewRequired('LIST_FIELD')
            row[k]=v
        if row.get('list')!=name:raise ReviewRequired('LIST_QUERY_MISMATCH')
        rows.append(row)
    raise ReviewRequired('LIST_ROW_LIMIT')
