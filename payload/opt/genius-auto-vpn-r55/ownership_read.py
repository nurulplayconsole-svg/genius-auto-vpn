"""Bounded reader for the two fixed RouterOS configuration print queries only."""
import router_api as api

QUERIES=(
 ('TABLE','/routing/table/print','=.proplist=.id,name,fib,disabled,dynamic'),
 ('INTERFACE','/interface/print','=.proplist=name,comment'),
 ('WG','/interface/wireguard/print','=.proplist=.id,name,comment,public-key,disabled,listen-port'),
 ('PEER','/interface/wireguard/peers/print','=.proplist=.id,interface,comment,public-key,allowed-address,endpoint-address,endpoint-port,disabled'),
 ('ADDR','/ip/address/print','=.proplist=.id,address,interface,comment,disabled,dynamic'),
 ('ROUTE','/ip/route/print','=.proplist=.id,dst-address,gateway,comment,disabled,dynamic,routing-table,active,connect'),
 ('FILTER','/ip/firewall/filter/print','=.proplist=.id,chain,action,comment,disabled,dynamic,in-interface,out-interface,in-interface-list,out-interface-list,connection-mark'),
 ('MANGLE','/ip/firewall/mangle/print','=.proplist=.id,chain,action,comment,disabled,dynamic,in-interface,out-interface,in-interface-list,out-interface-list,src-address,dst-address,protocol,dst-port,connection-state,connection-mark,new-connection-mark,new-routing-mark,passthrough'),
 ('NAT','/ip/firewall/nat/print','=.proplist=.id,chain,action,comment,disabled,dynamic,in-interface,out-interface,in-interface-list,out-interface-list,src-address,dst-address,protocol,dst-port,to-addresses,connection-mark'),
 ('RAW','/ip/firewall/raw/print','=.proplist=in-interface,out-interface,in-interface-list,out-interface-list'),
 ('LIST','/interface/list/member/print','=.proplist=interface,list'),
 ('BRIDGE','/interface/bridge/port/print','=.proplist=interface,bridge'),
 ('RULE','/routing/rule/print','=.proplist=.id,interface,table,routing-mark,comment'),
 ('QTREE','/queue/tree/print','=.proplist=.id,parent,packet-mark,name,comment'),
 ('VRF','/ip/vrf/print','=.proplist=interfaces'),
 ('DHCP','/ip/dhcp-client/print','=.proplist=interface'),
 ('HOTSPOT','/ip/hotspot/print','=.proplist=interface'),
)
MAX_ROWS=4096
MAX_BYTES=4*1024*1024
class ReadFailure(ValueError): pass

def read_config(s, name, deadline):
    commands={n:(cmd,props) for n,cmd,props in QUERIES}
    if name not in commands:raise ReadFailure('QUERY_NOT_ALLOWED')
    words=commands[name]
    s.sendall(b''.join(api.encode_len(len(w.encode()))+w.encode() for w in words)+b'\0')
    rows=[];total=0;empty=False
    for _ in range(MAX_ROWS+1):
        sentence=[]
        for _ in range(65):
            w=api.read_word(s,deadline)
            if w is None:break
            total+=len(w.encode())
            if total>MAX_BYTES:raise ReadFailure('RESPONSE_BYTE_LIMIT')
            sentence.append(w)
        else:raise ReadFailure('SENTENCE_LIMIT')
        if not sentence:raise ReadFailure('EMPTY_REPLY')
        kind=sentence[0]
        if kind=='!trap':raise ReadFailure('ROUTER_REJECTED_QUERY')
        if kind=='!fatal':raise ReadFailure('ROUTER_FATAL_REPLY')
        if kind=='!done':return rows
        if kind=='!empty':
            if rows or empty or len(sentence)!=1:raise ReadFailure('INVALID_EMPTY_REPLY')
            empty=True
            continue
        if kind!='!re':raise ReadFailure('UNEXPECTED_REPLY')
        if empty:raise ReadFailure('INVALID_EMPTY_REPLY')
        if len(rows)>=MAX_ROWS:raise ReadFailure('ROW_LIMIT')
        fields={}
        for w in sentence[1:]:
            if w.startswith('=') and '=' in w[1:]:
                k,v=w[1:].split('=',1)
                if k in fields:raise ReadFailure('DUPLICATE_FIELD')
                fields[k]=v
        rows.append(fields)
    raise ReadFailure('ROW_LIMIT')
