"""Fixed read-only local attestation; never accepts command text or modifies nftables."""
import hashlib, json, os, pathlib, pwd, socket, struct, subprocess, sys
from gate import empty_ok, SETS, texts
BASE=pathlib.Path('/opt/genius-auto-vpn-r41')
GUARD=pathlib.Path('/opt/genius-auto-vpn-r8/guard.nft')
SOCK='/run/genius-r41-gate.sock'

def command(*args):
    return subprocess.check_output(args,timeout=5)
def canonical_table():
    apply,_,_=texts('__R81_WAN__')
    f='add rule inet genius_auto_vpn_r8 forward '
    nat='add rule inet genius_auto_vpn_r8 r36_nat '
    forward=[line[len(f):] for line in apply.splitlines() if line.startswith(f)]
    forward=[line.replace('ct mark 0 ', 'ct mark 0x00000000 ') for line in forward]
    return '\n'.join([
        'table inet genius_auto_vpn_r8 {',
        'set r36_armed {','type ipv4_addr','}',
        'set r36_tcp {','type ipv4_addr . ipv4_addr . inet_service','flags timeout','}',
        'set r36_udp {','type ipv4_addr . ipv4_addr . inet_service','flags timeout','}',
        'chain input {','type filter hook input priority filter - 10; policy accept;',
        'iifname "g-auto-v7" ct state established,related return','iifname "g-auto-v7" drop','}',
        'chain forward {','type filter hook forward priority filter - 10; policy accept;',
        *forward,'}',
        'chain r36_nat {','type nat hook postrouting priority srcnat - 5; policy accept;',
        *[line[len(nat):] for line in apply.splitlines() if line.startswith(nat)],'}','}',
    ])

def normalize(text):
    return ' '.join(text.split())

def inspect_gate(run=command, guard=GUARD):
    if guard.read_bytes()!=texts('__R81_WAN__')[1].encode():raise ValueError('PERSISTED_GATE_DRIFT')
    doc=json.loads(run('/usr/sbin/nft','-j','list','table','inet','genius_auto_vpn_r8'))
    rows=doc['nftables']
    if sorted(i['set']['name'] for i in rows if 'set' in i)!=sorted(SETS):raise ValueError('SET_DRIFT')
    for name in SETS:
        selected={'nftables':[i for i in rows if i.get('set',{}).get('name')==name or 'element' in i]}
        if not empty_ok(selected,name):raise ValueError('GATE_NOT_EMPTY:'+name)
    chain_rows=[i['chain'] for i in rows if 'chain' in i]
    chains={c['name']:c for c in chain_rows}
    if len(chain_rows)!=3 or set(chains)!= {'input','forward','r36_nat'}:raise ValueError('CHAIN_DRIFT')
    counts={n:sum(i.get('rule',{}).get('chain')==n for i in rows) for n in chains}
    for name,hook,typ,prio,allowed in [('input','input','filter',-10,(2,)),('forward','forward','filter',-10,(8,)),('r36_nat','postrouting','nat',95,(1,))]:
        c=chains[name]
        if (c.get('family'),c.get('table'),c.get('hook'),c.get('type'),c.get('prio'),c.get('policy'))!=('inet','genius_auto_vpn_r8',hook,typ,prio,'accept') or counts[name] not in allowed:raise ValueError('CHAIN_DRIFT:'+name)
    # No count-only or comment-only exception. Full live text must match one of two
    # known shapes; only the exact R11 pair may be absent after a reboot.
    raw=run('/usr/sbin/nft','-s','list','table','inet','genius_auto_vpn_r8').decode()
    if normalize(raw)!=normalize(canonical_table()):raise ValueError('RULE_CONTENT_DRIFT')
    return hashlib.sha256(normalize(canonical_table()).encode()).hexdigest()

def serve(conn,expected,uid,inspect=inspect_gate):
    _,peer,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    try: ok=peer==uid and inspect()==expected
    except Exception:ok=False
    conn.sendall(b'CLOSED\n' if ok else b'DENIED\n')

def assert_closed(path=SOCK):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(15);s.connect(path)
        if s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12)[4:8]!=struct.pack('i',0):raise ValueError('GATE_PEER_NOT_ROOT')
        data=b''
        while len(data)<32:
            b=s.recv(32-len(data))
            if not b:break
            data+=b
        if data!=b'CLOSED\n':raise ValueError('GATE_NOT_ATTESTED')
    return True

if __name__=='__main__':
    if sys.argv[1:]==['fingerprint']:
        print(inspect_gate())
    elif sys.argv[1:]==['serve']:
        with socket.socket(fileno=0) as s:
            s.settimeout(3);serve(s,(BASE/'gate.sha256').read_text().strip(),pwd.getpwnam('geniusautovpn5').pw_uid)
    elif sys.argv[1:]==['client']:
        assert_closed();print('ROOT_GATE_ATTESTATION=PASS')
    else:raise SystemExit(2)
