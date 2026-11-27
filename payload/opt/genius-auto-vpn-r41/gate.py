"""Closed same-tunnel host gate. No grant issuance or activation API.
Only nft rules in the dedicated R8 table are generated; host input/output unchanged.
"""
import ipaddress,json,re,sys,pathlib
TABLE='inet genius_auto_vpn_r8'; WG='g-auto-v7'; MARK='0x47333601'
HERE=pathlib.Path(__file__).resolve().parent
BASE=(HERE/'guard.original.nft').read_text()
OLD='''table inet genius_auto_vpn_r8 {
 chain input { type filter hook input priority filter - 10; policy accept;
 iifname "g-auto-v7" ct state established,related return
 iifname "g-auto-v7" drop
 }
 chain forward { type filter hook forward priority filter - 10; policy accept;
 iifname "g-auto-v7" drop
 oifname "g-auto-v7" drop
 }
}'''
SETS=('r36_armed','r36_tcp','r36_udp')

def compact(s):return re.sub(r'\s+','',s)
def original_ok(s):return compact(s)==compact(OLD)
def wan_from(rows):
    if not isinstance(rows,list) or len(rows)!=1:raise ValueError('single main IPv4 default required')
    r=rows[0];w=r.get('dev','')
    if r.get('dst')!='default' or 'multipath' in r or 'nexthops' in r or r.get('type','unicast')!='unicast' or not isinstance(w,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',w) or w in ('lo',WG) or not r.get('gateway'):raise ValueError('WAN review required')
    a=ipaddress.IPv4Address(r['gateway'])
    if a.is_loopback or a.is_multicast or a.is_unspecified:raise ValueError('WAN gateway')
    return w

def texts(w):
    # Caller validates current default; validate string independently.
    if not isinstance(w,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',w) or w in ('lo',WG):raise ValueError('WAN')
    sets=[f'add set {TABLE} r36_armed {{ type ipv4_addr; }}']+[f'add set {TABLE} r36_{p} {{ type ipv4_addr . ipv4_addr . inet_service; flags timeout; }}' for p in ('tcp','udp')]
    f=f'add rule {TABLE} forward'; orig=f'iifname "{WG}" oifname "{w}" ip saddr @r36_armed'; reply=f'iifname "{w}" oifname "{WG}" ip daddr @r36_armed'
    rules=[f'{f} {orig} ct direction original ct state established ct mark {MARK} return',f'{f} {reply} ct direction reply ct state established ct mark {MARK} return']
    for p in ('tcp','udp'):
        match=f'ip saddr . ip daddr . {p} dport @r36_{p}'
        rules.extend([f'{f} {orig} ct direction original ct state new ct mark 0 {match} ct mark set {MARK} return',f'{f} {orig} ct direction original ct state new ct mark {MARK} {match} return'])
    drops=[f'{f} iifname "{WG}" drop',f'{f} oifname "{WG}" drop']
    nat=[f'add chain {TABLE} r36_nat {{ type nat hook postrouting priority srcnat - 5; policy accept; }}',f'add rule {TABLE} r36_nat {orig} ct mark {MARK} masquerade']
    apply='\n'.join(sets+[f'flush chain {TABLE} forward']+rules+drops+nat)+'\n'
    boot='\n'.join(BASE.strip().splitlines()[:-2]+sets+rules+drops+nat)+'\n'
    rollback='\n'.join([f'flush chain {TABLE} forward']+drops+[f'delete chain {TABLE} r36_nat']+[f'delete set {TABLE} {s}' for s in SETS])+'\n'
    return apply,boot,rollback

def empty_ok(doc,s):
    if s not in SETS:return False
    try:
        x=[i['set'] for i in doc['nftables'] if 'set' in i]
        return len(x)==1 and x[0]['family']=='inet' and x[0]['table']=='genius_auto_vpn_r8' and x[0]['name']==s and not x[0].get('elem') and not any('element' in i for i in doc['nftables'])
    except (KeyError,TypeError):return False

if __name__=='__main__':
    mode=sys.argv[1]
    if mode=='baseline':sys.exit(0 if original_ok(sys.stdin.read()) else 1)
    if mode=='empty':sys.exit(0 if empty_ok(json.load(sys.stdin),sys.argv[2]) else 1)
    if mode=='generate':
        w=wan_from(json.load(sys.stdin)); dest=pathlib.Path(sys.argv[2]);dest.mkdir(exist_ok=True)
        for name,text in zip(('apply.nft','boot.nft','rollback.nft'),texts(w)):(dest/name).write_text(text)
        print('WAN_INTERFACE='+w)
    else:raise SystemExit('unknown mode')
