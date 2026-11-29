"""R81.25 candidate host-port gate compiler. Inert, no live mutator.

The existing feed and directional flowtable remain distinct. A port-only
connection receives a distinct mark; it cannot be accelerated by the existing
prefix flowtable rule. Port admissions require both old and new ready leases.
"""
import ipaddress
import re
from r8125_port_policy import PORTS, exclusions

TABLES={7:'genius_auto_vpn_r8',6:'genius_l2tp_r70'}
MARKS={7:'0x47382507',6:'0x47382506'}
READY='r8125_ready'; PORTSET='r8125_ports'; BLOCK='r8125_protected'

def need(ok,code):
    if not ok:raise ValueError(code)

def gate(version,wan,endpoint,*,v6_ingress_anchor=None,managed_ingress=False,configured=None):
    need(version in TABLES,'VERSION')
    need(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',wan) and wan not in ('lo','g-auto-v7') and not wan.startswith('ppp'),'WAN')
    table='inet '+TABLES[version]; mark=MARKS[version]
    block=', '.join(map(str,exclusions(endpoint)))
    ports=', '.join(map(str,PORTS if configured is None else configured))
    ready_type='ipv4_addr' if version==7 else 'ifname . ipv4_addr'
    lines=[f'add set {table} {READY} {{ type {ready_type}; flags timeout; }}',
        f'add set {table} {PORTSET} {{ type inet_service; elements = {{ {ports} }}; }}',
        f'add set {table} {BLOCK} {{ type ipv4_addr; flags interval; elements = {{ {block} }}; }}']
    if version==7:
        orig=f'iifname "g-auto-v7" oifname "{wan}" ip saddr @r36_armed ip saddr @r55_sources ip saddr @{READY}'
        back=f'iifname "{wan}" oifname "g-auto-v7" ip daddr @r36_armed ip daddr @r55_sources ip daddr @{READY}'
        feed='r55_destinations'; nat='r36_nat'; nat_scope=f'iifname "g-auto-v7" oifname "{wan}" ip saddr @r36_armed'
    else:
        orig=f'iifname . ip saddr @bound iifname . ip saddr @ready iifname . ip saddr @{READY} oifname "{wan}"'
        back=f'iifname "{wan}" oifname . ip daddr @bound oifname . ip daddr @ready oifname . ip daddr @{READY}'
        feed='targets'; nat='natout'; nat_scope=f'oifname "{wan}" ip saddr 10.253.247.0/24'
        need(managed_ingress or (type(v6_ingress_anchor) is int and v6_ingress_anchor>0),'V6_INGRESS_ANCHOR')
        # Only extend the existing target fence. The earlier bound and ready
        # checks still apply, and the original directional flowtable can only
        # accelerate its own prefix mark.
        if not managed_ingress:lines.append(f'insert rule {table} r77_ingress position {v6_ingress_anchor} meta nfproto ipv4 iifname . ip saddr @bound iifname . ip saddr @ready iifname . ip saddr @{READY} ip daddr != @{BLOCK} meta l4proto {{ tcp, udp }} th dport @{PORTSET} return comment "R8125-PORT-INGRESS"')
    f=f'insert rule {table} forward'
    om=f'{orig} ip daddr != @{BLOCK} meta l4proto {{ tcp, udp }} th dport @{PORTSET} ct direction original'
    bm=f'{back} ip saddr != @{BLOCK} meta l4proto {{ tcp, udp }} th sport @{PORTSET} ct direction reply'
    # Prefix gate keeps priority for new connections with feed destinations;
    # existing port-marked connections remain port-lease-bound.
    lines.extend([
        f'{f} {om} ip daddr != @{feed} ct state new ct mark 0 ct mark set {mark} counter return comment "R8125-PORT-NEW"',
        f'{f} {om} ct state {{ new, established }} ct mark {mark} counter return comment "R8125-PORT-OUT"',
        f'{f} {bm} ct state established ct mark {mark} counter return comment "R8125-PORT-BACK"',
        f'add rule {table} {nat} {nat_scope} ct direction original ct mark {mark} counter masquerade comment "R8125-PORT-NAT"',
    ])
    return '\n'.join(lines)+'\n'

def lease(version,peer,device,seconds=60):
    need(version in TABLES and type(seconds) is int and 1<=seconds<=900,'LEASE')
    p=ipaddress.IPv4Address(peer)
    pool=ipaddress.IPv4Network(f'10.253.{246 if version==7 else 247}.0/24')
    need(p in pool and 2<=int(str(p).split('.')[-1])<=151,'PEER')
    if version==7:
        need(device=='g-auto-v7','WG'); element=str(p)
    else:
        need(re.fullmatch(r'ppp[0-9]+',device),'PPP'); element=f'"{device}" . {p}'
    t='inet '+TABLES[version]
    return f'flush set {t} {READY}\nadd element {t} {READY} {{ {element} timeout {seconds}s }}\n'
