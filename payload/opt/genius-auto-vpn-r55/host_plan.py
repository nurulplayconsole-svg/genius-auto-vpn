"""Nftables batch PREVIEW for stable per-peer new-flow admission.
Not executable by this module; exact closed/active gate attestation, ownership,
serialization, kernel validation, and a privilege-separated driver are required.
"""
import ipaddress,re
from enrollment import address
from reconcile import canonical
TABLE='inet genius_auto_vpn_r8'
MARK='0x47333601'
LEASE=180

def identity(bid,ip):
    if not re.fullmatch('[0-9a-f]{64}',bid):raise ValueError('BINDING')
    return 'r47_'+bid[:20],address(ip)

def create_intent(bid,ip):
    name,ip=identity(bid,ip)
    common=f'iifname "g-auto-v7" oifname "__R81_WAN__" ip saddr {ip} ip saddr @r36_armed ip daddr @{name} meta l4proto {{ tcp, udp }} ct direction original ct state new '
    # New rules precede R36 fallback drops. Source-IP /32 remains bound to
    # WireGuard server peer, independently verified by the real driver.
    lines=[f'add set {TABLE} {name} {{ type ipv4_addr; flags interval,timeout; }}',
           f'insert rule {TABLE} forward '+common+f'ct mark 0 ct mark set {MARK} return comment "{name}-new"',
           f'insert rule {TABLE} forward '+common+f'ct mark {MARK} return comment "{name}-retry"']
    return '\n'.join(lines)+'\n'

def replace_intent(bid,ip,prefixes,lease=LEASE):
    name,ip=identity(bid,ip)
    if type(lease) is not int or not 1<=lease<=LEASE:raise ValueError('LEASE')
    # nft interval set cannot contain overlapping networks; collapse the
    # union only for admission, not for retained RouterOS route ownership.
    rows=tuple(str(n) for n in ipaddress.collapse_addresses(ipaddress.IPv4Network(x) for x in canonical(prefixes)))
    lines=[f'flush set {TABLE} {name}']
    if rows:lines.append(f'add element {TABLE} {name} {{ '+', '.join(f'{x} timeout {lease}s' for x in rows)+' }')
    return '\n'.join(lines)+'\n'
