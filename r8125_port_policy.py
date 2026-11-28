#!/usr/bin/env python3
"""R81.25 port-routing policy qualification, not an installer.

Pure IPv4 policy: existing feed OR exact TCP/UDP destination port. No learned
addresses, DNS observations, endpoint storage, API writes, nft writes or routes.
A live implementation must reconcile all router/host admission and ownership
layers atomically; the output here is deliberately inert.
"""
import ipaddress as ip
import json

PORTS = (
    20, 88, 102, 119, 135, 139, 434, 465, 521, 523,
    527, 529, 530, 533, 536, 537, 538, 543, 554, 587,
    595, 596, 597, 598, 599, 993, 995, 1080, 1400, 1433,
    1434, 1883, 1900, 2197, 3128, 3386, 3478, 3479, 3480, 3482,
    3484, 3544, 4244, 5060, 5061, 5064, 5190, 5222, 5223, 5228,
    5229, 5230, 5242, 5246, 5247, 5282, 5349, 5445, 5552, 6587,
    7777, 8000, 8191, 8199, 8222, 8443, 8883, 9344, 9665, 9785,
    27526, 34784, 35393, 35574, 36535, 40002, 40003, 40005, 40007, 40008,
    40012, 40317, 41107, 41260, 41285, 43984, 45395, 46416, 47811, 48157,
    49207, 49984, 50318, 50927, 51727, 53297, 54005, 54106, 55607, 56110,
    57604, 57915, 59234, 60198, 60312, 62334, 63339,
)
PROTOCOLS = ('tcp', 'udp')
PROTECTED = tuple(map(ip.IPv4Network, (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
    '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
)))

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def exclusions(endpoint, local_networks=(), foreign_routes=()):
    # Exact configured infrastructure exclusions, not observed remote IPs.
    server = ip.IPv4Address(endpoint)
    need(server.is_global and not server.is_multicast, 'PUBLIC_ENDPOINT_REQUIRED')
    nets = [*PROTECTED, ip.IPv4Network(str(server)+'/32')]
    for group in (local_networks, foreign_routes):
        for raw in group:
            n = ip.IPv4Network(raw, strict=True)
            need(n.prefixlen > 0, 'DEFAULT_ROUTE_NOT_AN_EXCLUSION')
            nets.append(n)
    return tuple(ip.collapse_addresses(nets))

def selected(protocol, destination, destination_port, *, endpoint,
             ready, lan, local=False, paused=False, feed=(),
             local_networks=(), foreign_routes=()):
    """Reference first-packet classifier, not a RouterOS API driver.

    Caller must provide positively verified LAN ingress and route ownership.
    Return False for ordinary routing, or unavailable/non-admitted VPN path.
    The real implementation must fence unready/withdrawn admitted flows.
    """
    need(all(type(x) is bool for x in (ready, lan, local, paused)), 'STATE_TYPE')
    need(type(destination_port) is int and 0 <= destination_port <= 65535,
         'PORT_RANGE')
    dst = ip.IPv4Address(destination)
    if not ready or not lan or local or paused or protocol not in PROTOCOLS:
        return False
    if not dst.is_global or dst.is_multicast or any(
        dst in n for n in exclusions(endpoint, local_networks, foreign_routes)
    ):
        return False
    return destination_port in PORTS or any(
        dst in ip.IPv4Network(n, strict=True) for n in feed
    )

def intent():
    return {
        'schema': 1,
        'scope': 'all verified active managed v6/v7 routers including future enrollment',
        'address_family': 'IPv4',
        'protocols': list(PROTOCOLS),
        'destination_ports': list(PORTS),
        'selection': 'existing eligible prefix OR direct destination-port match',
        'application_filter': False,
        'learn_destination_ips': False,
        'persist_observed_destination_ips': False,
        'static_infrastructure_exclusions': True,
        'connection_tracking': 'ephemeral; original direction only for new admission',
        'required_layers': [
            'RouterOS v7 journal, route table, exact WAN/LAN proof, WG allowed-address and FastTrack exclusion',
            'RouterOS v6 journal, marked route, exact WAN/LAN proof and PPP',
            'VPS v7/v6 bound peer lease and port admission, established reply and NAT',
            'VPS directional flowtable ingress fence; port-only flows not offloaded until proven',
            'withdrawal, pause, retire, reboot, backup, recovery, future enrollment',
        ],
        'live_activation': False,
    }

if __name__ == '__main__':
    print('R81_25_PORT_POLICY_INTENT='+json.dumps(intent(),sort_keys=True))
    print('RESULT=R81_25_PORT_POLICY_SPEC_ONLY')
