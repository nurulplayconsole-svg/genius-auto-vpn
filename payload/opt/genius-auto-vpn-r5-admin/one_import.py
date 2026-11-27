"""Single-import management bootstrap, no private key persistence."""
import subprocess
from enrollment import public_key,plan
IFACE='genius-auto-vpn-r16'
TAG='GENIUS AUTO VPN R16 management only'
NAT_TAG='GENIUS-R64-WG-MASQUERADE'

def keypair():
    # No key in process arguments, files or stdout logs. wg is an absolute trusted binary.
    private=public_key(subprocess.check_output(['/usr/bin/wg','genkey'],timeout=3).decode().strip())
    public=public_key(subprocess.check_output(['/usr/bin/wg','pubkey'],input=(private+'\n').encode(),timeout=3).decode().strip())
    if private==public:raise ValueError('Invalid key pair')
    return private,public

def command(row,serverkey,private):
    private=public_key(private);p=plan(row,serverkey)
    if private in (p['server_public_key'],p['router_public_key']):raise ValueError('Invalid key')
    # The entire block is one paste; no existing interface or routes are overwritten.
    return '\n'.join((
        '{',
        ':if ([:len [/interface find where name="'+IFACE+'"]] != 0) do={:error "R16 interface already exists; stop"}',
        ':if ([:len [/ip address find where address="'+p['router_address']+'"]] != 0) do={:error "VPN address already exists; stop"}',
        ':if ([:len [/ip route find where dst-address="'+p['router_allowed_address']+'"]] != 0) do={:error "Gateway route already exists; stop"}',
        ':if ([:len [/ip firewall nat find where comment="'+NAT_TAG+'"]] != 0) do={:error "R64 NAT already exists; stop"}',
        ':do {',
        '/interface wireguard add name='+IFACE+' mtu=1420 private-key="'+private+'" comment="'+TAG+'"',
        ':if ([/interface wireguard get [find where name="'+IFACE+'"] public-key] != "'+p['router_public_key']+'") do={:error "Key mismatch"}',
        '/ip address add address='+p['router_address']+' interface='+IFACE+' comment="'+TAG+'"',
        '/interface wireguard peers add interface='+IFACE+' public-key="'+p['server_public_key']+'" endpoint-address='+p['server_endpoint']+' endpoint-port='+str(p['server_port'])+' allowed-address='+p['router_allowed_address']+' persistent-keepalive=25s comment="'+TAG+'"',
        '/ip route add dst-address='+p['router_allowed_address']+' gateway='+IFACE+' comment="'+TAG+'"',
        ':local n [/ip firewall nat find]',
        ':if ([:len $n] > 0) do={/ip firewall nat add chain=srcnat out-interface='+IFACE+' action=masquerade comment="'+NAT_TAG+'" place-before=[:pick $n 0]} else={/ip firewall nat add chain=srcnat out-interface='+IFACE+' action=masquerade comment="'+NAT_TAG+'"}',
        '} on-error={',
        '/ip firewall nat remove [find where comment="'+NAT_TAG+'" and out-interface="'+IFACE+'" and chain=srcnat and action=masquerade]',
        '/ip route remove [find where dst-address="'+p['router_allowed_address']+'" gateway="'+IFACE+'" comment="'+TAG+'"]',
        '/ip address remove [find where interface="'+IFACE+'" comment="'+TAG+'"]',
        '/interface wireguard peers remove [find where interface="'+IFACE+'" comment="'+TAG+'"]',
        '/interface wireguard remove [find where name="'+IFACE+'" comment="'+TAG+'"]',
        ':error "R16 setup failed; review router and panel"',
        '}',
        ':put "GENIUS management VPN configured; check panel handshake"',
        '}', '' ))
