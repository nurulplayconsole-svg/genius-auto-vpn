"""RouterOS v7 management-only bootstrap preview. No live mutations, secrets or API."""
from enrollment import plan, name, public_key, GATEWAY
IFACE='genius-auto-vpn'

def key_setup(version):
    if str(version)!='7': raise ValueError('RouterOS v7 required')
    # A new WireGuard interface generates its own private key. Never print it.
    return (':if ([:len [/interface wireguard find where name="'+IFACE+'"]] != 0) do={:error "Interface already exists; review before import"}\n'
            '/interface wireguard add name='+IFACE+' mtu=1420 comment="GENIUS AUTO VPN management only"\n'
            ':put [/interface wireguard get [find where name="'+IFACE+'"] public-key]\n')

def config_preview(row,serverkey,version='7'):
    if str(version)!='7': raise ValueError('RouterOS v7 required')
    p=plan(row,serverkey)
    # No user-controlled name enters the script. Public keys and IPs are validated by plan().
    return '\n'.join((
        '# REVIEW ONLY — requires provisioned server peer and router route/firewall preflight.',
        ':if ([:len [/interface wireguard find where name="'+IFACE+'"]] != 1) do={:error "Expected local WireGuard interface"}',
        ':if ([/interface wireguard get [find where name="'+IFACE+'"] public-key] != "'+p['router_public_key']+'") do={:error "Router key mismatch"}',
        ':if ([:len [/interface wireguard peers find where interface="'+IFACE+'"]] != 0) do={:error "Existing peer; review required"}',
        ':if ([:len [/ip address find where interface="'+IFACE+'"]] != 0) do={:error "Existing address; review required"}',
        '/ip address add address='+p['router_address']+' interface='+IFACE+' comment="GENIUS AUTO VPN management only"',
        '/interface wireguard peers add interface='+IFACE+' public-key="'+p['server_public_key']+'" endpoint-address='+p['server_endpoint']+' endpoint-port='+str(p['server_port'])+' allowed-address='+p['router_allowed_address']+' persistent-keepalive=25s comment="GENIUS AUTO VPN management only"',
        '/ip route add dst-address='+GATEWAY+'/32 gateway='+IFACE+' comment="GENIUS AUTO VPN management only"',
        '# No API service, firewall, NAT, default route or application policy changes.',
        '' ))
