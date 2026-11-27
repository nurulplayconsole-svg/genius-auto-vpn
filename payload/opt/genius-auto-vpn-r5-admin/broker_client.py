"""Unprivileged local client. No credentials or arbitrary command forwarding."""
import socket,json
SOCK='/run/genius-auto-vpn-r15/broker.sock'
def call(d):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(12);s.connect(SOCK);s.sendall(json.dumps(d,separators=(',',':')).encode()+b'\n')
        b=bytearray()
        while b'\n' not in b:
            x=s.recv(4096)
            if not x or len(b)+len(x)>65536:raise ValueError('Invalid broker response')
            b.extend(x)
        r=json.loads(b)
        if r.get('ok') is not True:raise ValueError('Enrollment rejected or unavailable')
        return r['data']
