#!/usr/bin/env python3
"""R81.15: update only future v6 enrollment commands; existing VPNs untouched."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import time

PATH=Path('/opt/genius-l2tp-r70/fleet.py')
BEFORE='285026323c882f198bd33d4e3db3fe946b4bc51254d796d847ffc8a5004bc326'
AFTER='f51089ff952f0b2b076503a38c2956c13cf83c802003d54c584b8b7bcee7b895'
BROKER='genius-r70-v6.service'
SOCKET='genius-r70-v6.socket'

BUILDER='def commands(n,pw):\n    need(re.fullmatch(\'[a-f0-9]{64}\',pw) is not None,\'SECRET_FORMAT\')\n    addr=peer(n);name=iface(n);scheduler=DNS_SCHED+\'-\'+str(n)\n    a=\'\'\'{\n:if ([:len [/system scheduler find where name="\'\'\'+scheduler+\'\'\'"]] != 0) do={:error "R81_DNS_SCHED_EXISTS"};\n:if ([:len [/interface find where name="\'\'\' + name + \'\'\'"]] != 0) do={:error "R70_INTERFACE_EXISTS"};\n:if ([:len [/ip address find where address="\'\'\' + addr + \'\'\'/32"]] != 0) do={:error "R70_ADDRESS_EXISTS"};\n:foreach r in=[/ip route find] do={:local d [/ip route get $r dst-address]; :if (([:tostr $d] != "0.0.0.0/0") && (([:toip "\'\'\' + LOCAL + \'\'\'"] in $d) || ([:toip "\'\'\' + addr + \'\'\'"] in $d))) do={:error "R70_ROUTE_OVERLAP"}; };\n:put "R70_PRECHECK_OK";\n}\'\'\'\n    # RouterOS v6 connect-to is numeric. Resolve once, then a narrowly\n    # scoped periodic scheduler updates only this exact owned L2TP client.\n    script=\':do { :local x [/interface l2tp-client find where name="genius-l2tp-r70" and comment="GENIUS-R70-L2TP" and user="genius-r70-@SLOT@"]; :if ([:len $x] != 1) do={ :error "R81_DNS_BINDING"; }; :if ([/interface l2tp-client get $x disabled] = true) do={ :error "R81_DNS_DISABLED"; }; :local p [:resolve "bgp.geniusapps.store"]; :if ([:typeof $p] != "ip") do={ :error "R81_DNS_IPV4"; }; :if (($p in 0.0.0.0/8) || ($p in 10.0.0.0/8) || ($p in 100.64.0.0/10) || ($p in 127.0.0.0/8) || ($p in 169.254.0.0/16) || ($p in 172.16.0.0/12) || ($p in 192.0.0.0/24) || ($p in 192.0.2.0/24) || ($p in 192.168.0.0/16) || ($p in 198.18.0.0/15) || ($p in 198.51.100.0/24) || ($p in 203.0.113.0/24) || ($p in 224.0.0.0/3)) do={ :error "R81_DNS_NONPUBLIC"; }; :if ([/interface l2tp-client get $x connect-to] != $p) do={ /interface l2tp-client set $x connect-to=$p; }; :local y [/system scheduler find where name="genius-r81-l2tp-dns-@SLOT@"]; :if ([:len $y] = 1) do={ :if ([/system scheduler get $y run-count] < 3) do={ :log info "GENIUS-R81-DNS-OK-@SLOT@"; }; }; } on-error={ :log warning "GENIUS-R81-DNS-RETRY-@SLOT@"; }\'.replace(\'@SLOT@\',str(n))\n    quoted=\'"\'+script.replace(\'\\\\\',\'\\\\\\\\\').replace(\'"\',\'\\\\"\').replace(\'$\',\'\\\\$\')+\'"\'\n    b=\'\'\'{\n:local remote [:resolve "\'\'\'+DOMAIN+\'\'\'"];\n:if ($remote != [:toip "\'\'\'+PUBLIC+\'\'\'"]) do={:error "R81_DNS_REVIEW"};\n/system scheduler add name="\'\'\'+scheduler+\'\'\'" interval=1m start-time=00:00:00 policy=read,write,test on-event=\'\'\'+quoted+\'\'\' comment="GENIUS-R81-L2TP-DNS";\n/interface l2tp-client add name=\'\'\'+name+\'\'\' connect-to=$remote\'\'\'+\'\'\' user=\'\'\'+login(n)+\'\'\' password="\'\'\'+pw+\'\'\'" use-ipsec=no allow=chap profile=default add-default-route=no use-peer-dns=no max-mtu=1400 max-mru=1400 disabled=no comment="GENIUS-R70-L2TP";\n:put "R70_L2TP_CLIENT_CREATED";\n}\'\'\'\n    # User asked three blocks historically; third is read-only status, no API or routing edits.\n    c=\'\'\'{\n:delay 5s;\n/interface l2tp-client print where name="\'\'\'+name+\'\'\'";\n:put "R70_CHECK_VPN_STATUS";\n}\'\'\'\n    return [a,b,c]\n'

class Review(Exception):pass
def need(ok,why):
    if not ok:raise Review(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def patch(raw):
    need(digest(raw)==BEFORE,'SOURCE_BASELINE')
    s=raw.decode()
    old="UNIT='genius-r70-l2tp.service'"
    need(s.count(old)==1 and s.count('def commands(')==1 and s.count('def issue(')==1,'SOURCE_SHAPE')
    s=s.replace(old,"DOMAIN='bgp.geniusapps.store'; DNS_SCHED='genius-r81-l2tp-dns'\n"+old)
    s=s[:s.index('def commands(')]+BUILDER+s[s.index('def issue('):]
    b=s.encode();need(digest(b)==AFTER,'PATCH_DIGEST')
    compile(b,str(PATH),'exec')
    return b
def run(*a):
    p=subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
    need(p.returncode==0,'COMMAND_'+Path(a[0]).name.upper().replace('-','_'))
    return p.stdout
def active(unit):
    return subprocess.run(['systemctl','is-active','--quiet',unit],capture_output=True,timeout=10).returncode==0
def health():
    for u in (SOCKET,'genius-r70-l2tp.service','genius-r71-route.timer','genius-auto-vpn-r55.service','genius-auto-vpn-r8-v7.service','genius-r77-fastpath.service'):
        need(active(u),'BASELINE_SERVICE_INACTIVE')
    # Query only the panel-authorized read-only broker status. Never print rows or secrets.
    code=r"""import socket,json
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
    s.settimeout(12)
    s.connect('/run/genius-r70-v6.sock')
    s.sendall(b'{"op":"status"}\n')
    f=s.makefile('rb')
    raw=f.readline(131073)
    d=json.loads(raw)
    assert d.get('ok') is True
"""
    last=None
    for _ in range(5):
        try:run('runuser','-u','geniusautovpn5','--','python3','-B','-c',code);return
        except Review as e:last=e;time.sleep(1)
    raise last
def write(raw,st):
    fd,tmp=tempfile.mkstemp(prefix='.r81-fleet-',dir=PATH.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchown(f.fileno(),st.st_uid,st.st_gid)
            os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode))
            f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(tmp,PATH)
        d=os.open(PATH.parent,os.O_DIRECTORY);os.fsync(d);os.close(d)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)
def main():
    a=argparse.ArgumentParser();a.add_argument('--apply',action='store_true');args=a.parse_args()
    os.umask(0o077);need(os.geteuid()==0,'ROOT_REQUIRED')
    fd=os.open('/run/lock/genius-r81-v6-enrollment.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    st=PATH.lstat();need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'SOURCE_MODE')
    raw=PATH.read_bytes();new=raw if digest(raw)==AFTER else patch(raw)
    need({x[4][0] for x in socket.getaddrinfo('bgp.geniusapps.store',None,socket.AF_INET,socket.SOCK_STREAM)}=={'34.2.142.71'},'DNS_MISMATCH')
    health()
    if not args.apply:print('RESULT=R81_V6_ENROLLMENT_PREFLIGHT_PASS');return
    if raw==new:print('RESULT=R81_V6_ENROLLMENT_ALREADY_INSTALLED');return
    backup=Path(tempfile.mkdtemp(prefix='genius-r81-v6-enrollment.',dir='/root'))
    (backup/'fleet.py').write_bytes(raw)
    print('BACKUP='+str(backup),flush=True)
    try:
        need(PATH.read_bytes()==raw,'SOURCE_CHANGED')
        write(new,st)
        need(PATH.read_bytes()==new,'SOURCE_READBACK')
        run('systemctl','restart',BROKER)
        health()
    except Exception:
        if PATH.read_bytes()==new:
            write(raw,st);run('systemctl','restart',BROKER);health()
            print('R81_V6_ENROLLMENT_ROLLBACK=PASS')
        raise
    print('ROUTER_CONFIGURATION_WRITES=0')
    print('VPN_AND_ROUTING_SERVICES_RESTARTED=NO')
    print('V6_ENROLLMENT_BROKER_RESTARTED=YES')
    print('RESULT=R81_V6_DOMAIN_ENROLLMENT_PASS')
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print('RESULT=R81_V6_ENROLLMENT_REVIEW_'+(str(e) if isinstance(e,Review) else type(e).__name__))
        raise SystemExit(2) from None
