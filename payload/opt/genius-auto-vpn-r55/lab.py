"""Run only inside disposable veth-only namespaces; no production traffic."""
import os, sys, time, socket, subprocess, secrets
from gate import texts
from host_executor import HostLab

def run(*a,check=True):return subprocess.run(a,check=check,timeout=15,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
def net(ns,*a):return run('ip','-n',ns,*a)
def proc(ns,*a):return subprocess.Popen(['ip','netns','exec',ns,*a],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
ECHO='''import socket,select
s=[]
for a in ('11.1.0.1','11.2.0.1'):
 u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.bind((a,19048));s.append(u)
while True:
 for u in select.select(s,[],[],2)[0]:
  d,p=u.recvfrom(128);u.sendto(d,p)
'''
CLIENT='''import socket,sys,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((sys.argv[1],0));s.settimeout(.8)
d=sys.argv[2];s.connect((d,19048))
def check(want):
 try:s.send(b'R48');ok=s.recv(128)==b'R48'
 except (TimeoutError,OSError):ok=False
 if ok!=want:raise SystemExit(1)
check(sys.argv[3]=='yes')
if len(sys.argv)>4:time.sleep(float(sys.argv[4]));check(True)
'''
def main():
    if os.geteuid()!=0:raise SystemExit('ROOT_REQUIRED')
    t='g48-'+secrets.token_hex(5);c,h,d=(t+'-'+x for x in ('c','h','d'));made=[];echo=None
    try:
        for n in (c,h,d):run('ip','netns','add',n);made.append(n);net(n,'link','set','lo','up')
        # All link endpoints are created INSIDE the lab namespaces.
        net(h,'link','add','g-auto-v7','type','veth','peer','name','client0','netns',c)
        net(h,'link','add','__R81_WAN__','type','veth','peer','name','dest0','netns',d)
        for n,ifc,addresses in ((c,'client0',['10.253.246.2/24','10.253.246.3/24']),(h,'g-auto-v7',['10.253.246.1/24']),(h,'__R81_WAN__',['192.0.2.1/30']),(d,'dest0',['192.0.2.2/30'])):
            for a in addresses:net(n,'addr','add',a,'dev',ifc)
            net(n,'link','set',ifc,'up')
        for p in ('11.1.0.1','11.2.0.1'):
            net(d,'addr','add',p+'/32','dev','lo');net(h,'route','add',p+'/32','via','192.0.2.2');net(c,'route','add',p+'/32','via','10.253.246.1')
        run('ip','netns','exec',h,'sysctl','-qw','net.ipv4.ip_forward=1')
        for n in (c,h,d):
            if net(n,'route','show','default').stdout.strip():raise ValueError('LAB_DEFAULT_ROUTE')
        a=HostLab(h);a.apply(texts('__R81_WAN__')[1]);echo=proc(d,sys.executable,'-c',ECHO);time.sleep(.5)
        def test(src,dest,want,hold=None):
            args=['ip','netns','exec',c,sys.executable,'-c',CLIENT,src,dest,'yes' if want else 'no']
            if hold:args.append(str(hold))
            run(*args)
        src1='10.253.246.2';src2='10.253.246.3';p1='11.1.0.1';p2='11.2.0.1';i='a'*64;j='b'*64
        a.create(i,src1);a.create(j,src2)
        test(src1,p1,False);test(src2,p2,False);print('EMPTY_PEER_SETS_DENY=PASS',flush=True)
        a.replace(i,[p1+'/32'],60);a.replace(j,[p2+'/32'],60)
        test(src1,p1,True);test(src2,p2,True);test(src1,p2,False);test(src2,p1,False);print('TWO_PEER_ADMISSION_ISOLATION=PASS',flush=True)
        a.replace(i,[p2+'/32'],60);test(src1,p2,True);test(src1,p1,False);test(src2,p2,True);print('PER_PEER_ATOMIC_REPLACE=PASS',flush=True)
        a.replace(i,[p1+'/32'],3);test(src1,p1,True,5);test(src1,p1,False);test(src2,p2,True);print('EXPIRED_NEW_DENY_ESTABLISHED_UDP_CONTINUES=PASS',flush=True)
        a.replace(j,[],60);test(src2,p2,False);print('PER_PEER_FENCE=PASS',flush=True)
    finally:
        if echo:
            echo.terminate()
            try:echo.wait(timeout=3)
            except subprocess.TimeoutExpired:echo.kill();echo.wait(timeout=3)
        bad=[]
        for n in reversed(made):
            if run('ip','netns','del',n,check=False).returncode:bad.append(n)
        if bad:raise RuntimeError('LAB_CLEANUP_REQUIRED: '+','.join(bad))
    print('RESULT=R48_ISOLATED_PEER_GATE_PASS')
if __name__=='__main__':main()
