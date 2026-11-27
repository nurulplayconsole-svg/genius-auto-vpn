"""Disposable namespace traffic generator. Only private benchmark addresses."""
import socket,sys,threading,time,struct
HOST='198.18.10.2';BAD='198.18.10.3';PORT=45751
TOKEN=b'GENIUS-R75-TEST-0000000000000000'
PUSH=b'GENIUS-R75-PUSH-0000000000000000'
assert len(TOKEN)==32

def sendall_echo(c):
    with c:
        while True:
            try:b=c.recv(4096)
            except OSError:return
            if not b:return
            c.sendall(b)

def server():
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.bind((HOST,PORT))
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((HOST,PORT));s.listen(5)
    remote=[None];lock=threading.Lock()
    def udp(sock,remember):
        while True:
            b,a=sock.recvfrom(4096)
            if remember:
                with lock:remote[0]=a
            sock.sendto(b,a)
    def tcp():
        while True:
            c,_=s.accept();threading.Thread(target=sendall_echo,args=(c,),daemon=True).start()
    bad=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);bad.bind((BAD,PORT))
    threading.Thread(target=udp,args=(u,True),daemon=True).start()
    threading.Thread(target=udp,args=(bad,False),daemon=True).start()
    threading.Thread(target=tcp,daemon=True).start()
    print('READY',flush=True)
    for line in sys.stdin:
        if line.strip()=='push':
            with lock:
                if remote[0]:u.sendto(PUSH,remote[0])
            print('PUSHED',flush=True)
        elif line.strip()=='quit':return

def client():
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.connect((HOST,PORT));u.settimeout(.35)
    def tcp_socket():
        sock=socket.socket();sock.settimeout(3);sock.connect((HOST,PORT));sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1);sock.settimeout(.8);return sock
    t=tcp_socket()
    bad=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);bad.connect((BAD,PORT));bad.settimeout(.35)
    print('READY',flush=True)
    seq=0
    for line in sys.stdin:
        op,_,n=line.strip().partition(' ');n=int(n or 1);count=0
        if op=='quit':return
        if op=='tcpreset':
            t.close();t=tcp_socket();count=1
        elif op=='recv':
            deadline=time.monotonic()+.7
            while time.monotonic()<deadline:
                try:
                    if u.recv(4096)==PUSH:count=1;break
                except OSError:pass
        else:
            c={'udp':u,'tcp':t,'bad':bad}[op]
            for _ in range(n):
                try:
                    seq+=1; payload=TOKEN[:24]+struct.pack('!Q',seq)
                    c.sendall(payload)
                    if op=='tcp':
                        b=b''
                        while len(b)<len(TOKEN):
                            v=c.recv(len(TOKEN)-len(b))
                            if not v:break
                            b+=v
                    else:b=c.recv(4096)
                    if b==payload:count+=1
                except OSError:pass
        print(f'COUNT={count}',flush=True)
if __name__=='__main__':
    {'server':server,'client':client}[sys.argv[1]]()
