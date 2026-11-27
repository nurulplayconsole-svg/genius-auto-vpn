#!/usr/bin/env python3
"""R75 isolated kernel Flowtable qualification. No host rules or customer routes."""
import contextlib, hashlib, ipaddress, json, os, re, secrets, selectors, shutil, signal, stat, subprocess, sys, tempfile, time
from pathlib import Path

HERE=Path(__file__).resolve().parent
LAB_GATE='r75_gate'; LAB_FAST='r75_fast'
WAN='ens4'; UNDER='underlay'; TARGET='198.18.10.2'; BAD='198.18.10.3'
MARK='0x52573501'
class Review(RuntimeError):pass

def need(ok,msg):
    if not ok:raise Review(msg)
def run(args,stdin=None,timeout=8):
    p=subprocess.run(args,input=stdin,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if p.returncode:raise Review('COMMAND_FAILED_'+Path(args[0]).name+'_'+str(p.returncode)+' '+re.sub(r'[A-Za-z0-9+/]{43}=|[a-f0-9]{48,64}', '[redacted]', p.stderr.strip())[:280])
    return p.stdout
def emit(key,v):
    print(key+'='+json.dumps(v,separators=(',',':')),flush=True)
def quoted(dev):
    need(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',dev),'INVALID_DEVICE')
    return '"'+dev+'"'
def gate_text(dev,peer):
    ipaddress.IPv4Address(peer);d=quoted(dev)
    return f"""table inet {LAB_GATE} {{
 set peers {{ type ipv4_addr; flags timeout; }}
 set targets {{ type ipv4_addr; flags timeout; }}
 counter slow_out {{}}
 counter slow_reply {{}}
 chain forward {{
  type filter hook forward priority -40; policy drop;
  iifname {d} oifname "{WAN}" ip saddr @peers ip daddr @targets meta l4proto {{ tcp, udp }} ct direction original ct state new ct mark 0 ct mark set {MARK} counter name slow_out accept
  iifname {d} oifname "{WAN}" ip saddr @peers ip daddr @targets meta l4proto {{ tcp, udp }} ct direction original ct state {{new,established}} ct mark {MARK} counter name slow_out accept
  iifname "{WAN}" oifname {d} ip daddr @peers ip saddr @targets meta l4proto {{ tcp, udp }} ct direction reply ct state established ct mark {MARK} counter name slow_reply accept
 }}
 chain natout {{
  type nat hook postrouting priority 94; policy accept;
  oifname "{WAN}" ip saddr {peer} ct direction original ct mark {MARK} masquerade
 }}
}}
add element inet {LAB_GATE} peers {{ {peer} timeout 600s }}
add element inet {LAB_GATE} targets {{ {TARGET} timeout 600s }}
"""
def fast_text(dev,oneway=False):
    d=quoted(dev);devices=d if oneway else d+', "'+WAN+'"'
    return f"""table inet {LAB_FAST} {{
 flowtable fast {{
  hook ingress priority 0; devices = {{ {devices} }}; counter;
 }}
 chain late {{
  type filter hook forward priority 100; policy accept;
  iifname {d} oifname "{WAN}" meta l4proto {{tcp,udp}} ct direction original ct state established ct mark {MARK} flow add @fast counter
 }}
}}
"""
def ingress_text(dev):
    d=quoted(dev)
    return f"""add chain inet {LAB_GATE} early {{ type filter hook ingress device {d} priority -10; policy accept; }}
add rule inet {LAB_GATE} early ip saddr != @peers drop
add rule inet {LAB_GATE} early ip daddr != @targets drop
"""
def expired_text():
    return f'flush set inet {LAB_GATE} targets\nadd element inet {LAB_GATE} targets {{ {TARGET} timeout 2s }}\n'
def reset_text(peer):
    ipaddress.IPv4Address(peer)
    return f'flush set inet {LAB_GATE} peers\nflush set inet {LAB_GATE} targets\nadd element inet {LAB_GATE} peers {{ {peer} timeout 600s }}\nadd element inet {LAB_GATE} targets {{ {TARGET} timeout 600s }}\n'

class Child:
    def __init__(self,p):
        self.p=p
    def line(self,timeout=35):
        with selectors.DefaultSelector() as s:
            s.register(self.p.stdout,selectors.EVENT_READ)
            need(bool(s.select(timeout)),'LAB_CHILD_TIMEOUT')
            line=self.p.stdout.readline().strip()
            need(bool(line),'LAB_CHILD_EXIT')
            return line
    def ask(self,command,timeout=35):
        self.p.stdin.write(command+'\n');self.p.stdin.flush()
        return self.line(timeout)
    def count(self,command,timeout=35):
        x=self.ask(command,timeout)
        need(re.fullmatch(r'COUNT=\d+',x),'LAB_CHILD_RESPONSE')
        return int(x.split('=')[1])

class Lab:
    def __init__(self,mode):
        self.mode=mode;self.token='r75'+secrets.token_hex(5);self.ns={};self.procs=[];self.clean=True
        self.temp=tempfile.TemporaryDirectory(prefix='genius-r75-',dir='/run')
        self.root=Path(self.temp.name)
    def __enter__(self):return self
    def __exit__(self,typ,val,tb):
        errors=[]
        # All descendants are restricted to namespaces we created. Never use
        # killall, pkill, host firewall operations or host interface commands.
        for _ in range(2):
            for role,name in list(self.ns.items()):
                try:
                    nsfile=Path('/run/netns')/name
                    inode=nsfile.stat().st_ino
                    for line in run(['ip','netns','pids',name]).splitlines():
                        pid=int(line)
                        try:
                            fd=os.pidfd_open(pid)
                            try:
                                if (Path('/proc')/str(pid)/'ns/net').stat().st_ino==inode:
                                    signal.pidfd_send_signal(fd,signal.SIGTERM if _==0 else signal.SIGKILL)
                            finally:os.close(fd)
                        except (ProcessLookupError,FileNotFoundError):pass
                except (OSError,ValueError,Review,subprocess.TimeoutExpired) as e:errors.append(type(e).__name__)
            time.sleep(.4)
        for p in self.procs:
            try:p.wait(timeout=2)
            except subprocess.TimeoutExpired:errors.append('PROCESS_REMAINS')
        for name in reversed(list(self.ns.values())):
            try:
                need(not run(['ip','netns','pids',name]).strip(),'NAMESPACE_PROCESS_REMAINS')
                run(['ip','netns','del',name])
            except Exception as e:errors.append(type(e).__name__)
        if errors:
            # Keep the lab directories if namespace cleanup was incomplete.
            self.temp._finalizer.detach()
            emit('R75_CLEANUP_REVIEW',{'namespaces':list(self.ns.values()),'errors':errors,'directory':str(self.root)})
            raise Review('LAB_CLEANUP_REVIEW')
        self.temp.cleanup()
        emit('R75_ISOLATED_CLEANUP',self.mode)
    def ip(self,role,*args):return run(['ip','-n',self.ns[role],*args])
    def ex(self,role,*args,stdin=None,timeout=8):return run(['ip','netns','exec',self.ns[role],*args],stdin,timeout)
    def start(self,role,*args,pipe=False,log=None):
        kw={'stdin':subprocess.PIPE,'stdout':subprocess.PIPE,'stderr':subprocess.DEVNULL,'text':True,'bufsize':1} if pipe else {'stdin':subprocess.DEVNULL,'stdout':log or subprocess.DEVNULL,'stderr':subprocess.STDOUT}
        p=subprocess.Popen(['ip','netns','exec',self.ns[role],*args],start_new_session=True,**kw)
        self.procs.append(p)
        return Child(p) if pipe else p
    def nft(self,text):
        self.ex('edge','nft','-c','-f','-',stdin=text)
        self.ex('edge','nft','-f','-',stdin=text)
    def setup(self):
        for role in ('edge','router','wan'):
            name=self.token+'-'+role
            run(['ip','netns','add',name]);self.ns[role]=name
            self.ip(role,'link','set','lo','up')
        emit('R75_LAB_NAMESPACES',list(self.ns.values()))
        self.ip('edge','link','add',WAN,'type','veth','peer','name','uplink','netns',self.ns['wan'])
        self.ip('edge','link','add',UNDER,'type','veth','peer','name',UNDER,'netns',self.ns['router'])
        for role,dev,addr in [('edge',WAN,'198.18.10.1/24'),('wan','uplink',TARGET+'/24'),('edge',UNDER,'198.18.11.1/24'),('router',UNDER,'198.18.11.2/24')]:
            self.ip(role,'addr','add',addr,'dev',dev);self.ip(role,'link','set',dev,'up')
        self.ip('wan','addr','add',BAD+'/24','dev','uplink')
        self.ex('edge','sysctl','-w','net.ipv4.ip_forward=1')
        self.ex('edge','sysctl','-w','net.ipv4.conf.all.rp_filter=0')
        self.ex('edge','sysctl','-w','net.ipv4.conf.default.rp_filter=0')
    def wireguard(self):
        dev='labwg';server,peer='10.253.246.1','10.253.246.2'
        pub={}
        for role in ('edge','router'):
            key=run(['wg','genkey']).strip();p=self.root/(role+'.key');p.write_text(key+'\n');p.chmod(0o600)
            pub[role]=run(['wg','pubkey'],key+'\n').strip()
            self.ip(role,'link','add',dev,'type','wireguard')
            self.ex(role,'wg','set',dev,'private-key',str(p),'listen-port','51826')
        self.ex('edge','wg','set',dev,'peer',pub['router'],'allowed-ips',peer+'/32','endpoint','198.18.11.2:51826')
        self.ex('router','wg','set',dev,'peer',pub['edge'],'allowed-ips',server+'/32,198.18.10.0/24','endpoint','198.18.11.1:51826')
        for role,a in [('edge',server),('router',peer)]:
            self.ip(role,'addr','add',a+'/32','dev',dev);self.ip(role,'link','set',dev,'up')
        self.ip('edge','route','add',peer+'/32','dev',dev)
        self.ip('router','route','add','198.18.10.0/24','dev',dev)
        return dev,peer
    def ppp(self):
        """Actual xl2tpd CHAP session using isolated mount + network namespaces."""
        local,peer='10.253.247.1','10.253.247.2';pw=secrets.token_hex(24)
        for role in ('edge','router'):
            d=self.root/role;d.mkdir();(d/'ppp').mkdir();(d/'run').mkdir();(d/'run'/'lock').mkdir()
            # Mount private /etc/ppp and /run before launching daemon. The
            # production CHAP files, hooks, PID files, sockets are inaccessible.
            (d/'ppp'/'options').write_text('')
            (d/'ppp'/'pap-secrets').write_text('')
            (d/'ppp'/'chap-secrets').write_text(f'labclient labserver "{pw}" {peer}\n')
            base='nodefaultroute\nnodefaultroute6\nnoproxyarp\nnoktune\nnoipv6\nnomppe\nnoccp\nnodeflate\nnobsdcomp\nnovj\nmtu 1400\nmru 1400\n'
            auth=('auth\nrequire-chap\nrefuse-pap\nrefuse-mschap\nrefuse-mschap-v2\nrefuse-eap\nname labserver\n' if role=='edge' else 'noauth\nnoipdefault\nipcp-accept-local\nipcp-accept-remote\nname labclient\nremotename labserver\nrefuse-pap\nrefuse-mschap\nrefuse-mschap-v2\nrefuse-eap\n')
            (d/'run'/'pppopt').write_text(auth+base)
            conf='[global]\nlisten-addr = '+('198.18.11.1' if role=='edge' else '198.18.11.2')+'\nport = 1701\nipsec saref = no\n'
            if role=='edge':conf+=f'[lns default]\nassign ip = no\nlocal ip = {local}\nrequire chap = yes\nrefuse pap = yes\nrequire authentication = yes\npppoptfile = /run/pppopt\nlength bit = yes\nexclusive = no\n'
            else:conf+=f'[lac lab]\nlns = 198.18.11.1\npppoptfile = /run/pppopt\nlength bit = yes\n'
            (d/'run'/'xl2tpd.conf').write_text(conf)
            wrapper=HERE/'l2tp_isolated.sh'
            with (d/'log').open('w') as log:
                self.start(role,'unshare','--mount','--propagation','private','/bin/sh',str(wrapper),str(d),str(Path('/proc/self/ns/mnt').stat().st_ino),str((Path('/run/netns')/self.ns[role]).stat().st_ino),log=log)
            end=time.monotonic()+8
            while time.monotonic()<end:
                p=d/'run'/'control'
                if p.exists() and stat.S_ISFIFO(p.stat().st_mode):break
                time.sleep(.2)
            else:raise Review('LAB_L2TP_CONTROL_NOT_READY')
        p=self.root/'router'/'run'/'control'
        fd=os.open(p,os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
        try:os.write(fd,b'c lab\n')
        finally:os.close(fd)
        end=time.monotonic()+40
        while time.monotonic()<end:
            devs={}
            for role,a,b in [('edge',local,peer),('router',peer,local)]:
                rows=json.loads(self.ip(role,'-j','-4','addr','show'))
                hits=[x['ifname'] for x in rows if re.fullmatch('ppp[0-9]+',x['ifname']) and any(y.get('local')==a and y.get('peer',y.get('address'))==b for y in x.get('addr_info',[]))]
                if len(hits)==1:devs[role]=hits[0]
            if len(devs)==2:break
            time.sleep(.4)
        else:raise Review('LAB_L2TP_PPP_NEGOTIATION_REVIEW')
        self.ip('router','route','add','198.18.10.0/24','dev',devs['router'])
        emit('R75_L2TP_PPP_CONNECTED',True)
        return devs['edge'],peer
    def count(self):
        out=[]
        for name in ('slow_out','slow_reply'):
            rows=json.loads(self.ex('edge','nft','-j','list','counter','inet',LAB_GATE,name))['nftables']
            vals=[x['counter']['packets'] for x in rows if x.get('counter',{}).get('name')==name]
            need(len(vals)==1 and type(vals[0]) is int,'LAB_COUNTER')
            out.append(vals[0])
        return out
    def traffic(self,c,n):
        a=self.count();udp=c.count(f'udp {n}',90);b=self.count();tcp=c.count(f'tcp {n}',90);z=self.count()
        return {'udp_echo':udp,'tcp_echo':tcp,'slow_out':z[0]-a[0],'slow_reply':z[1]-a[1],'udp_slow_out':b[0]-a[0],'udp_slow_reply':b[1]-a[1],'tcp_slow_out':z[0]-b[0],'tcp_slow_reply':z[1]-b[1],'messages_each':n}
    def fenced(self,c,s):
        u=c.count('udp 3');need(s.ask('push')=='PUSHED','PUSH');back=c.count('recv')
        return {'outbound_echo':u,'inbound_push':back,'tcp_echo':c.count('tcp 1')}
    def case(self):
        self.setup()
        dev,peer=self.wireguard() if self.mode=='wireguard' else self.ppp()
        self.nft(gate_text(dev,peer))
        s=self.start('wan',sys.executable,'-u',str(HERE/'echo_lab.py'),'server',pipe=True);need(s.line()=='READY','ECHO_SERVER')
        # Ensure the tunnel is negotiated and routing works before opening TCP.
        c=self.start('router',sys.executable,'-u',str(HERE/'echo_lab.py'),'client',pipe=True);need(c.line()=='READY','ECHO_CLIENT')
        baseline=self.traffic(c,40);need(baseline['udp_echo']==40 and baseline['tcp_echo']==40 and baseline['slow_out']>=80 and baseline['slow_reply']>=80,'BASELINE_TRAFFIC')
        need(c.count('bad 3')==0,'UNAUTHORIZED_TARGET')
        emit('R75_'+self.mode.upper()+'_BASELINE',baseline)
        def attempt(oneway):
            label='ONEWAY' if oneway else 'BOTH'
            try:self.nft(fast_text(dev,oneway))
            except Review as e:
                emit('R75_'+self.mode.upper()+'_'+label,{'status':'FLOWTABLE_UNSUPPORTED_OR_REVIEW','reason':str(e)[:160]});return
            try:
                # Existing established flows and new flow additions are both
                # tested; warmup before comparing slow-path packet counters.
                warm=self.traffic(c,12);need(warm['udp_echo']==12 and warm['tcp_echo']==12,'FAST_WARMUP')
                after=self.traffic(c,80);need(after['udp_echo']==80 and after['tcp_echo']==80,'FAST_TRAFFIC')
                need(c.count('bad 3')==0,'FAST_UNAUTHORIZED_TARGET')
                emit('R75_'+self.mode.upper()+'_'+label,after)
                # Actual kernel lease timeout while flow remains established.
                self.nft(expired_text());time.sleep(3.2)
                fence=self.fenced(c,s);emit('R75_'+self.mode.upper()+'_'+label+'_EXPIRED',fence)
                self.nft(reset_text(peer))
                need(c.count('tcpreset')==1,'TCP_RESET')
                need(c.count('udp 12')==12 and c.count('tcp 12')==12,'FAST_PEER_REWARM')
                self.nft(f'flush set inet {LAB_GATE} peers\n')
                revoked=self.fenced(c,s);emit('R75_'+self.mode.upper()+'_'+label+'_REVOKED',revoked)
            finally:
                self.nft(f'delete table inet {LAB_FAST}\n')
            need(self.fenced(c,s)=={'outbound_echo':0,'inbound_push':0,'tcp_echo':0},'DELETE_DID_NOT_RESTORE_GATE')
            self.nft(reset_text(peer))
            need(c.count('tcpreset')==1,'TCP_RECOVERY')
            need(c.count('udp 5')==5,'NORMAL_PATH_RECOVERY')
            if oneway:
                need(fence==revoked=={'outbound_echo':0,'inbound_push':0,'tcp_echo':0},'DIRECTIONAL_GATE_BYPASS')
                emit('R75_'+self.mode.upper()+'_DIRECTIONAL_RESULT',{'observed_fastpath':after['slow_out']<80,'reply_still_slow':after['slow_reply']>=160,'lease_gate_test':'PASS','production_enabled':False})
            else:
                emit('R75_'+self.mode.upper()+'_BIDIRECTIONAL_RESULT',{'observed_fastpath':after['slow_out']<80 and after['slow_reply']<80,'lease_bypass_observed':bool(any(fence.values())),'revocation_bypass_observed':bool(any(revoked.values())),'production_enabled':False})
        attempt(False)
        self.nft(ingress_text(dev))
        attempt(True)
        # Actual revocation of peer lease with same verified ingress gate.
        self.nft(f'flush set inet {LAB_GATE} peers\n')
        need(self.fenced(c,s)=={'outbound_echo':0,'inbound_push':0,'tcp_echo':0},'PEER_FENCE')
        emit('R75_'+self.mode.upper()+'_LAB_COMPLETE',True)

def main():
    need(os.geteuid()==0,'ROOT_REQUIRED');os.umask(0o077)
    for x in ('ip','nft','wg','xl2tpd','pppd','sysctl','unshare','mount'):
        need(shutil.which(x),'REQUIRED_TOOL_MISSING:'+x)
    need(Path('/dev/ppp').is_char_device(),'PPP_DEVICE_REQUIRED')
    before=Path('/proc/self/ns/net').stat().st_ino
    signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    emit('R75_PRODUCTION_NAMESPACED_LAB_ONLY',True)
    emit('R75_KERNEL',os.uname().release)
    outcomes={}
    for mode in ('wireguard','l2tp'):
        try:
            with Lab(mode) as lab:lab.case()
            outcomes[mode]='COMPLETE'
        except (Review,subprocess.SubprocessError,OSError,ValueError) as e:
            outcomes[mode]='REVIEW'
            emit('R75_'+mode.upper()+'_REVIEW',str(e)[:280])
            if 'CLEANUP_REVIEW' in str(e):break
    need(Path('/proc/self/ns/net').stat().st_ino==before,'HOST_NAMESPACE_CHANGED')
    emit('R75_RESULTS',outcomes)
    print('PRODUCTION_FASTTRACK=NOT_ENABLED\nROUTER_CONFIGURATION_WRITES=0\nPRODUCTION_FIREWALL_WRITES=0',flush=True)
    print('RESULT=R75_ISOLATED_FASTPATH_QUALIFICATION_COMPLETE' if set(outcomes.values())=={'COMPLETE'} and len(outcomes)==2 else 'RESULT=R75_ISOLATED_FASTPATH_REVIEW',flush=True)
if __name__=='__main__':
    try:main()
    except (Review,OSError,ValueError,subprocess.SubprocessError) as e:print('RESULT=R75_PREFLIGHT_REVIEW '+str(e)[:250],flush=True);raise SystemExit(1)
