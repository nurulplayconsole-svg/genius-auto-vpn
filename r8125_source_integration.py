#!/usr/bin/env python3
"""R81.25H: candidate host lifecycle qualification and read-only source drift check.

No RouterOS writes, production nft writes, configuration deployment, service
restart, network cutover, credential access, or backup publication.
"""
import ast,contextlib,hashlib,importlib,json,os,re,secrets,stat,subprocess,sys,tempfile
from pathlib import Path
import render_payload as render

HERE=Path(__file__).resolve().parent
G='4aac196eda67c504563b1b30a4313e5e0decf92f'
BASELINES=HERE/'r8125_source_baselines.json'

def emit(key,value):
    print('R81_25H_'+key+'='+json.dumps(value,sort_keys=True),flush=True)
def need(ok,code):
    if not ok:raise ValueError(code)
def run(*args,stdin=None,timeout=20):
    p=subprocess.run(args,input=stdin,text=True,capture_output=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if p.returncode:raise ValueError('COMMAND_'+Path(args[0]).name.upper()+'_'+str(p.returncode))
    return p.stdout
def digest(s):return hashlib.sha256(s).hexdigest()
def read_code(path):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<2_000_000,'SOURCE_FILE_SCOPE')
        return f.read()
def baseline_match(data,rawhash,wan):
    # Only exact marker substitution is allowed; no edit-distance matching.
    return digest(data)==rawhash or digest(data.replace(wan.encode(),b'__R81_WAN__'))==rawhash
def source():
    defaults=json.loads(run('/usr/sbin/ip','-j','-4','route','show','default'))
    devs={r.get('dev') for r in defaults}
    need(len(devs)==1,'SOURCE_WAN_REVIEW');wan=devs.pop()
    need(isinstance(wan,str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',wan),'SOURCE_WAN_REVIEW')
    spec=json.loads(BASELINES.read_text());need(spec['baseline']==G,'SOURCE_BASELINE')
    findings=[]
    for rel,rawhash in sorted(spec['files'].items()):
        p=Path('/')/rel
        try:data=read_code(p)
        except FileNotFoundError:findings.append({'path':rel,'status':'MISSING'});continue
        findings.append({'path':rel,'status':'EXACT' if baseline_match(data,rawhash,wan) else 'DRIFT','sha256':digest(data)})
    units={}
    for unit in ('genius-auto-vpn-r55.service','genius-r71-route.service','genius-r77-fastpath.service','genius-r81-fastpath.service'):
        info=run('systemctl','show',unit,'-p','LoadState','-p','ActiveState','-p','ExecStart','-p','ExecStopPost')
        fields=dict(s.split('=',1) for s in info.splitlines() if '=' in s)
        scripts=sorted(set(re.findall(r'(?<![\w/-])(/opt/genius-[A-Za-z0-9_/.-]+\.py)(?=\s|;|$)',fields.get('ExecStart','')+' '+fields.get('ExecStopPost',''))))
        result={'load':fields.get('LoadState'),'active':fields.get('ActiveState'),'scripts':[]}
        for name in scripts:
            p=Path(name)
            try:data=read_code(p)
            except FileNotFoundError:result['scripts'].append({'path':name,'status':'MISSING'});continue
            tree=ast.parse(data)
            func=sorted(n.name for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)))
            val={'path':name,'sha256':digest(data),'functions':func[:100],
                 'candidate_baseline_match':baseline_match(data,spec['fast_controller'],wan) if 'fast' in unit else None}
            result['scripts'].append(val)
        units[unit]=result
    emit('SOURCE_CODE_COMPARISON',{'exact':sum(r['status']=='EXACT' for r in findings),'expected':len(findings),'files':findings})
    emit('SOURCE_SERVICE_BINDINGS',units)
    return all(r['status']=='EXACT' for r in findings) and any(
        s.get('candidate_baseline_match') for name,unit in units.items() if 'fast' in name and unit['active']=='active' for s in unit['scripts'])

class Isolated:
    """All nft calls target a random private namespace; no production adapter."""
    def __init__(self,ns,fast):
        self.ns,self.fast=ns,fast
    def cmd(self,*a,stdin=None):
        # port_host.reference is allowed only to create its own random
        # r8125-ref namespace and run nft in it.
        need(len(a)>3 and a[0]=='ip' and a[1]=='netns','REFERENCE_COMMAND')
        need((a[2] in ('add','del','exec')) and re.fullmatch(r'r8125-ref-[0-9a-f]{10}',a[3]),'REFERENCE_NAMESPACE')
        return run(*a,stdin=stdin)
    def ex(self,*a,stdin=None):
        return run('ip','netns','exec',self.ns,*a,stdin=stdin)
    def nft(self,*a,stdin=None):return self.ex('/usr/sbin/nft',*a,stdin=stdin)
    def rows(self,v):
        return json.loads(self.nft('-j','-s','list','table','inet',self.fast.TABLES[v]))['nftables']
    def apply(self,s):
        self.nft('-c','-f','-',stdin=s);self.nft('-f','-',stdin=s)
    def lock(self):return contextlib.nullcontext()
    def remove(self,v):
        _,ext=self.fast.split(self.rows(v))
        if ext:
            self.fast.ownership(v,ext,allow_detached=True,cleanup=True)
            self.apply(self.fast.deletion(v,ext));need(not self.fast.split(self.rows(v))[1],'FAST_REMOVAL')
        (self.fast.RUN/f'v{v}.json').unlink(missing_ok=True)
    def attach(self,v,devices,port):
        exp=self.fast.template(v,devices,port)
        self.apply(self.fast.draft(v,devices,port))
        _,actual=self.fast.split(self.rows(v))
        need(self.fast.exact(actual,exp),'FAST_REFERENCE_DRIFT')
        self.fast.write_state(v,{'version':v,'devices':{d:i for i,d in enumerate(devices,1)},'expected':exp,'handles':self.fast.handle_list(actual)})
def kernel():
    from r8122_lab import extract_runtime
    with tempfile.TemporaryDirectory(prefix='r8125h-',dir='/run') as tmp:
        tmp=Path(tmp);stage=tmp/'stage'
        render.render(HERE/'payload',stage,dict(wan='r81wan',public_ipv4='8.8.4.4',local_ipv4='198.18.10.1',
            wan_gateway='198.18.10.2',collector_url='https://cdn.geniusapps.store/collector/history.json',owner='labadmin',coexist=True))
        v7,batch,v6=extract_runtime(stage)
        sys.path.insert(0,str(stage/'opt/genius-fast77'))
        for name in ('fast77','port_host81','r8125_port_gate','r8125_port_policy'):
            sys.modules.pop(name,None)
        f=importlib.import_module('fast77');p=f._port
        need(Path(f.__file__).is_relative_to(stage) and Path(p.__file__).is_relative_to(stage),'RENDERED_MODULE_SCOPE')
        f.RUN=tmp/'fast';p.RUN=tmp/'port';f.LOCK=tmp/'lock'
        for v,devs,base,peers in (
            (7,['g-auto-v7'],v7+'\n'+batch,{'10.253.246.2':'g-auto-v7','10.253.246.3':'g-auto-v7'}),
            (6,['ppp0','ppp1'],v6,{'10.253.247.2':'ppp0','10.253.247.3':'ppp1'})):
            ns='r8125h-'+secrets.token_hex(5);run('ip','netns','add',ns)
            try:
                x=Isolated(ns,f)
                x.ex('ip','-batch','-',stdin=''.join(f'link add {d} type dummy\nlink set {d} up\n' for d in devs+['r81wan']))
                x.apply(base)
                old=p.canonical(x.rows(v),True)
                x.attach(v,devs,False)
                p.ensure(v,x);p.ensure(v,x) # idempotent create
                if v==6:
                    need(not f.split(x.rows(v))[1],'OLD_INGRESS_NOT_REMOVED')
                    x.attach(v,devs,True)
                else:need(f.split(x.rows(v))[1],'V7_FASTPATH_LOST')
                need(p.canonical(p.project(v,f.split(x.rows(v))[0]),True)==old,'BASE_GATE_CHANGED')
                p.replace(v,x,peers);need(p.coverage(v,p.elements(v,x))==peers,'LEASE_READBACK')
                keep=dict(list(peers.items())[:1]);p.prune(v,x,keep)
                need(p.coverage(v,p.elements(v,x))==keep,'WITHDRAWAL_READBACK')
                p.replace(v,x,{})
                need(not p.elements(v,x),'LEASE_CLOSE')
                p.close(v,x);p.close(v,x)
                need(not p.split(x.rows(v))[1],'PORT_CLEANUP')
                x.remove(v)
                need(p.canonical(x.rows(v),True)==old,'BASE_CLEANUP_DRIFT')
                emit('HOST_V'+str(v),{'create':'PASS','exact_base_projection':'PASS','lease_readback':'PASS','withdrawal':'PASS','cleanup':'PASS','prior_packet_lab':'NOT_REPEATED'})
            finally:run('ip','netns','del',ns)
def main():
    try:
        need(os.geteuid()==0,'ROOT_REQUIRED')
        emit('CANDIDATE_MANIFEST_FILES',len(render.check_payload(HERE/'payload')))
        matched=source()
        kernel()
        emit('SOURCE_BASELINE_MATCH',matched)
        print('RESULT=R81_25H_INTEGRATION_CHECK_PASS' if matched else 'RESULT=R81_25H_KERNEL_PASS_SOURCE_DRIFT_REVIEW')
        return 0 if matched else 2
    except Exception as e:
        # Error code only. No command output or production secret paths.
        message=str(e)
        emit('REVIEW',message if re.fullmatch(r'[A-Z0-9_]+',message) else type(e).__name__)
        print('RESULT=R81_25H_INTEGRATION_REVIEW')
        return 2
    finally:
        print('ROUTER_CONFIGURATION_WRITES=0\nPRODUCTION_FIREWALL_WRITES=0\nPRODUCTION_SERVICE_RESTARTS=0\nLIVE_ACTIVATION=NO')
if __name__=='__main__':raise SystemExit(main())
