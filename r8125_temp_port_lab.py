#!/usr/bin/env python3
"""Temporary port add -> real isolated WG/PPP traffic -> exact removal.

Never writes deployed configuration or reaches an external IP. The listener,
client, nft state and configuration are synthetic and confined to the lab.
No admission changes on any enrolled production MikroTik.
"""
import importlib.util,json,os,re,signal,sys,tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import r8125_port_lab as labcode
import port_config81 as cfg
base=labcode.base
q=labcode.q
HERE=Path(__file__).resolve().parent
TEST=62001

def need(ok,reason):q.need(ok,reason)
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def plan_proof(planner,version,extra):
    draft=planner.intent(version,'a'*64,'10.253.246.2' if version==7 else '10.253.247.2',
                         labcode.ENDPOINT,[('bridge-test','192.168.100.0/24')],[])
    for proto in ('tcp','udp'):
        rules=[f for k,f in draft['resources'] if k=='MANGLE' and f['action']=='mark-connection' and f['protocol']==proto]
        ports=[int(p) for r in rules for p in r['dst-port'].split(',')]
        need(ports==sorted((*cfg.PORTS,*extra)),'TEMP_PORT_PLAN_RECONCILIATION')
        need(all(f['disabled']=='true' and f['in-interface']=='bridge-test' for f in rules),'TEMP_PORT_PLAN_SCOPE')
    return True

def exercise(version,guards,fast,host,planner):
    name='r8125-temp-'+str(version)
    with q.Lab(name) as lab:
        dev,peer=labcode.configure(lab,version,guards,fast)
        table=labcode.g.TABLES[version];lab.nft(labcode.g.lease(version,peer,dev,300))
        echo=lab.start('wan',sys.executable,'-u','-c',labcode.SERVER,json.dumps({
            **{ip:[TEST,3478] for ip in labcode.PUB},q.TARGET:[8080]}),pipe=True)
        need(echo.line()=='READY','TEMP_PORT_LISTENER')
        def rows(v):
            need(v==version,'TEST_VERSION')
            return json.loads(lab.ex('edge','nft','-j','-s','list','table','inet',table))['nftables']
        def extension():return host.split(rows(version))[1]
        def counters():
            rs=json.loads(lab.ex('edge','nft','-j','list','table','inet',table))['nftables']
            out={}
            for r in rs:
                x=r.get('rule',{});comment=x.get('comment')
                if comment in host.COMMENTS:
                    c=[e['counter']['packets'] for e in x.get('expr',[]) if isinstance(e.get('counter'),dict)]
                    need(len(c)==1,'TEMP_PORT_COUNTER')
                    out[comment]=c[0]
            need(set(out)==host.COMMENTS,'TEMP_PORT_COUNTERS')
            return out
        before=extension();host.check_count(before,version)
        d={'version':version,'expected':host.canonical(before),'confirmed':host.canonical(before,True)}
        initial=tuple(cfg.PORTS)
        # The real config append and exact host expansion code runs with
        # paths redirected exclusively to per-lab root-owned test files.
        path=lab.root/'temporary-port-policy.json'
        adapter=SimpleNamespace(rows=rows,apply=lab.nft)
        with patch.object(cfg,'PATH',path),patch.object(cfg,'pwd',SimpleNamespace(getpwnam=lambda _:SimpleNamespace(pw_uid=os.geteuid()))),patch.object(host,'RUN',lab.root/'temporary-host-journal'):
            need(tuple(cfg.current_ports())==initial,'TEMP_CONFIG_BASELINE')
            need(plan_proof(planner,version,()),'INITIAL_PLAN')
            denied_before=labcode.probe(lab,labcode.PUB,(TEST,),False)
            need(labcode.probe(lab,labcode.PUB,(3478,),True)==4,'BASE_PORT_BEFORE')
            need(labcode.probe(lab,(q.TARGET,),(8080,),True)==2,'PREFIX_BEFORE')
            added,duplicates=cfg.append(str(TEST));need(added==(TEST,) and not duplicates,'TEMP_PORT_APPEND')
            need(cfg.append(str(TEST))==((),(TEST,)),'TEMP_PORT_DUPLICATE')
            wanted=cfg.current_ports();need(set(wanted)==set(initial)|{TEST},'TEMP_PORT_CONFIG_READBACK')
            need(plan_proof(planner,version,(TEST,)),'TEMP_PORT_PLAN')
            host.save_state(version,d)
            host.expand(version,adapter,d,before,wanted)
            expanded=extension()
            need(host.canonical(expanded,True)==host.configured_projection(d['confirmed'],wanted),'TEMP_PORT_EXACT_APPEND')
            c1=counters()
            allowed=labcode.probe(lab,labcode.PUB,(TEST,),True)
            hold=lab.start('router',sys.executable,'-u','-c',labcode.HOLD,labcode.PUB[0],str(TEST),pipe=True)
            need(hold.line()=='READY' and hold.count('warm')==2,'TEMP_PORT_ESTABLISHED')
            c2=counters()
            need(c2['R8125-PORT-NEW']>c1['R8125-PORT-NEW'] and c2['R8125-PORT-BACK']>c1['R8125-PORT-BACK']
                 and c2['R8125-PORT-NAT']>c1['R8125-PORT-NAT'],'TEMP_PORT_REAL_TRAFFIC_COUNTERS')
            # Removal is intentionally a lab-only action. The deployed
            # production config is append-only and must not be shrunk here.
            lab.nft(f'delete element inet {table} {labcode.g.PORTSET} {{ {TEST} }}\n')
            need(host.canonical(extension(),True)==d['confirmed'],'TEMP_PORT_EXACT_REMOVE')
            path.unlink()
            need(tuple(cfg.current_ports())==initial and plan_proof(planner,version,()),'TEMP_PORT_CONFIG_RESTORED')
            need(hold.count('after_remove')==0,'TEMP_PORT_ESTABLISHED_REVOKED')
            denied_after=labcode.probe(lab,labcode.PUB,(TEST,),False)
            need(labcode.probe(lab,labcode.PUB,(3478,),True)==4,'BASE_PORT_AFTER')
            need(labcode.probe(lab,(q.TARGET,),(8080,),True)==2,'PREFIX_AFTER')
            q.emit('R81_TEMP_PORT_V'+str(version),{'temporary_port':TEST,'tcp_udp_denied_before':denied_before,
                'tcp_udp_real_echo_after_append':allowed,'established_reply_before_remove':2,'established_reply_after_remove':0,
                'tcp_udp_denied_after_remove':denied_after,'exact_set_and_rule_handles_restored':True,
                'base_port_and_prefix_preserved':True,'isolated_config_restored':True,'router_plan_proof':'PASS',
                'port_gate_packet_delta':{k:c2[k]-c1[k] for k in c1}})
    q.emit('R81_TEMP_PORT_V'+str(version)+'_CLEANUP','PASS')

def main():
    need(os.geteuid()==0,'ROOT_REQUIRED');os.umask(0o077)
    need(Path('/proc/1/ns/net').stat().st_ino==Path('/proc/self/ns/net').stat().st_ino,'HOST_NETWORK_REQUIRED')
    signal.signal(signal.SIGTERM,lambda *_:(_ for _ in ()).throw(KeyboardInterrupt()))
    need(TEST not in cfg.PORTS and TEST not in cfg.BLOCKED,'TEMP_PORT_COLLISION')
    q.WAN='r81wan'
    with tempfile.TemporaryDirectory(prefix='genius-r8125-temp-port-',dir='/run') as tmp:
        stage=Path(tmp)/'root'
        base.render.render(HERE/'payload',stage,dict(wan=q.WAN,public_ipv4=labcode.ENDPOINT,
            local_ipv4='198.18.10.1',wan_gateway=q.TARGET,
            collector_url='https://cdn.geniusapps.store/collector/history.json',owner='labadmin',coexist=True))
        guards=base.extract_runtime(stage)
        fdir=stage/'opt/genius-fast77'
        fast=load('temp_lab_fast',fdir/'fast77.py')
        host=load('temp_lab_host',fdir/'port_host81.py')
        planner=load('temp_lab_planner',fdir/'r8125_router_intent.py')
        for version in (7,6):exercise(version,guards,fast,host,planner)
    print('PRODUCTION_PORT_CONFIGURATION_WRITES=0; PRODUCTION_ROUTER_WRITES=0; SERVICE_RESTARTS=0',flush=True)
    print('RESULT=R81_TEMPORARY_PORT_REAL_ISOLATED_TRAFFIC_ADD_REMOVE_PASS',flush=True)
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        reason=str(e)
        print('RESULT=R81_TEMPORARY_PORT_REVIEW_'+(reason if re.fullmatch('[A-Z0-9_]{1,100}',reason) else type(e).__name__),flush=True);sys.exit(2)
