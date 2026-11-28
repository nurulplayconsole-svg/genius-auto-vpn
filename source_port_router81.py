#!/usr/bin/env python3
"""R81.25G live RouterOS readback or explicit disabled resource qualification.

Reuse the installed, identity-bound API transports. Default is read-only;
--disabled-stage authorizes journaled disabled adds/removes only.
An ephemeral systemd worker has the established monitor UID/credential.
Do not emit router identity, credentials, addresses, routes or packet data.
"""
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

import r8125_router_intent as plan
import r8125_stage_transport as stageio

HERE=Path(__file__).resolve().parent
V7=Path('/opt/genius-auto-vpn-r55')
V6=Path('/opt/genius-l2tp-r70')
need=plan.need

def retry_lock(factory,seconds=45):
    """Enter an already-existing production lock; do not restart its owner."""
    @contextlib.contextmanager
    def cm():
        end=time.monotonic()+seconds
        while True:
            lock=factory()
            try:lock.__enter__();break
            except BlockingIOError:
                if time.monotonic()>=end:raise ValueError('CONTROLLER_BUSY') from None
                time.sleep(.3)
        try:yield
        finally:lock.__exit__(None,None,None)
    return cm()

def code(e):
    s=str(e)
    return s if re.fullmatch('[A-Z][A-Z0-9_]{0,100}',s) else type(e).__name__

def forbid_write(*_):
    raise ValueError('READ_ONLY_API_WRITE_REFUSED')

def scan_v7(expected,mode="read"):
    sys.path.insert(0,str(V7))
    import fleet_transport as ft
    if mode!='read':stageio.install_v7_exchange(ft)
    from production_router import Router
    from onboard67 import TOPO, rule_details
    import ownership_read as rd
    if not any(k=='R8125_LIST' for k,_,_ in rd.QUERIES):
        rd.QUERIES += (('R8125_LIST','/interface/list/member/print',
                        '=.proplist=interface,list,disabled,invalid,dynamic'),
                       ('R8125_IF_ID','/interface/print',
                        '=.proplist=.id,name,type,running,disabled'),
                       ('R8125_ADDR','/ip/address/print',
                        '=.proplist=.id,address,interface,comment,disabled,dynamic,invalid,actual-interface,network'))
    from durable_router_stage import Store
    from enrollment import PUBLIC_IPV4
    from reconcile import binding,inventory
    from r56_control import load as control
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    m,rt=ft.libraries()
    with retry_lock(rt.lock):
        snap=rt.snapshot()
        db=rt.STATE/'managed.sqlite3'
        m.private_file(db)
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5)) as conn:
            conn.row_factory=sqlite3.Row
            rows=[dict(r) for r in conn.execute('SELECT * FROM managed LIMIT 151')]
        inv=inventory(snap,rows,time.time())
        key=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'monitor-key').read_bytes()
        need(len(key)==32,'VAULT_KEY_SIZE')
        vault=SimpleNamespace(cipher=AESGCM(key))
        c=control()
        selected=[r for r in inv if r['ip'] in expected]
        need(set(r['ip'] for r in selected)==set(expected) and all(r['status']=='CANDIDATE' and (mode=='cleanup' or not c.get(r['binding'])) for r in selected),'V7_CURRENT_BINDINGS')
        saved=[(p,ft.prepare_saved(snap,rows,vault,p)) for p in selected]
    def one(pair):
        p,creds=pair
        diagnostics={}
        try:
            bid=p['binding'];d=rt.STATE/'r55-fleet'/bid
            need(d.is_dir() and (d/'r49-stage.lock').is_file(),'V7_EXISTING_JOURNAL')
            store=Store(d)
            with retry_lock(store.lock):
                j=store.load()
                if mode!='cleanup':need(j and j.get('state')=='OWNED' and j.get('pending') is None,'V7_JOURNAL_REVIEW')
                @contextlib.contextmanager
                def reader():
                    with ft.bound_saved(bid,creds,forbid_write) as values:yield values,None
                session=reader() if mode=='read' else stageio.v7_session(ft,bid,creds,d/'r8125-disabled-stage.json')
                with session as (values,stage):
                    peer,server,read,call,lists,connections,gen=values
                    if mode=='cleanup':return {'ready':True,'cleaned':True}
                    need((j['binding'],j['generation'],j['ip'])==(bid,gen,p['ip']) and binding(peer)[0]==bid,'V7_JOURNAL_BINDING')
                    router=Router(store,bid,p['ip'],gen,read,forbid_write,lists,connections,lambda:None)
                    router.j=j;router.peer_row=peer;router.server_key=server
                    # Full existing ownership attestation without calling sync or recovery.
                    now=router.attest(router.routes())
                    topo=read((*TOPO,'R8125_LIST','R8125_IF_ID','R8125_ADDR'))
                    # An interface disappearing during readback is not a
                    # stable orphan. Confirm both fixed inventories again.
                    verify=read(('R8125_LIST','R8125_IF_ID','R8125_ADDR'))
                    def stable(rows):
                        return sorted(json.dumps(r,sort_keys=True) for r in rows)
                    need(all(stable(topo[k])==stable(verify[k]) for k in verify),'V7_INTERFACE_REFERENCE_DRIFT')
                    scopes=plan.scopes_v7(now,topo,router.scope(),diagnostics)
                    rules=rule_details(now,read)
                    ifaces,ids,_=plan.reference_index(topo)
                    normalized=[]
                    for rule in rules:
                        rule=dict(rule)
                        if plan.enabled(rule) and rule.get('interface'):
                            resolved=plan.resolve_ref(rule['interface'],ifaces,ids)
                            need(resolved is not None,'V7_ROUTING_RULE_INTERFACE_UNRESOLVED')
                            rule['interface']=resolved
                        normalized.append(rule)
                    scopes,rule_nets,source_excluded,foreign_rules=plan.preserve_rules(scopes,normalized)
                    ids={a['id'] for a in j['objects'] if a['kind']=='ROUTE'}
                    mid={a['id'] for a in j['objects'] if a['kind']=='MANGLE'}
                    protected=plan.foreign_exclusions(now['ROUTE'],ids,now['ADDR'])
                    foreign=[r for r in now['MANGLE'] if plan.enabled(r) and r.get('.id') not in mid]
                    need(not any(r.get('chain')=='prerouting' and r.get('action') in ('accept','jump','return') for r in foreign),'V7_FOREIGN_MANGLE_ORDER')
                    other_mark=any(r.get('action')=='mark-connection' for r in foreign)
                    draft=plan.intent(7,bid,p['ip'],PUBLIC_IPV4,scopes,(*protected,*rule_nets),fasttrack=j.get('fasttrack'),other_marking=other_mark)
                    tag=draft['separate_mark']
                    need(not any(tag in str(v) for rs in now.values() for r in rs for v in r.values()),'V7_NEW_TAG_COLLISION')
                    result=plan.summary(draft)
                    if mode=='stage':
                        result['staged_readback']=stage.run(draft)
                        result['stage_reused']=stage.reused
                        router.attest(router.routes())
                        result['cleanup_verified']=True
                    return dict(result,ready=True,source_scopes=len(scopes),foreign_policies=foreign_rules,source_exclusion_slices=source_excluded,**diagnostics)
        except Exception as e:
            result={'ready':False,'reason':code(e)}
            if diagnostics.get('scope_blocked'):result['scope_blocked']=diagnostics['scope_blocked']
            return result
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(one,saved))
    return results

def scan_v6(expected,mode="read"):
    sys.path.insert(0,str(V6))
    import fleet as f
    import route71 as r
    # Unlike refresh(), live_links() only reads actual authenticated PPP state.
    with retry_lock(f.lock):
        d=f.load();f.ready_secrets(d)
        links=f.live_links(d)
        selected=[x for x in d['rows'] if f.peer(x['slot']) in expected]
        need(set(f.peer(x['slot']) for x in selected)==set(expected)
             and all(x['control']=='active' and x.get('api') and f.peer(x['slot']) in links for x in selected),'V6_CURRENT_BINDINGS')
    def one(row):
        try:
            peer=f.peer(row['slot']);path=f.STATE/('route71-'+str(row['slot'])+'.json')
            @contextlib.contextmanager
            def reader():
                with r.Client(row,links[peer]) as c:yield c,None
            session=reader() if mode=='read' else stageio.v6_session(f,r,row,links[peer],f.STATE/'r8125-disabled-stage'/('slot-'+str(row['slot'])+'.json'))
            if mode=='cleanup':
                with session:return {'ready':True,'cleaned':True}
            raw=f.read(path,16*1024*1024);j=json.loads(raw)
            a=row['api'];need(j['binding']==[row['slot'],row['name'],a['transport'],a['identity'],a['board']] and j.get('pending') is None,'V6_JOURNAL_BINDING')
            need(re.fullmatch('g71-[0-9a-f]{12}',j['tag']),'V6_TAG')
            routes=[x['row'] for x in j['objects'].values() if x['path']==r.ROUTE]
            need(routes,'V6_OWNED_ROUTES')
            targets=[x['dst-address'] for x in routes]
            result={}
            with session as (c,stage):
                scopes=r.scope(c,row,targets,j['tag'])
                need([list(x) for x in scopes]==j['scope'],'V6_SCOPE_DRIFT')
                nowr=c.read(r.ROUTE);nowm=c.read(r.MANGLE);nown=c.read(r.NAT)
                for path,rows in ((r.ROUTE,nowr),(r.MANGLE,nowm),(r.NAT,nown)):
                    known={k:x['row'] for k,x in j['objects'].items() if x['path']==path}
                    actual={x['comment']:r.stable(path,x) for x in rows if x.get('comment','').startswith(j['tag']+'-')}
                    need(actual==known,'V6_EXISTING_OWNERSHIP')
                # Existing prefix route IDs are the only ignored route objects.
                ids={x['.id'] for x in routes}
                protected=plan.foreign_exclusions(nowr,ids,c.read('/ip/address/','address,interface,disabled,invalid,dynamic'))
                draft=plan.intent(6,j['tag'][4:],peer,f.PUBLIC,scopes,protected)
                tag=draft['separate_mark']
                need(not any(tag in str(v) for table in (nowr,nowm,nown) for x in table for v in x.values()),'V6_NEW_TAG_COLLISION')
                if mode=='stage':
                    result['staged_readback']=stage.run(draft)
                    result['stage_reused']=stage.reused
                    result['cleanup_verified']=True
            # Existing cycle may renew the list; compare stable route ownership and scope, not list TTL.
            after=json.loads(f.read(f.STATE/('route71-'+str(row['slot'])+'.json'),16*1024*1024))
            def fixed(j):
                return j['binding'],j['tag'],j['scope'],{k:v for k,v in j['objects'].items() if v['path']!=r.LIST}
            need(not after.get('pending') and fixed(j)==fixed(after),'V6_JOURNAL_CHANGED_RETRY')
            need(f.live_links({'rows':[row]}).get(peer)==links[peer],'V6_PPP_BINDING_CHANGED')
            return dict(plan.summary(draft),ready=True,source_scopes=len(scopes),foreign_policies=0,source_exclusion_slices=0,**result)
        except Exception as e:return {'ready':False,'reason':code(e)}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:return list(pool.map(one,selected))

def worker(expected,mode='read'):
    try:
        need(os.geteuid()!=0,'WORKER_MUST_BE_UNPRIVILEGED')
        rows=scan_v7(expected,mode)
        return rows
    except Exception as e:return [{'ready':False,'reason':code(e)}]

def main():
    modes={'--v7-worker':'read','--v7-stage-worker':'stage','--v7-cleanup-worker':'cleanup'}
    if len(sys.argv)>1 and sys.argv[1] in modes:
        print('WORKER_JSON='+json.dumps(worker(sys.argv[2:],modes[sys.argv[1]]),sort_keys=True),flush=True);return
    need(sys.argv[1:] in ([],['--v7-only'],['--disabled-stage'],['--cleanup-stage']),'MODE')
    v7_only=sys.argv[1:]==['--v7-only']
    mode='stage' if sys.argv[1:]==['--disabled-stage'] else 'cleanup' if sys.argv[1:]==['--cleanup-stage'] else 'read'
    need(os.geteuid()==0,'ROOT_REQUIRED')
    need(Path('/proc/1/ns/net').stat().st_ino==Path('/proc/self/ns/net').stat().st_ino,'HOST_NETWORK_REQUIRED')
    import source_acceptance81 as src
    if mode=='cleanup':
        t=src.read(src.LIVE)
        need(t.get('schema')==1 and src.fresh(t.get('updated'),int(time.time()),15) and isinstance(t.get('rows'),list),'CLEANUP_INVENTORY')
        need(len(t['rows'])==6,'CLEANUP_FLEET_SIZE')
    else:_,t=src.collect_fleet(seconds=30)
    v7=sorted(x['ip'] for x in t['rows'] if x['version']=='7')
    v6=sorted(x['ip'] for x in t['rows'] if x['version']=='6')
    # Source checkout is root-private. Copy only fixed stage/read scripts to
    # a root-owned /run path readable by the existing monitor UID.
    with tempfile.TemporaryDirectory(prefix='genius-r8125-router-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        for name in ('source_port_router81.py','r8125_router_intent.py','r8125_port_policy.py','r8125_disabled_stage.py','r8125_stage_transport.py'):
            out=stage/name;shutil.copyfile(HERE/name,out);out.chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect',
             '--property=User=geniusautovpn5','--property=Group=geniusautovpn5',
             '--property=NoNewPrivileges=yes','--property=ProtectSystem=strict',
             '--property=ProtectHome=yes','--property=PrivateTmp=yes',
             '--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18',
             '--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key',
             '--property=RuntimeMaxSec=420s','--setenv=PYTHONDONTWRITEBYTECODE=1',
             '/usr/bin/python3','-B',str(stage/'source_port_router81.py'),next(k for k,v in modes.items() if v==mode),*v7]
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=440)
        lines=[x for x in p.stdout.splitlines() if x.startswith('WORKER_JSON=')]
        need(p.returncode==0 and len(lines)==1,'V7_READONLY_WORKER')
        seven=json.loads(lines[0].split('=',1)[1])
    six=[] if v7_only else scan_v6(v6,mode)
    groups=[(7,seven,len(v7))] if v7_only else [(7,seven,len(v7)),(6,six,len(v6))]
    for version,items,expected in groups:
        ready=[r for r in items if r.get('ready') is True]
        report={'expected':expected,'bound_and_planned':len(ready),'reviews':sorted(r.get('reason','UNKNOWN') for r in items if r.get('ready') is not True)}
        if mode=='cleanup':
            print('R81_25G_V'+str(version)+'_CLEANUP='+json.dumps(report,sort_keys=True),flush=True);continue
        if mode=='stage':
            report['disabled_resources_readback']=sum(r.get('staged_readback',0) for r in ready)
            report['cleanup_verified']=sum(r.get('cleanup_verified') is True for r in ready)
            report['previous_exact_stage_reused']=sum(r.get('stage_reused') is True for r in ready)
        for key in ('source_scopes','foreign_policies','source_exclusion_slices','candidate_resources','mangle_rules','protected_networks','static_admission_prefixes','wg_allowed_address_change_required','fasttrack_change_required'):
            report[key]=sum(r.get(key,0) for r in ready)
        if version==7:
            for key in ('resolved_id_members','orphan_id_members','skipped_inactive_members','literal_comma_members',
                        'protected_unresolved_addresses','actual_interface_address_mappings',
                        'skipped_down_interfaces','skipped_loopback_interfaces','orphan_topology_references',
                        'skipped_foreign_wireguard_interfaces'):
                report[key]=sum(r.get(key,0) for r in ready)
            report['review_details']=[{'reason':r['reason'],**({'scope_blocked':r['scope_blocked']} if 'scope_blocked' in r else {})}
                                      for r in items if r.get('ready') is not True]
        print(('R81_25G_V' if mode=='stage' else 'R81_25B_V')+str(version)+'_LIVE_ROUTER_PLAN='+json.dumps(report,sort_keys=True),flush=True)
    if mode=='read':print('ROUTER_CONFIGURATION_WRITES=0',flush=True)
    else:print('ROUTER_WRITE_SCOPE=TEMPORARY_DISABLED_RESOURCES_ONLY; PRODUCTION_PEER_OR_FASTTRACK_EDITS=0',flush=True)
    print('PRODUCTION_FIREWALL_WRITES=0\nPRODUCTION_SERVICE_RESTARTS=0',flush=True)
    if v7_only:
        print('R81_25F_V6_LIVE_ROUTER_PLAN=NOT_REPEATED_PREVIOUS_PASS_REQUIRED',flush=True)
    need(len(seven)==len(v7) and (v7_only or len(six)==len(v6)) and all(x.get('ready') is True for x in seven+six),'ROUTER_TOPOLOGY_REVIEW')
    if mode=='stage':
        need(all(r.get('cleanup_verified') is True and r.get('staged_readback')==r.get('candidate_resources') for r in seven+six),'DISABLED_STAGE_PROOF')
        print('RESULT=R81_25G_ALL_SIX_DISABLED_RESOURCES_READBACK_CLEANUP_PASS',flush=True)
    elif mode=='cleanup':print('RESULT=R81_25G_DISABLED_STAGE_CLEANUP_PASS',flush=True)
    else:print('RESULT=R81_25F_V7_ROUTER_INTENT_PASS' if v7_only else 'RESULT=R81_25B_LIVE_ROUTER_INTENT_PASS',flush=True)

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print('RESULT=R81_25B_ROUTER_REVIEW_'+code(e),flush=True)
        raise SystemExit(2) from None
