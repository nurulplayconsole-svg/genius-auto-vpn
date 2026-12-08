#!/usr/bin/env python3
"""Generate target PPP, admin and bootstrap HTTPS configuration without touching live services.
Uses the already-attested R40 runtime and current snapshot. No activation authority.
"""
import ast, hashlib, ipaddress, json, os, re, secrets, sqlite3, subprocess, sys, tempfile
from pathlib import Path
import r39_layout as layout
import r37_stage as stage
import r40_integrated as integrated

FLEET='opt/genius-l2tp-r70/fleet.py'
FLEET_STATE='var/lib/genius-l2tp-r70/fleet.json'
PPP='etc/genius-l2tp-r70/ppp/'
CHAP=PPP+'chap-secrets'
ADMIN=layout.OLD_ADMIN
WEB='etc/genius-auto-vpn-r5-admin/'
HTTPS=stage.HTTPS

def need(ok,code):
    if not ok:raise RuntimeError(code)

def assign(tree,name):
    nodes=[n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets)]
    need(len(nodes)==1,'FLEET_TEMPLATE_ASSIGNMENT')
    return nodes[0]

def string(node):
    need(isinstance(node,ast.Constant) and isinstance(node.value,str),'FLEET_TEMPLATE_LITERAL')
    return node.value

def ppp_files(runtime,target):
    tree=ast.parse(runtime[FLEET]);local=str(ipaddress.IPv4Address(target['local_ipv4']))
    need(string(assign(tree,'BIND'))==local and string(assign(tree,'LOCAL'))=='10.253.247.1','PPP_BINDING')
    base=assign(tree,'BASE');need(isinstance(base,ast.Call) and isinstance(base.func,ast.Name) and base.func.id=='Path' and len(base.args)==1 and not base.keywords and string(base.args[0])=='/etc/genius-l2tp-r70','PPP_BASE')
    options=string(assign(tree,'OPTIONS'));need(set(('auth','require-chap','refuse-pap','noipv6','nodefaultroute','nomppe'))<=set(options.splitlines()),'PPP_OPTION_SHAPE')
    values={'BIND':local,'LOCAL':'10.253.247.1','BASE':'/etc/genius-l2tp-r70'};node=assign(tree,'XL2TP');need(isinstance(node,ast.JoinedStr),'L2TP_TEMPLATE')
    parts=[];used=[]
    for x in node.values:
        if isinstance(x,ast.Constant):parts.append(string(x))
        else:
            need(isinstance(x,ast.FormattedValue) and isinstance(x.value,ast.Name) and x.value.id in values and x.conversion==-1 and x.format_spec is None,'L2TP_TEMPLATE_FIELD')
            used.append(x.value.id);parts.append(values[x.value.id])
    need(sorted(used)==sorted(values),'L2TP_TEMPLATE_FIELDS');conf=''.join(parts)
    # Confirm the original fleet and CHAP credentials agree. Never log secrets.
    d=json.loads(runtime[FLEET_STATE]);need(set(d)=={'schema','rows'} and d['schema']==1 and isinstance(d['rows'],list) and len(d['rows'])<=150,'FLEET_SCHEMA')
    slots=set();names=set();chap=[]
    for row in d['rows']:
        n=row['slot'];name=row['name'];pw=row['secret'];control=row['control']
        need(type(n) is int and 2<=n<=151 and n not in slots and isinstance(name,str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_. -]{0,63}',name) and name.strip()==name and name.casefold() not in names and isinstance(pw,str) and re.fullmatch('[a-f0-9]{64}',pw) and control in ('active','revoked'),'FLEET_ROW')
        slots.add(n);names.add(name.casefold())
        if control=='active':chap.append(f'genius-r70-{n} genius-r70 "{pw}" 10.253.247.{n}\n')
    need(runtime[CHAP]==''.join(chap).encode(),'CHAP_STATE_MISMATCH')
    return {PPP+'options':(options.encode(),0o600),PPP+'pap-secrets':(b'',0o600),PPP+'ip-pre-up':(b'#!/bin/sh\nexec /usr/bin/python3 -B /opt/genius-l2tp-r70/cli.py hook "$@"\n',0o700),'etc/genius-l2tp-r70/xl2tpd.conf':(conf.encode(),0o600)}

ADMIN_SEED=r'''
import sys,os,sqlite3
from pathlib import Path
sys.path.insert(0,sys.argv[1]);import admin_panel as a
os.umask(0o077);password=sys.stdin.read();assert a.OWNER=='nurul'
s=a.Store(sys.argv[2]);s.init(password);assert s.admins()==[(a.OWNER,1)] and s.verify(a.OWNER,password)
with sqlite3.connect(sys.argv[2]) as db:
    assert db.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
    db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
'''

def admin_seed(root,password):
    need(isinstance(password,str) and 6<=len(password)<=128 and len(password.encode())<=512 and not password.isspace(),'ADMIN_PASSWORD_POLICY')
    need(root.is_dir() and root.resolve()==root and root!=Path('/'),'ADMIN_STAGE_ROOT')
    p=root/ADMIN;need(not os.path.lexists(p),'ADMIN_SEED_COLLISION')
    p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':str(root),'PYTHONDONTWRITEBYTECODE':'1'}
    r=subprocess.run([sys.executable,'-I','-B','-c',ADMIN_SEED,str(root/'opt/genius-auto-vpn-r5-admin'),str(p)],cwd=root,env=env,input=password.encode(),capture_output=True,timeout=30)
    need(r.returncode==0,'ADMIN_SEED_FAILED')
    need(p.is_file() and not p.is_symlink() and not any(Path(str(p)+s).exists() for s in ('-wal','-shm','-journal')),'ADMIN_SEED_SIDECARS')
    b=p.read_bytes();need(b.startswith(b'SQLite format 3\0') and password.encode() not in b,'ADMIN_SEED_BYTES')
    return b

def web_files(runtime,target,panel):
    token=runtime[stage.TOKEN].decode().strip();need(re.fullmatch('[0-9a-f]{64}',token),'PROXY_TOKEN')
    public=str(ipaddress.IPv4Address(target['public_ipv4']))
    cert,key,fp=panel.direct_certificate(public)
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    c=x509.load_pem_x509_certificate(cert);k=serialization.load_pem_private_key(key,password=None)
    need(c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress)==[ipaddress.IPv4Address(public)] and c.fingerprint(hashes.SHA256()).hex()==fp and c.public_key().public_numbers()==k.public_key().public_numbers(),'DIRECT_CERT_BINDING')
    bootstrap=panel.nginx_text();need('return 503;' in bootstrap and 'proxy_pass' not in bootstrap and 'listen 443' not in bootstrap and 'listen 18644' not in bootstrap,'BOOTSTRAP_HTTP_EXPOSURE')
    final=panel.nginx_text(token,tls=True,direct_ip=public);need('listen 18644 ssl' in final and 'listen 443 ssl' in final and token in final and public+':18644' in final,'TLS_TARGET_BINDING')
    # Final configuration remains withheld until trusted domain certificate and nginx -t pass.
    return {WEB+'nginx.conf':(bootstrap.encode(),0o600),WEB+'direct-ip.pem':(cert,0o600),WEB+'direct-ip.key':(key,0o600)}, {'tls-final/nginx.conf':final.encode(),'tls-final/renewal-hook.sh':panel.renewal_hook().encode()},fp

def https_reload_unit(unit):
    # Exact R35 service with R37's known nginx executable adaptation.
    required=b"ExecStart=/usr/sbin/nginx -e stderr -p /etc/genius-auto-vpn-r5-admin/ -c /etc/genius-auto-vpn-r5-admin/nginx.conf -g 'daemon off;'\n"
    need(unit.count(required)==1 and b'ExecReload=' not in unit,'HTTPS_RELOAD_PREIMAGE')
    reload=b'ExecReload=/usr/sbin/nginx -e stderr -p /etc/genius-auto-vpn-r5-admin/ -t -c /etc/genius-auto-vpn-r5-admin/nginx.conf\nExecReload=/bin/kill -HUP $MAINPID\n'
    return unit.replace(required,required+reload)

def add_generated(runtime,roles,generated):
    need(not set(runtime)&set(generated),'BOOTSTRAP_COLLISION')
    for n,(b,m) in generated.items():layout.safe(n);need(isinstance(b,bytes) and m in (0o600,0o700),'BOOTSTRAP_FILE');runtime[n]=b;roles[n]=('root',m)

def prepare(work,assets,base,entries,supp,target,permitted,panel,uid,gid,password):
    need(work.is_dir() and work.resolve()==work and not list(work.iterdir()) and work!=Path('/'),'BOOTSTRAP_STAGE_ROOT')
    gen=work/'generator';gen.mkdir(mode=0o700)
    for prefix in stage.BASES:
        for name in ('gate.py','gate_attest.py','guard.original.nft'):
            n=prefix+name;stage.put(gen,n,assets[n])
    guarded=stage.guards(gen,target['wan']);need(not set(assets)&set(guarded),'GENERATED_GUARD_COLLISION')
    runtime,roles,q=layout.classify({**assets,**guarded},base,entries,supp,permitted)
    runtime[HTTPS]=https_reload_unit(runtime[HTTPS])
    add_generated(runtime,roles,ppp_files(runtime,target))
    web,withheld,fp=web_files(runtime,target,panel);add_generated(runtime,roles,web);need(not set(q)&set(withheld),'TLS_QUARANTINE_COLLISION');q.update(withheld)
    # Seed a new owner database using actual rendered backend in separate scratch tree.
    scratch=work/'admin-seed';scratch.mkdir(mode=0o700)
    for n,b in runtime.items():
        if n.startswith('opt/genius-auto-vpn-r5-admin/'):stage.put(scratch,n,b)
    runtime[ADMIN]=admin_seed(scratch,password);roles[ADMIN]=('service',0o600)
    need(runtime[CHAP]==base[CHAP] and runtime[FLEET_STATE]==base[FLEET_STATE],'FLEET_RESTORE_DRIFT')
    dest=work/'layout';dest.mkdir(mode=0o700);result=layout.write_layout(dest,runtime,roles,q,uid,gid)
    result.update({'ppp_configuration':True,'chap_preserved':True,'new_admin_database':True,'bootstrap_http_only':True,'direct_tls_fingerprint':fp,'trusted_domain_tls':False,'production_ready':False})
    return result

def callback(assets,metadata,source_raw,review_raw,base,supp,d,target,templates,public_pem,counts):
    """One authenticated session: render, validate, seed and verify private target tree."""
    import fresh_install as f, restore_state, recovery_snapshot as snap, panel_config as panel
    import r36_prepare as prep
    new,report=prep.overlay(assets,source_raw,review_raw,target)
    need(not report['remaining_marker_review'],'REMAINING_HOST_MARKERS')
    state=prep.state_plan(base,supp,d)
    new=stage.generated_assets(new,assets,templates,target,public_pem)
    need(subprocess.check_output(['findmnt','-n','-o','FSTYPE','--target','/run'],text=True,timeout=5).strip()=='tmpfs','TMPFS_REQUIRED')
    need(len(Path('/proc/swaps').read_text().splitlines())==1,'ACTIVE_SWAP_REVIEW')
    with tempfile.TemporaryDirectory(prefix='genius-r41-',dir='/run') as tmp:
        root=Path(tmp);registry=root/'registry';registry.mkdir(mode=0o700)
        for n in ('source_config.py','manual_prefix81.py'):
            name='opt/genius-r79-sources/'+n;stage.put(registry,name,new[name])
        plan=restore_state.plan(base,f.validate_registry_at(registry));need(plan['counts']==counts,'RESTORE_COUNTS')
        work=root/'bootstrap';work.mkdir(mode=0o700)
        # Qualification creates synthetic owner credentials only, never publishes them.
        result=prepare(work,new,base,plan['entries'],supp,target,snap.permitted,panel,65532,65532,secrets.token_urlsafe(32))
        result['panel_http_auth']=integrated.probe_panel(work/'layout/runtime',work,target)
        result['activation_blockers']=['TARGET_PACKAGE_AND_SYSTEMD_VERIFY','TRUSTED_TLS_AND_FIREWALL','FRESH_SOURCE_FENCE_AND_STATE','OPSS_OWNERSHIP_AND_PERSISTENT_WARP','LIVE_ROUTER_ACCEPTANCE']
        stage.prior.emit('R41_BOOTSTRAP_STAGE',result);stage.prior.emit('R41_STATE_CLASSIFICATION',state)
    print('RESULT=R41_BOOTSTRAP_REHEARSAL; NO_LIVE_INSTALL; PRODUCTION_READY=NO',flush=True)

def main():
    stage.stage_callback=callback
    stage.main()

if __name__=='__main__':
    import resource
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__));raise SystemExit(2) from None
