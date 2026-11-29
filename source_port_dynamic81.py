#!/usr/bin/env python3
"""R81.25M: append-only port configuration + exact existing routing readback."""
import argparse,hashlib,json,os,stat,sys,time
from pathlib import Path
import source_port_activate81 as routing
import source_port_monitor81 as panel
import source_port_speed81 as speed
import render_payload

HERE=Path(__file__).resolve().parent
BACKUP=Path('/root/GENIUS_R8125M_DYNAMIC_PORTS')
CFG=Path('/var/lib/genius-auto-vpn-r18/port-policy.json')
PUB='genius-r81-github-backup.service'
PUBT='genius-r81-github-backup.timer'
OLD=json.loads((HERE/'r8125m_source_hashes.json').read_text())
NEW={
    'opt/genius-fast77/port_config81.py':'payload/opt/genius-fast77/port_config81.py',
    'opt/genius-auto-vpn-r5-admin/port_config81.py':'payload/opt/genius-auto-vpn-r5-admin/port_config81.py',
    'opt/genius-r81-github-backup/port_config81.py':'port_config81.py',
}
PANEL=str(panel.PANEL.relative_to('/'))
def say(k,v):print('R81_25M_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def need(ok,msg):
    if not ok:raise routing.Review(msg)
def patch_panel(s):
    ref=(HERE/'payload'/PANEL).read_text()
    a='            if self.path==\'/port-add\':\n'
    z="            if self.path=='/logout' and set(d)=={'csrf'}:"
    need('/port-add' not in s and s.count(z)==1 and ref.count(a)==1,'PANEL_PATCH_ANCHOR')
    begin=ref.index(a);end=ref.index(z,begin)
    old='b=r73_ui.live_note()+\'<div id="live-policy" data-endpoint="/api/ports">\''
    need(s.count(old)==1,'PANEL_FORM_ANCHOR')
    return s.replace(old,'b=port_monitor_ui81.form(s)+r73_ui.live_note()+\'<div id="live-policy" data-endpoint="/api/ports">\'').replace(z,ref[begin:end]+z)
def source_data(rel):
    if rel in NEW:p=HERE/NEW[rel]
    elif rel=='opt/genius-auto-vpn-r55/production_daemon.py':p=HERE/'source-r8125/production_daemon.py'
    elif rel.startswith('opt/genius-r81-github-backup/'):p=HERE/Path(rel).name
    else:p=HERE/'payload'/rel
    return p.read_text().replace('__R81_WAN__','ens4').replace('__R81_PUBLIC_IPV4__','34.2.142.71').encode()
def wait_publisher():
    routing.unit('stop',PUBT)
    deadline=time.monotonic()+650
    while panel.show(PUB,'ActiveState') not in ('inactive','failed'):
        need(time.monotonic()<deadline,'BACKUP_BUSY');time.sleep(3)
def kernel_qualification():
    # Exact actual nft add-element serialization and unchanged handles, in
    # disposable namespaces only. Never insert a test port into production.
    program=r"""
import sys,json,secrets
sys.path.insert(0,'/opt/genius-fast77')
import port_host81 as h,fast77 as f,port_config81 as c
for v in (6,7):
    ns='r8125m-'+secrets.token_hex(5)
    f.cmd('ip','netns','add',ns)
    try:
        def nft(*a,stdin=None):return f.cmd('ip','netns','exec',ns,'/usr/sbin/nft',*a,stdin=stdin)
        def rows():return h.split(json.loads(nft('-j','-s','list','table','inet',h.TABLES[v]))['nftables'])[1]
        text=h.base_reference(v)+h.extension(v,c.PORTS)
        nft('-c','-f','-',stdin=text);nft('-f','-',stdin=text)
        old=rows();h.check_count(old,v)
        more=tuple(sorted((*c.PORTS,12345,12346)))
        expected=h.configured_projection(h.canonical(old,True),more)
        nft('-f','-',stdin=f'add element inet {h.TABLES[v]} {h.PORTSET} {{ 12345, 12346 }}\n')
        assert h.canonical(rows(),True)==expected
    finally:f.cmd('ip','netns','del',ns)
"""
    panel.cmd(sys.executable,'-B','-c',program,timeout=90)
    say('ISOLATED_KERNEL_APPEND','PASS')
def install():
    need(os.geteuid()==0 and not BACKUP.exists() and not os.path.lexists(CFG),'ROOT_OR_EXISTING_UPGRADE_REVIEW')
    render_payload.check_payload(HERE/'payload')
    routing.unchanged_service()
    need(routing.active(PUBT) and 'github_backup.py' in panel.show(PUB,'ExecStart'),'BACKUP_BINDING')
    for unit in (panel.BACK,panel.UNIT):need(routing.active(unit),'PANEL_UNIT_INACTIVE')
    # Exact previous source deployment plus authenticated UI anchor; no generic
    # replacement of the older deployed panel's other settings and features.
    originals={};candidate={}
    for rel,h in OLD.items():
        p=Path('/')/rel;raw,st=panel.reg(p)
        need(hashlib.sha256(raw).hexdigest()==h,'SOURCE_DRIFT:'+rel)
        originals[p]=(raw,st);candidate[p]=source_data(rel)
    raw,st=panel.reg(panel.PANEL);originals[panel.PANEL]=(raw,st);candidate[panel.PANEL]=patch_panel(raw.decode()).encode()
    for rel in NEW:
        p=Path('/')/rel;need(not os.path.lexists(p),'NEW_FILE_COLLISION:'+rel);candidate[p]=source_data(rel)
    for p,b in candidate.items():compile(b,str(p),'exec')
    # Existing exact source status, six active journals and tested host gates.
    routing.wait_state(0,port=True,timeout=90)
    speed.wait_live();speed.http_boundary()
    BACKUP.mkdir(mode=0o700)
    meta={}
    for p,(b,st) in originals.items():
        n=str(p).strip('/').replace('/','__')
        panel.atomic(BACKUP/n,b,0o600);meta[str(p)]={'backup':n,'sha256':hashlib.sha256(b).hexdigest(),'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid}
    panel.atomic(BACKUP/'manifest.json',json.dumps(meta,sort_keys=True).encode(),0o600)
    say('CODE_BACKUP',str(BACKUP))
    changed=[];stopped=False;publishing_stopped=False
    try:
        routing.unit('stop',panel.BACK);routing.unit('stop',panel.UNIT)
        publishing_stopped=True;wait_publisher()
        stopped=True;routing.quiesce()
        # Install the dependency first; services are quiesced before code changes.
        for p in [*(Path('/')/r for r in NEW),*originals]:
            b=candidate[p]
            if p in originals:
                old,st=originals[p];need(panel.reg(p)[0]==old,'SOURCE_CHANGED')
                panel.atomic(p,b,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
            else:panel.atomic(p,b,0o600 if 'github-backup' in str(p) else 0o644)
            changed.append(p)
        start=int(time.time());routing.start_routing();routing.unit('start',routing.FAST)
        ds=routing.wait_state(start,port=True,timeout=1500)
        configured=list(__import__('port_config81').PORTS)
        need(all(d.get('port_configured_ports')==configured for d in ds.values()),'CONFIG_REVISION_READBACK')
        say('FLEET_READY',routing.safe_summary(ds))
        kernel_qualification()
        routing.unit('start',panel.UNIT);say('LIVE_SPEED',speed.wait_live())
        # Dry-run authenticated owner UI under the real panel service account.
        program="import sys;sys.path.insert(0,'/opt/genius-auto-vpn-r5-admin');import port_config81 as c,port_monitor_ui81 as u;assert c.current_ports()==c.PORTS;assert 'Add ports' in u.form(('owner','csrf',1));assert not u.form(('viewer','csrf',0));assert c.parse('5222,5222')=={5222};assert 'CONFIGURED PORTS' in u.page(u.load())"
        panel.cmd('runuser','-u','geniusautovpn5','--',sys.executable,'-B','-c',program)
        # New publisher must be able to import its exact updated allowlist.
        panel.cmd(sys.executable,'-B','-c',"import sys;sys.path.insert(0,'/opt/genius-r81-github-backup');import recovery_snapshot as s;assert s.permitted(s.A+'port-policy.json')")
        routing.unit('start',PUBT);publishing_stopped=False
        routing.unit('start',panel.BACK)
        deadline=time.monotonic()+20
        while True:
            try:speed.http_boundary();break
            except Exception:
                if time.monotonic()>=deadline:raise
                time.sleep(.5)
        say('AUTH_DUPLICATE_BACKUP','PASS')
        print('RESULT=R81_25M_DYNAMIC_PORT_UI_DEPLOYMENT_READBACK_PASS',flush=True)
        print('NEW_PORT_TRAFFIC_ACCEPTANCE=PENDING_FIRST_PANEL_ADDITION',flush=True)
    except BaseException:
        # No rollback of a newly written policy or router journal. If an owner
        # has already submitted a change after UI activation, preserve it.
        try:routing.unit('stop',panel.BACK)
        except Exception:pass
        if os.path.lexists(CFG):
            print('RESULT=R81_25M_REVIEW_NEW_POLICY_PRESERVED',flush=True);raise
        try:
            if changed:
                routing.unit('stop',panel.UNIT);routing.quiesce();wait_publisher()
                for p in reversed(changed):
                    if p in originals:
                        b,st=originals[p];panel.atomic(p,b,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
                    else:p.unlink()
            if stopped:
                routing.start_routing();routing.unit('start',routing.FAST);routing.wait_state(0,port=True,timeout=1500)
            if publishing_stopped or changed:routing.unit('start',PUBT)
            routing.unit('start',panel.UNIT);routing.unit('start',panel.BACK)
            print('RESULT=R81_25M_FAILED_ROLLED_BACK',flush=True)
        except Exception as error:say('ROLLBACK_REVIEW',type(error).__name__)
        raise
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--apply',action='store_true',required=True);parser.parse_args()
    os.umask(0o077)
    try:install()
    except Exception as e:
        say('REVIEW',str(e) if isinstance(e,routing.Review) else type(e).__name__)
        raise SystemExit(1) from None
