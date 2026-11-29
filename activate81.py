"""Clean-target normal forwarding activation. Wait for exact restored fleet sync.
No flowtable attachment here. The perimeter remains closed until verified.
"""
import json, os, re, sys, time
from pathlib import Path
import fresh_install as f
import coexist81 as co

STATE=f.CONF/'activation.json'
PORT_MARKER=f.CONF/'port-policy-enabled'
PORT_MARKER_TEXT='R8125_PORT_POLICY_ENABLED\n'
TIMER='genius-r81-activate.timer'
SERVICE='genius-r81-activate.service'
CANDIDATE='CANDIDATE_RESTORED_MANAGEMENT_TEST_PASS\n'
WAITING='RESTORED_ROUTING_WAITING\n'
ACTIVE='RESTORED_NORMAL_ROUTING_ACTIVE\n'
SERVICE_TEXT='''[Unit]
Description=GENIUS restored fleet forwarding readiness
After=network-online.target genius-auto-vpn-r55.service genius-r71-route.timer
Wants=network-online.target
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 -B /opt/genius-r81-recovery/activate81.py
TimeoutStartSec=90
'''
TIMER_TEXT='''[Unit]
Description=GENIUS restored fleet activation retry
[Timer]
OnBootSec=30s
OnActiveSec=5s
OnUnitInactiveSec=30s
Unit=genius-r81-activate.service
[Install]
WantedBy=timers.target
'''

def ready(a,b,policy,expected,now):
    for d,key,n in ((a,'enrolled_managed',expected['v7_managed']),(b,'enrolled',expected['v6_active'])):
        if not (type(d.get('updated')) is int and 0<=now-d['updated']<=180 and
                d.get(key)==n and d.get('ready')==n and d.get('synced')==n and
                d.get('review')==0 and d.get('waiting')==0 and
                d.get('status')==('SYNCED' if n else 'WAITING') and
                d.get('revision')==policy.get('policy_sha256') and
                d.get('prefixes')==policy.get('prefix_count')):
            return False
    return (bool(policy.get('prefix_count')) and not a.get('paused') and
            not a.get('retirement_requested') and not a.get('unknown_drain') and
            (not expected['v6_active'] or b.get('lease_until',0)>now+15))

def port_ready(a,b,expected):
    """A base prefix sync alone cannot authorize restored forwarding."""
    return all(d.get('port_policy_enabled') is True and
               type(d.get('port_synced')) is int and d['port_synced']==n and
               type(d.get('port_review')) is int and d['port_review']==0
               and not d.get('port_review_reasons')
               for d,n in ((a,expected['v7_managed']),(b,expected['v6_active'])))

def port_host_ready(expected):
    # Read only, under the same lock as the controllers. No FastTrack
    # attachment requirement: on the target it is qualified separately.
    sys.path.insert(0,'/opt/genius-fast77')
    import fast77 as fast
    import port_host81 as ports
    if not ports.enabled():return False
    with fast.lock():
        for v,n in ((7,expected['v7_managed']),(6,expected['v6_active'])):
            base,ext=fast.split(fast.rows(v))
            fast.ownership(v,ext,allow_detached=True)
            if not ports.present(v,base):return False
            if len(ports.coverage(v,ports.elements(v,fast)))!=n:return False
    return True

def prepare(p,counts):
    f.require(f.MARK.read_text()==CANDIDATE,'ACTIVATION_RESTORE_MARKER')
    f.require(f.active(f.PERIMETER),'ACTIVATION_PERIMETER_INACTIVE')
    f.require((f.CONF/'perimeter.nft').read_text()==f.perimeter_text(p['wan'],True),'ACTIVATION_PERIMETER_FILE')
    isolated=p.get('coexist',False)
    if isolated:co.check_namespace(inside=True)
    f.new(STATE,json.dumps({'wan':p['wan'],'local':p['local_ipv4'],'gateway':p['wan_gateway'],'counts':counts,'coexist':isolated}))
    dest=Path('/opt/genius-r81-recovery')
    f.mkdir(dest)
    for name in ('activate81.py','fresh_install.py','host_preflight.py','install_gate.py','panel_config.py','private_config.py','render_payload.py','coexist81.py','manual_prefix81.py'):
        f.new(dest/name,(f.HERE/name).read_bytes())
    units=Path('/etc/systemd/system')
    f.new(units/SERVICE,SERVICE_TEXT+(co.unit_suffix() if isolated else ''),0o644)
    f.new(units/TIMER,TIMER_TEXT,0o644)
    f.cmd('systemctl','daemon-reload')
    if isolated:co.verify_service_scope(SERVICE,f.cmd)
    # Restore-marked ownership journals have already passed plan and exact
    # byte readback. The base forwarding perimeter is still default-drop.
    # Install the opt-in before the restored routing workers start. Old
    # archives without port journals are safely reconciled by those workers.
    f.new(PORT_MARKER,PORT_MARKER_TEXT,0o644)
    f.say('R81_RESTORED_PORT_POLICY=ENABLED_PENDING_READBACK')
    f.replace_owned(f.CONF/'fresh-lineage','R81_RESTORED_VERIFIED\n')
    f.replace_owned(f.MARK,WAITING)
    if isolated:f.new(f.CONF/'namespace-forward-enabled','1\n')
    else:f.new(f.FORWARD,'net.ipv4.ip_forward=1\n',0o644)
    f.cmd('sysctl','-w','net.ipv4.ip_forward=1')
    f.start(f.GATE)
    f.start(f.RECOVERY)
    f.cmd('systemctl','enable',f.GATE,f.RECOVERY,f.V7_ROUTE,f.V6_ROUTE)
    f.start(f.V7_ROUTE)
    f.start(f.V6_ROUTE)
    f.cmd('systemctl','enable','--now',TIMER)
    if isolated:
        f.say('R81_COEXIST_FASTTRACK=DISABLED_PENDING_SEPARATE_QUALIFICATION')
        f.say('R81_NORMAL_ROUTING_ACTIVATION=AUTOMATIC_WAIT_FOR_ALL_RESTORED_ROUTERS')
        return
    f.new(dest/'fast_controller81.py',(f.HERE/'fast_controller81.py').read_bytes())
    f.mkdir(dest/'fastlab')
    for name in ('qualify.py','echo_lab.py','l2tp_isolated.sh','probe81.py'):
        f.new(dest/'fastlab'/name,(f.HERE/'fastlab'/name).read_bytes(),0o700 if name.endswith('.sh') else 0o600)
    fast_unit="""[Unit]
Description=GENIUS independently qualified directional FastTrack
After=network-online.target genius-r81-activate.timer
Wants=network-online.target
[Service]
Type=simple
UMask=0077
ExecStart=/usr/bin/python3 -B /opt/genius-r81-recovery/fast_controller81.py run
ExecStopPost=/usr/bin/python3 -B /opt/genius-r81-recovery/fast_controller81.py close
TimeoutStopSec=90
[Install]
WantedBy=multi-user.target
"""
    f.new(units/'genius-r81-fastpath.service',fast_unit,0o644)
    f.cmd('systemctl','daemon-reload')
    f.cmd('systemctl','enable','--now','genius-r81-fastpath.service')
    f.say('R81_NORMAL_ROUTING_ACTIVATION=AUTOMATIC_WAIT_FOR_ALL_RESTORED_ROUTERS')

def closure(way,open_it):
    text=f.perimeter_text(way,not open_it)
    # Replace only the known R81 table. Atomic transaction, never flush ruleset.
    return 'delete table inet genius_r81_perimeter\n'+text,text

def read_obj(p):return json.loads(p.read_text())

def verify_shape(way,opened):
    rs=json.loads(f.cmd('nft','-j','-s','list','table','inet','genius_r81_perimeter'))['nftables']
    # Compare to a kernel-generated reference, not a fingerprint of arbitrary live rules.
    import secrets
    ns='r81gate-'+secrets.token_hex(5)
    f.cmd('ip','netns','add',ns)
    try:
        f.cmd('ip','netns','exec',ns,'nft','-f','-',data=f.perimeter_text(way,not opened).encode())
        exp=json.loads(f.cmd('ip','netns','exec',ns,'nft','-j','-s','list','table','inet','genius_r81_perimeter'))['nftables']
    finally:f.cmd('ip','netns','del',ns)
    def norm(x):
        out=[]
        for row in x:
            if 'metainfo' in row:continue
            for obj in row.values():
                obj.pop('handle',None);obj.pop('index',None)
            out.append(row)
        return out
    f.require(norm(rs)==norm(exp),'PERIMETER_SHAPE_REVIEW')

def tick():
    f.require(os.geteuid()==0,'ROOT_REQUIRED')
    mark=f.MARK.read_text()
    if mark==ACTIVE:return
    f.require(mark==WAITING,'ACTIVATION_MARKER')
    d=read_obj(STATE);wan=d['wan']
    if d.get('coexist'):co.check_namespace(inside=True)
    f.require(f.active(f.PERIMETER) and f.active(f.V7_ROUTE) and f.active(f.V6_ROUTE),'ACTIVATION_SERVICE')
    # A crash after the runtime gate opens but before marker commit is
    # recovered by closing the exact own gate, then rechecking live state.
    try:verify_shape(wan,False)
    except f.Review:
        verify_shape(wan,True)
        batch,closed=closure(wan,False)
        f.cmd('nft','-c','-f','-',data=batch.encode())
        f.cmd('nft','-f','-',data=batch.encode())
        f.replace_owned(f.CONF/'perimeter.nft',closed)
    try:
        a=read_obj(Path('/var/lib/genius-auto-vpn-r55/status.json'))
        b=read_obj(f.STATE/'routing71.json')
        policy=read_obj(f.POLICY)
    except (OSError,ValueError):
        f.say('R81_ACTIVATION_WAIT=FIRST_SYNC');return
    try:
        f.check_policy_report(read_obj(Path('/var/lib/genius-r79-sources/config/sources.json')),read_obj(f.REPORT),policy,f.manual.read())
    except (OSError,ValueError,f.Review):
        f.say('R81_ACTIVATION_WAIT=SOURCE_REPORT');return
    if not ready(a,b,policy,d['counts'],time.time()):
        f.say('R81_ACTIVATION_WAIT=RESTORED_FLEET_SYNC');return
    if not port_ready(a,b,d['counts']):
        f.say('R81_ACTIVATION_WAIT=PORT_POLICY_SYNC');return
    try:
        if not port_host_ready(d['counts']):
            f.say('R81_ACTIVATION_WAIT=PORT_HOST_READBACK');return
    except (OSError,ValueError,RuntimeError,KeyError):
        f.say('R81_ACTIVATION_WAIT=PORT_HOST_READBACK');return
    # Require the actual panel-facing brokers after the port gate has been
    # staged. Timer retries remain read-only; do not restart live management
    # during periodic activation attempts.
    try:f.verify_enrollment_brokers(d['counts'],attempts=1)
    except (f.Review,OSError,ValueError,KeyError):
        f.say('R81_ACTIVATION_WAIT=ENROLLMENT_BROKERS');return
    batch,normal=closure(wan,True)
    f.cmd('nft','-c','-f','-',data=batch.encode())
    f.cmd('nft','-f','-',data=batch.encode())
    try:
        verify_shape(wan,True)
        f.replace_owned(f.CONF/'perimeter.nft',normal)
        f.replace_owned(f.MARK,ACTIVE)
    except BaseException:
        batch,closed=closure(wan,False)
        f.cmd('nft','-f','-',data=batch.encode())
        f.replace_owned(f.CONF/'perimeter.nft',closed)
        raise
    f.say('R81_RESTORED_PORT_POLICY=ACTIVE_READBACK_PASS')
    f.say('RESULT=R81_RESTORED_NORMAL_ROUTING_ACTIVE')

if __name__=='__main__':
    try:tick()
    except (Exception,KeyboardInterrupt) as e:
        f.say('R81_ACTIVATION_REVIEW='+type(e).__name__);sys.exit(1)
