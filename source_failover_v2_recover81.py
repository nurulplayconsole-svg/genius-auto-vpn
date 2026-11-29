#!/usr/bin/env python3
"""Read new WireGuard enrolment and recover only the paused strict V2 overlay.

Never change a VPN key, peer, route, FastTrack setting or customer-owned rule.
No new strict activation. The already tested v6 full-row representation is
used only for an exact journaled heartbeat receiver with incomplete proplist.
"""
import argparse,fcntl,json,os,re,sqlite3,stat,sys,time
from pathlib import Path
import failover_runtime81 as fo
import source_port_activate81 as old
import source_failover_withdraw81 as withdraw
from source_failover_cleanup_exact81 import exchange
HERE=Path(__file__).resolve().parent
RUNTIME=Path('/opt/genius-fast77/failover_runtime81.py')
V2=Path('/root/GENIUS_R81_STRICT_V2')
FIRST_BACK=Path('/root/GENIUS_R81_STRICT_V2_ICMP_RECOVERY')
BACK=Path('/root/GENIUS_R81_STRICT_V2_FULL_RECEIVER_RECOVERY')
FIRST='8516bbd93dbc70c94694759811c1d484223eb7ceff0f185bad1e50399d3697ca'
OLD='0413b23cc3a7e05808a9fb05e911501e7be8a8edd03f7d113d968eec639c90a6'
PEER='10.253.247.3'
NEW_IP='10.253.246.9'
NEW_NAME='Darwish mazoora'

def need(ok,why):
    if not ok:raise ValueError(why)
def emit(k,v):print('R81_V2R_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def new_router():
    p=Path('/opt/genius-auto-vpn-r8/peers.sqlite3')
    with sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=5) as c:
        rows=c.execute('SELECT name,ip,public_key FROM reservations WHERE ip=?',(NEW_IP,)).fetchall()
    need(len(rows)==1 and rows[0][0].casefold()==NEW_NAME.casefold(),'NEW_ROUTER_RESERVATION_REVIEW')
    name,ip,k=rows[0];iface='g-auto-v7'
    def wg(field):return old.cmd('wg','show',iface,field).stdout.strip()
    def bykey(field):
        rs=[x.split(None,1) for x in wg(field).splitlines()]
        return [x[1] for x in rs if len(x)==2 and x[0]==k]
    a=bykey('allowed-ips');hs=bykey('latest-handshakes');ep=bykey('endpoints')
    routes=json.loads(old.cmd('ip','-j','-4','route','show','table','all','exact',ip+'/32').stdout)
    route_ok=len(routes)==1 and routes[0].get('dev')==iface and routes[0].get('dst') in (ip,ip+'/32') and routes[0].get('table','main') in ('main',254)
    dns=old.cmd('getent','ahostsv4','bgp.geniusapps.store',timeout=10,check=False)
    resolved=sorted(set(x.split()[0] for x in dns.stdout.splitlines() if x.split()))
    age=int(time.time())-int(hs[0]) if len(hs)==1 and hs[0].isdigit() and int(hs[0])>0 else None
    live_ok=a==[ip+'/32'] and route_ok and len(hs)==1 and wg('listen-port')=='51826'
    probe=None
    if live_ok:
        probe=old.cmd('ping','-I',iface,'-c','2','-W','2',ip,timeout=8,check=False).returncode==0
        hs=bykey('latest-handshakes')
        age=int(time.time())-int(hs[0]) if len(hs)==1 and hs[0].isdigit() and int(hs[0])>0 else None
    emit('NEW_ROUTER',{'name':name,'ip':ip,'reservation':'PRESENT','live_peer':bool(a),
        'allowed_ip_exact':a==[ip+'/32'],'route_exact':route_ok,'listen_port':wg('listen-port'),
        'endpoint_present':bool(ep and ep[0]!='(none)'),'handshake_age_seconds':age,'tunnel_ping_reply':probe,
        'server_endpoint':'bgp.geniusapps.store','endpoint_dns_ipv4':resolved,
        'router_public_key':k,'server_public_key':wg('public-key'),
        'result':'HANDSHAKE_RECENT' if live_ok and age is not None and 0<=age<=180 else
            'PEER_READY_WAITING_FOR_ROUTER' if live_ok else 'SERVER_PEER_REVIEW'})

def details(v,peer,j,save,s,name):
    if not j.get('failover81'):return {'result':'ALREADY_CLEAR'}
    need(v==6 and peer==PEER and j['failover81'].get('phase') in ('PREPARE','WITHDRAW'),'UNEXPECTED_RECOVERY_PEER')
    p=j['failover81'];tag=p['tag']+'-rx';a=next((a for a in p['items'] if a['kind']=='FILTER' and a['fields'].get('comment')==tag),None)
    if a:
        reduced=[r for r in exchange(s,fo.read_words('FILTER')) if r.get('comment')==tag]
        full=[r for r in exchange(s,[fo.PATHS['FILTER']+'print']) if r.get('comment')==tag]
        def safe(rs):
            return [{'id':r.get('.id'),'icmp_options':r.get('icmp-options'),'protocol':r.get('protocol'),'disabled':r.get('disabled'),'dynamic':r.get('dynamic'),'content_match':r.get('content')==a['fields'].get('content')} for r in rs]
        emit('V6_ICMP_READBACK',{'router':name,'expected_icmp_options':a['fields'].get('icmp-options'),'journal_id':a.get('id'),'reduced':safe(reduced),'full':safe(full)})
    return withdraw.cleanup_original(v,peer,j,save,s,name)

def install_runtime():
    current,st=old.read(RUNTIME);new=(HERE/RUNTIME.name).read_bytes()
    need(old.sha(current)==OLD or current==new,'V2_RUNTIME_DRIFT')
    need(old.getjson(V2/'manifest.json')[str(RUNTIME)]['new_sha256']==FIRST,'V2_MANIFEST_DRIFT')
    first=old.getjson(FIRST_BACK/'manifest.json')
    need(first['sha256']==FIRST and first['new_sha256']==OLD and old.sha(old.read(FIRST_BACK/RUNTIME.name)[0])==FIRST,'FIRST_REPAIR_MANIFEST_DRIFT')
    compile(new,str(RUNTIME),'exec')
    if current==new:emit('RUNTIME','ALREADY_REPAIRED');return
    need(not BACK.exists(),'RECOVERY_BACKUP_EXISTS')
    BACK.mkdir(mode=0o700)
    old.atomic(BACK/RUNTIME.name,current)
    old.atomic(BACK/'manifest.json',json.dumps({'sha256':old.sha(current),'new_sha256':old.sha(new),'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid},sort_keys=True).encode())
    old.atomic(RUNTIME,new,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
    need(old.read(RUNTIME)[0]==new,'V2R_RUNTIME_READBACK')
    emit('RUNTIME','EXACT_REPAIR_INSTALLED_PAUSED')

def main():
    need(os.geteuid()==0,'ROOT_REQUIRED')
    # Diagnose the new peer first; failure cannot prevent old-fleet recovery.
    try:new_router()
    except Exception as e:emit('NEW_ROUTER_REVIEW',str(e) if re.fullmatch('[A-Z0-9_]{1,100}',str(e)) else type(e).__name__)
    need(not os.path.lexists(fo.MARKER) and not os.path.lexists(fo.CANARY),'STRICT_NOT_PAUSED')
    need(old.read(V2/'failed-marker')[0].strip()==b'R81_STRICT_FAILOVER_V2','PAUSED_V2_MARKER_PROOF')
    rem=withdraw.remaining()
    need(all(x['peer']==PEER and x['phase'] in ('PREPARE','WITHDRAW') for x in rem),'UNEXPECTED_REMAINING_OVERLAY')
    emit('BEFORE',rem)
    install_runtime()
    # Only the remaining v6 journal is touched. Exact identity and normal
    # v6 controller lock are checked by the previously verified withdrawer.
    if rem:
        withdraw.cleanup_original=withdraw.cleanup
        withdraw.cleanup=details
        withdraw.v6()
    started=time.time();end=started+240;ok=False;ds=old.status()
    while time.time()<end:
        rem=withdraw.remaining();ds=old.status()
        ok=not rem and set(ds)=={6,7} and all(d.get('status')=='SYNCED' and d.get('port_policy_enabled') and d.get('ready')==d.get('synced')==d.get('port_synced') and d.get('ready',0)>=(2 if v==6 else 7) and d.get('review')==d.get('port_review')==d.get('waiting')==0 and d.get('updated',0)>=started-5 for v,d in ds.items())
        if ok:break
        if rem:break
        time.sleep(5)
    emit('REMAINING',rem);emit('ORIGINAL_ROUTING',old.safe_summary(ds))
    print('STRICT_ACTIVATION=NO; GENERAL_FASTTRACK_EDITS=0; VPN_PEER_EDITS=0; VPS_FIREWALL_WRITES=0; SERVICE_RESTARTS=0',flush=True)
    print('RESULT=R81_V2R_ORIGINAL_ROUTING_RESTORED_PASS' if ok else 'RESULT=R81_V2R_RECOVERY_REVIEW',flush=True)
    return 0 if ok else 1

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--apply',action='store_true');a=parser.parse_args()
    if not a.apply:sys.exit('APPLY_REQUIRED')
    os.umask(0o077)
    try:
        with os.fdopen(os.open('/run/genius-r81-strict-v2.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600),'r+') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            sys.exit(main())
    except Exception as e:
        emit('REVIEW',str(e) if re.fullmatch('[A-Z0-9_]{1,100}',str(e)) else type(e).__name__);sys.exit(1)
