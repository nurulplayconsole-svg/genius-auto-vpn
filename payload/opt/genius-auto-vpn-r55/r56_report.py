"""Root-created sanitized report. Does not fetch feeds or write router state."""
import grp,os,stat,tempfile,json,time,hashlib,ipaddress
from pathlib import Path
from feed_policy import URLS
from policy_snapshot import validate,utc
from datetime import datetime,timezone
PUBLIC=Path('/var/lib/genius-auto-vpn-r56')
REPORT=PUBLIC/'status.json'
HISTORY=Path('/var/lib/genius-auto-vpn-r55/r56-history.json')
MAX_HISTORY=100

def atomic(path,d,mode=0o600,group=None):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.r56-')
    try:
        os.fchmod(fd,mode)
        if group is not None:os.fchown(fd,0,group)
        with os.fdopen(fd,'w') as f:json.dump(d,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def diff(previous,targets):
    old=set(previous);new=set(targets)
    return sorted(new-old),sorted(old-new)

def history(prev,targets,revision,ts):
    if prev is None:return {'revision':revision,'targets':list(targets),'events':[{'updated':ts,'revision':revision,'initial':True,'added':[],'removed':[],'count':len(targets)}]}
    if prev['revision']==revision:return prev
    a,r=diff(prev['targets'],targets)
    return {'revision':revision,'targets':list(targets),'events':([{'updated':ts,'revision':revision,'initial':False,'added':a,'removed':r,'count':len(targets)}]+prev['events'])[:MAX_HISTORY]}

def peer_reports(peers,report,host_good):
    mapped={r['binding']:r for r in report}
    out=[]
    for p in peers:
        r=mapped.get(p['binding'],{});ok=r.get('ok') is True
        if not p['ready']:state='PAUSE_PENDING_OFFLINE' if p['paused'] else 'WAITING'
        elif not ok:state='REVIEW'
        elif p.get('retire',False):state='RETIRE_READY' if r.get('retire_ready') is True and all(r.get(k)==0 for k in ('routes','admitted','draining')) else 'RETIRE_DRAINING'
        elif p['paused']:state='PAUSED' if r.get('routes')==0 and r.get('admitted')==0 and r.get('draining')==0 else 'DRAINING'
        elif p['binding'] in host_good:state='SYNCED'
        else:state='REVIEW'
        out.append({'binding':p['binding'],'ip':p['ip'],'ready':p['ready'],'paused':p['paused'],'status':state,'routes':r.get('routes') if ok else None,'admitted':r.get('admitted') if ok else None,'draining':r.get('draining') if ok else None})
    return out

def transfer(raw,allowed):
    out={}
    for line in raw.splitlines():
        k,rx,tx=line.split()
        if k in allowed:out[allowed[k]]={'rx_bytes':int(rx),'tx_bytes':int(tx)}
    return out

def publish(p,targets,summary,peers,report,good,traffic):
    gid=grp.getgrnam('geniusautovpn5').gr_gid
    st=PUBLIC.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_gid!=gid or stat.S_IMODE(st.st_mode)!=0o750:raise ValueError('REPORT_DIRECTORY')
    old=json.loads(HISTORY.read_text()) if HISTORY.exists() else None
    h=history(old,targets,summary['revision'],summary['updated'])
    if h!=old:atomic(HISTORY,h)
    rows=peer_reports(peers,report,good)
    for row in rows:row.update(traffic.get(row['binding'],{}))
    d={'schema':1,'summary':summary,'source_counts':{k:p['source_counts'][k] for k in URLS},'feed_created_utc':p['created_utc'],'ipv4_addresses':p['ipv4_addresses'],'destinations':list(targets),'history':h['events'],'peers':rows}
    atomic(REPORT,d,0o640,gid)

def error(summary):
    gid=grp.getgrnam('geniusautovpn5').gr_gid
    # Preserve last complete data but do not label old read-back current.
    if REPORT.exists():
        d=json.loads(REPORT.read_text());d['summary']['status']='REVIEW';d['error_at']=summary['updated'];d['error']=summary.get('reason','REVIEW')
    else:d={'schema':1,'summary':summary,'peers':[],'history':[],'source_counts':{},'destinations':[]}
    atomic(REPORT,d,0o640,gid)
