#!/usr/bin/env python3
"""Read-only catalog observer; writes candidate hints in /run, never routes."""
import hashlib, ipaddress, json, os, stat, tempfile, time
from pathlib import Path

CATALOG=Path('/var/lib/genius-r81-ddos-discovery/catalog.json')
QUEUE=Path('/run/genius-r81-opss-catalog/ready.json')
HOSTS=('ident.me','tnedi.me','ifconfig.me','api.ip.sb')+('api.seeip.org', 'ip.seeip.org', 'ip.me')
POLL_SECONDS=5
MAX_BYTES=4*1024*1024

def require(v,code):
    if not v:raise ValueError(code)

def read_catalog():
    with os.fdopen(os.open(CATALOG,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=MAX_BYTES,'CATALOG_FILE')
        raw=f.read(MAX_BYTES+1)
    require(len(raw)<=MAX_BYTES,'CATALOG_SIZE')
    return raw

def plan(d,now):
    require(type(d) is dict and d.get('schema')==1 and d.get('activation')=='NOT_ACTIVE' and d.get('route_writes')==0 and type(d.get('updated')) is int and 0<=now-d['updated']<=3600,'CATALOG_STALE')
    p=d['planning'];c=p['coverage'];rows=c['rows']
    require(p['status']=='CANDIDATES_ONLY' and type(rows) is list and 0<len(rows)<=2048 and c['observed_hosts']==c['total_hosts']==len(rows),'COVERAGE')
    byhost={};owners={}
    for row in rows:
        require(type(row) is dict and isinstance(row.get('host'),str) and row['host'] not in byhost and type(row.get('observed_at')) is int and 0<=now-row['observed_at']<=3600,'OBSERVATION')
        ips=row.get('ipv4');require(type(ips) is list and len(ips)<=16 and all(isinstance(x,str) for x in ips),'IP_LIST')
        for a in ips:
            ip=ipaddress.IPv4Address(a)
            require(str(ip)==a and ip.is_global and not ip.is_multicast,'IP_FORMAT')
            owners.setdefault(a,set()).add(row['host'])
        byhost[row['host']]=row
    out=[]
    for h in HOSTS:
        r=byhost.get(h)
        if not r or r.get('dns_status')!='OK' or len(r['ipv4'])!=1 or r.get('genius_prefix_overlap')!=[] or r.get('genius_port_overlap')!=[]:continue
        a=r['ipv4'][0]
        if owners[a]=={h}:out.append({'host':h,'address':a})
    return len(rows),out

def snapshot(now=None):
    now=int(time.time() if now is None else now)
    d={'schema':1,'created':now,'catalog_sha256':None,'catalog_hosts':0,'candidates':[],'routing_authority':False,'status':'REVIEW'}
    try:
        raw=read_catalog()
        count,rows=plan(json.loads(raw),now)
        d.update(catalog_sha256=hashlib.sha256(raw).hexdigest(),catalog_hosts=count,candidates=rows,status='CANDIDATES_ONLY')
    except (OSError,ValueError,KeyError,TypeError,AttributeError):pass
    return d

def publish(d):
    parent=QUEUE.parent;st=parent.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'QUEUE_DIR')
    fd,path=tempfile.mkstemp(dir=parent,prefix='.ready-')
    try:
        with os.fdopen(fd,'w') as f:
            os.fchmod(f.fileno(),0o644)
            json.dump(d,f,sort_keys=True,separators=(',',':'));f.write('\n')
        os.replace(path,QUEUE)
    finally:Path(path).unlink(missing_ok=True)

def main():
    while True:
        start=time.monotonic()
        publish(snapshot())
        time.sleep(max(0.1,POLL_SECONDS-(time.monotonic()-start)))
if __name__=='__main__':main()
