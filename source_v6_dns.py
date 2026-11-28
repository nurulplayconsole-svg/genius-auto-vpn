#!/usr/bin/env python3
"""R81.14: exact, least-privilege v6 DNS scheduler onboarding.
No changes to current VPN endpoint, router groups, routes, firewall or services.
Attempt through existing identity-bound PPP API. RouterOS must authorize it.
Only the deterministic managed scheduler may be added/enabled.
"""
import argparse
import fcntl
import hashlib
import json
from pathlib import Path
import re
import socket
import sys
import time

ROOT='/opt/genius-l2tp-r70'
OLD='34.2.142.71'
DOMAIN='bgp.geniusapps.store'
SCHED='/system/scheduler/'
FIELDS='.id,name,comment,disabled,interval,start-time,policy,on-event,run-count'
TAG='GENIUS-R81-L2TP-DNS'
SLOTS=(2,3)
BASELINES={'/opt/genius-l2tp-r70/fleet.py': '285026323c882f198bd33d4e3db3fe946b4bc51254d796d847ffc8a5004bc326', '/opt/genius-l2tp-r70/route71.py': '17674daeb9fadcc2c7b9ac29fe4504b0958ff34d127e0e10b6df7b2022881dc6', '/opt/genius-l2tp-r70/api_read.py': '3aa6c3a6eb8339978285a9317075cf35067d21c04174acd88625e19bede2731a'}

class Review(Exception):pass
def need(ok,reason):
    if not ok:raise Review(reason)
def emit(k,v):print(k+'='+json.dumps(v,sort_keys=True),flush=True)
def reason(e):return str(e) if isinstance(e,Review) else type(e).__name__

def dns_ok():
    try:return {x[4][0] for x in socket.getaddrinfo(DOMAIN,None,socket.AF_INET,socket.SOCK_STREAM)}=={OLD}
    except OSError:return False

def name(n):
    need(n in SLOTS,'SLOT')
    return 'genius-r81-l2tp-dns-'+str(n)
def marker(n):return 'GENIUS-R81-DNS-OK-'+str(n)

def script(n):
    sn=name(n)
    # Start-at-midnight recurring schedule rather than startup+nonzero interval.
    # DNS failure, non-public address or ownership drift must retain old endpoint.
    blocked=('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3')
    guard=' || '.join('($p in '+x+')' for x in blocked)
    return (':do { :local x [/interface l2tp-client find where name="genius-l2tp-r70" and comment="GENIUS-R70-L2TP" and user="genius-r70-'+str(n)+'"]; '
            ':if ([:len $x] != 1) do={ :error "R81_DNS_BINDING"; }; '
            ':if ([/interface l2tp-client get $x disabled] = true) do={ :error "R81_DNS_DISABLED"; }; '
            ':local p [:resolve "'+DOMAIN+'"]; '
            ':if ([:typeof $p] != "ip") do={ :error "R81_DNS_IPV4"; }; '
            ':if ('+guard+') do={ :error "R81_DNS_NONPUBLIC"; }; '
            ':if ([/interface l2tp-client get $x connect-to] != $p) do={ /interface l2tp-client set $x connect-to=$p; }; '
            ':local y [/system scheduler find where name="'+sn+'"]; '
            ':if ([:len $y] = 1) do={ :if ([/system scheduler get $y run-count] < 3) do={ :log info "'+marker(n)+'"; }; }; '
            '} on-error={ :log warning "GENIUS-R81-DNS-RETRY-'+str(n)+'"; }')

def spec(n):
    return {'name':name(n),'comment':TAG,'interval':'1m','start-time':'00:00:00',
            'policy':'read,write,test','on-event':script(n)}
def normalized_script(s):
    # API usually stores exact source; tolerate outer whitespace and CRLF
    # only, not potentially dangerous in-script edits.
    return s.replace('\r\n','\n').strip()
def matches(x,n,disabled=None):
    s=spec(n)
    try:
        return (bool(re.fullmatch(r'\*[0-9a-fA-F]+',x['.id'])) and
                x['name']==s['name'] and x['comment']==TAG and
                x['interval'] in ('00:01:00','1m','60s') and
                x['start-time']=='00:00:00' and
                set(x['policy'].split(','))=={'read','write','test'} and
                normalized_script(x['on-event'])==normalized_script(s['on-event']) and
                x['disabled'] in ('true','false') and
                (disabled is None or x['disabled']==('true' if disabled else 'false')))
    except (KeyError,TypeError,AttributeError):return False

def rows(c,n):
    x=c.read(SCHED,FIELDS,['?name='+name(n)])
    need(len(x)<=1,'SCHEDULER_COLLISION')
    return x

def mutate(c,r,n,op,args):
    # The caller controls neither path nor arbitrary fields. All writes go
    # through the RouterOS account's actual permission boundary.
    want=spec(n)
    if op=='add':need(args==dict(want,disabled='yes'),'WRITE_SCOPE')
    elif op=='set':
        need(set(args)=={'.id','disabled'} and args['disabled']=='no' and re.fullmatch(r'\*[0-9a-fA-F]+',args['.id']),'WRITE_SCOPE')
    else:raise Review('WRITE_SCOPE')
    return r.bounded(c.s,[SCHED+op]+['='+k+'='+v for k,v in args.items()])

def verify_interface(c,n):
    xs=c.read('/interface/l2tp-client/','.id,name,comment,user,connect-to,running,disabled,use-ipsec,add-default-route,use-peer-dns',['?name=genius-l2tp-r70'])
    need(len(xs)==1,'L2TP_INTERFACE_COUNT')
    x=xs[0]
    need(x.get('name')=='genius-l2tp-r70' and x.get('comment')=='GENIUS-R70-L2TP'
         and x.get('user')=='genius-r70-'+str(n) and x.get('connect-to')==OLD
         and x.get('running')=='true' and x.get('disabled')=='false'
         and all(x.get(k) in ('false','no') for k in ('use-ipsec','add-default-route','use-peer-dns')),'L2TP_INTERFACE_BINDING')

def setup(c,r,n,guard,apply):
    verify_interface(c,n)
    old=rows(c,n)
    if old:need(matches(old[0],n),'SCHEDULER_FOREIGN_OR_DRIFT')
    if not apply:return {'exists':bool(old),'enabled':bool(old and old[0]['disabled']=='false')}
    if not old:
        guard();need(dns_ok(),'DNS_MISMATCH')
        error=False
        try:mutate(c,r,n,'add',dict(spec(n),disabled='yes'))
        except (OSError,ValueError,TimeoutError):error=True
        # Do not retry an ambiguous add. A clean readback is mandatory.
        old=rows(c,n)
        if error and not old:raise Review('API_ADD_REJECTED_OR_UNAVAILABLE')
        need(len(old)==1 and matches(old[0],n,True),'ADD_READBACK')
    if old[0]['disabled']=='true':
        guard();need(dns_ok(),'DNS_MISMATCH')
        error=False
        try:mutate(c,r,n,'set',{'.id':old[0]['.id'],'disabled':'no'})
        except (OSError,ValueError,TimeoutError):error=True
        new=rows(c,n)
        if error and new==old:raise Review('API_ENABLE_REJECTED_OR_UNAVAILABLE')
        need(len(new)==1 and new[0]['.id']==old[0]['.id'] and matches(new[0],n,False),'ENABLE_READBACK')
    else:new=old
    verify_interface(c,n)
    return {'exists':True,'enabled':True,'run_count':int(new[0].get('run-count','0'))}

def snapshot(f,n):
    # Hold the fleet lock only for short local reads; never during network API.
    end=time.monotonic()+60
    while True:
        try:
            with f.lock():
                d=f.load();f.ready_secrets(d)
                active=[x for x in d['rows'] if x['control']=='active']
                need(sorted(x['slot'] for x in active)==list(SLOTS),'FLEET_CHANGED')
                row=next(x for x in active if x['slot']==n)
                need(row.get('api'),'API_NOT_SAVED')
                need(row['api'].get('state')=='API verified','API_NOT_VERIFIED')
                ip=f.peer(n);dev=f.live_links(d).get(ip)
                need(dev is not None,'VPN_NOT_BOUND')
                report=json.loads(f.read(f.STATE/'routing71.json'))
                current=[x for x in report['rows'] if x['slot']==n and x.get('gen')==row['api']['gen']]
                need(len(current)==1 and current[0]['status']=='SYNCED' and 0<=time.time()-report['updated']<=180,'ROUTING_NOT_SYNCED')
                journal=json.loads(f.read(f.STATE/('route71-%d.json'%n)))
                a=row['api']
                need(journal['binding']==[n,row['name'],a['transport'],a['identity'],a['board']],'JOURNAL_BINDING')
                return row,dev
        except BlockingIOError:
            if time.monotonic()>=end:raise Review('FLEET_BUSY')
            time.sleep(.2)

def registry_binding(row):
    # Ignore timestamps refreshed by the independent read-only API monitor.
    return {**row,'api':{k:v for k,v in row['api'].items() if k!='checked'}}

def one(f,r,n,apply):
    row,dev=snapshot(f,n)
    def guard():
        now,current=snapshot(f,n)
        need(registry_binding(now)==registry_binding(row) and current==dev,'PPP_OR_REGISTRY_CHANGED')
    with r.Client(row,dev) as c:
        return setup(c,r,n,guard,apply)

def verify(f,r,n):
    row,dev=snapshot(f,n)
    with r.Client(row,dev) as c:
        verify_interface(c,n)
        xs=rows(c,n)
        need(len(xs)==1 and matches(xs[0],n,False),'SCHEDULER_DRIFT')
        count=int(xs[0].get('run-count','0'))
        logs=c.read('/log/','message',['?message='+marker(n)])
        return {'run_count':count,'dns_success_log':any(x.get('message')==marker(n) for x in logs)}

def main():
    import os
    a=argparse.ArgumentParser();m=a.add_mutually_exclusive_group()
    m.add_argument('--apply',action='store_true');m.add_argument('--verify',action='store_true')
    args=a.parse_args()
    need(os.geteuid()==0,'ROOT_REQUIRED')
    fd=os.open('/run/lock/genius-r81-v6-dns.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    need(dns_ok(),'DNS_MISMATCH')
    for path,h in BASELINES.items():
        need(hashlib.sha256(Path(path).read_bytes()).hexdigest()==h,'SOURCE_BASELINE_DRIFT')
    sys.path.insert(0,ROOT)
    import fleet as f
    import route71 as r
    success=[]
    for n in SLOTS:
        try:
            result=verify(f,r,n) if args.verify else one(f,r,n,args.apply)
            emit('R81_V6_DNS_ROUTER',{'slot':n,**result})
            if args.verify:
                if result['run_count']>0 and result['dns_success_log']:success.append(n)
            elif args.apply:
                if result['enabled']:success.append(n)
            else:success.append(n)
        except Exception as e:
            emit('R81_V6_DNS_REVIEW',{'slot':n,'reason':reason(e)})
    if args.apply and success:
        print('R81_V6_WAIT_FOR_SCHEDULER_RUN',flush=True)
        # Do not hold the fleet lock during the wait.
        deadline=time.monotonic()+125
        todo=list(success);success=[]
        while todo and time.monotonic()<deadline:
            for n in list(todo):
                try:
                    out=verify(f,r,n)
                    if out['run_count']>0 and out['dns_success_log']:
                        emit('R81_V6_DNS_VERIFIED',{'slot':n,**out})
                        success.append(n);todo.remove(n)
                except Exception:pass
            if todo:time.sleep(5)
        for n in todo:emit('R81_V6_DNS_REVIEW',{'slot':n,'reason':'SCHEDULER_RUN_NOT_PROVEN'})
    print('R81_V6_DNS_VERIFIED_COUNT='+str(len(success)),flush=True)
    print('SERVICE_RESTARTS=0')
    if len(success)==len(SLOTS):
        print('RESULT=R81_V6_DNS_'+('MIGRATION_PASS' if args.apply or args.verify else 'PREFLIGHT_PASS'))
    else:
        print('RESULT=R81_V6_DNS_REVIEW')
        raise SystemExit(2)

if __name__=='__main__':
    try:main()
    except (Review,OSError,ValueError,KeyError) as e:
        print('RESULT=R81_V6_DNS_REVIEW_'+reason(e),flush=True)
        raise SystemExit(2)
