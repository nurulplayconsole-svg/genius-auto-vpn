#!/usr/bin/env python3
"""Qualify the reboot-safe local fallback permission without customer writes.

Uses the already-running VPS heartbeat. The only newly enabled resources
are an isolated marker receiver, unreferenced source list and unreferenced
scheduler/sentinel. New negated/positive source-list guard/fallback matchers
are disabled throughout. No existing router objects or services are altered.
"""
import json,os,re,shutil,subprocess,sys,tempfile,time
from pathlib import Path
import failover_lease_guard81 as g
import source_failover_cleanup_exact81 as x
from source_failover_counter81 import equivalent
from source_failover_lease81 import sec
from source_manual_audit81 import code
from r8125_disabled_stage import Journal,OID
from source_failover_router_stage81 import eq

HERE=Path(__file__).resolve().parent
P=g.PATHS
need=x.need
def emit(k,v):print('R81_LEASE_GUARD_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def yes(v):return v in ('true','yes')
def cmd(k,op,f):
    need(k in P and op in ('add','set','remove'),'PILOT_WRITE_SCOPE')
    return [P[k]+op]+['='+a+'='+('yes' if b=='true' else 'no' if b=='false' else b) for a,b in f.items()]
def normalize_address(a,b):
    try:return g.net(a)==g.net(b)
    except (ValueError,TypeError):return False

class Pilot:
    def __init__(self,args):
        self.v,self.peer,self.identity,hj,self.read,self.call=args
        self.journal=Journal(hj.path.parent/('r81-lease-guard-pilot-'+str(self.v)+'.json'))
        need(hj.load() is None,'OLD_HEALTH_JOURNAL')
        self.tag=g.tag_for(self.identity,self.v,True)
    def rows(self,k,props=None,q=()):
        if props is None:return self.call([P[k]+'print',*q])
        return self.read(P[k],props,q)
    def item(self,a):
        k,f=a['kind'],a['fields']
        field,value=('name',self.tag) if k=='SCHED' else (('chain',self.tag+'-state') if a['type']=='state' else ('comment',f['comment']))
        if k=='LIST':
            rows=self.rows(k,None,['?list='+f['list']])
        elif k=='SCHED':
            rows=self.rows(k,'.id,name,disabled,comment',['?name='+self.tag])
            if not any(r.get('name')==self.tag for r in rows):rows=self.rows(k,'.id,name,disabled,comment')
        else:
            # Complete v6 rows avoid incomplete reduced readback.
            rows=self.rows(k,None)
        return x.one(rows,field,value)
    def same(self,a,r,mutable=()):
        k,f=a['kind'],a['fields']
        need(r is not None and OID.fullmatch(r.get('.id','')) and not yes(r.get('dynamic')),'PILOT_OBJECT_ID')
        if a.get('id'):need(r['.id']==a['id'],'PILOT_ID_DRIFT')
        if k=='SCHED':
            sc=x.one(self.rows(k,'.id,name,on-event',['?name='+self.tag]),'name',self.tag)
            pa=x.one(self.rows(k,'.id,name,interval,policy',['?name='+self.tag]),'name',self.tag)
            need(sc and pa and sc['.id']==r['.id']==pa['.id'] and x.script_equal(sc.get('on-event'),f['on-event']),'SCHEDULER_SCRIPT_DRIFT')
            need(sec(pa.get('interval'))==3 and {p for p in pa.get('policy','').split(',') if p and not p.startswith('!')}=={'read','write'},'SCHEDULER_POLICY')
            need(r.get('comment') in (None,'',f['comment']),'SCHEDULER_COMMENT_DRIFT')
            return
        bad=[]
        for a0,b in f.items():
            if a0 in mutable:continue
            v=r.get(a0)
            if a0 in ('src-address','dst-address','address'):ok=normalize_address(v,b)
            elif a0=='icmp-options':ok=equivalent(a0,v,b)
            elif a0=='protocol' and b=='icmp':ok=equivalent(a0,v,b)
            else:ok=eq(a0,v,b)
            if not ok:bad.append(a0)
        if bad:emit('SHAPE_MISMATCH',{'version':self.v,'kind':k,'fields':bad})
        need(not bad,'PILOT_SHAPE_DRIFT')
        if a['type']=='state':need(re.fullmatch(r'[0-9]+:[0-3]',r.get('comment','')),'STATE_MEMO')
    def draft(self):
        from source_failover_router_stage81 import port_items
        hj=self.journal.path.parent
        base=Journal(hj/('r49-stage.json' if self.v==7 else 'route71-3.json')).load()
        need(base and base.get('pending') is None,'BASE_NOT_READY')
        pp=port_items(base)
        old=next(a['fields'] for a in pp['objects'] if a['kind']=='MANGLE' and a['fields'].get('action')=='mark-connection')
        src=old['src-address'];rx,state,scheduler,sources=g.health_specs(self.v,self.peer,self.tag,[src],pilot=True)
        shared={k:old[k] for k in ('in-interface','src-address','protocol','dst-port','dst-address-type','dst-address-list')}
        # Independent list namespace: no references to production tags.
        shared['dst-address-list']=self.tag+'-src'
        iface='genius-auto-vpn-r16' if self.v==7 else 'genius-l2tp-r70'
        guard=dict(shared,chain='forward',action='drop',**{'src-address-list':'!'+self.tag+'-down','out-interface':'!'+iface,'comment':self.tag+'-guard','disabled':'true'})
        track=dict(shared,chain='prerouting',action='mark-connection',**{'src-address-list':self.tag+'-down','new-connection-mark':self.tag+'-fb','passthrough':'true','comment':self.tag+'-track','disabled':'true'})
        wan=dict(shared,chain='prerouting',action='mark-routing',**{'src-address-list':self.tag+'-down','new-routing-mark':'main','passthrough':'false','comment':self.tag+'-wan','disabled':'true'})
        rr=[('LIST','source',sources[0]),('FILTER','rx',rx),('FILTER','state',state),('FILTER','guard',guard),('MANGLE','track',track),('MANGLE','wan',wan),('SCHED','sched',scheduler)]
        return {'schema':1,'binding':self.identity,'version':self.v,'source':g.net(src),'tag':self.tag,'resources':[{'kind':k,'type':t,'fields':f} for k,t,f in rr]}
    def load(self):
        j=self.journal.load()
        need(j and j['binding']==self.identity and j['version']==self.v and j['tag']==self.tag,'PILOT_JOURNAL_BINDING')
        return j
    def a(self,j,t):return next(r for r in j['resources'] if r['type']==t)
    def leases(self,j):
        rows=self.rows('LIST',None,['?list='+self.tag+'-down'])
        rows=[r for r in rows if r.get('list')==self.tag+'-down']
        for r in rows:
            need(OID.fullmatch(r.get('.id','')) and r.get('comment')==self.tag+'-lease' and normalize_address(r.get('address'),j['source']) and yes(r.get('dynamic')) and not yes(r.get('disabled')),'FOREIGN_OR_STATIC_WAN_LEASE')
            need(0<sec(r.get('timeout'))<=g.LEASE,'WAN_LEASE_EXPIRY')
        need(len(rows)<=1,'DUPLICATE_WAN_LEASE')
        return rows
    def install(self):
        need(self.journal.load() is None,'INTERRUPTED_PILOT')
        j=self.draft()
        need(not self.leases(j),'PILOT_LEASE_COLLISION')
        for a in j['resources']:need(self.item(a) is None,'PILOT_RESOURCE_COLLISION')
        self.journal.save(j)
        for a in j['resources']:
            k,f=a['kind'],a['fields'];args=dict(f)
            if a['type']=='rx':
                anchor=next((r['.id'] for r in self.rows('FILTER',None) if r.get('chain')=='input' and not yes(r.get('dynamic')) and OID.fullmatch(r.get('.id',''))),None)
                if anchor:args['place-before']=anchor
            a['attempted']=True;self.journal.save(j)
            self.call(cmd(k,'add',args));row=self.item(a)
            if row and (a['type'] not in ('guard','track','wan','sched') or yes(row.get('disabled'))):
                a['id']=row['.id'];self.journal.save(j)
            self.same(a,row)
            if a['type'] in ('guard','track','wan'):need(yes(row.get('disabled')),'CANDIDATE_NOT_DISABLED')
        a=self.a(j,'sched');row=self.item(a)
        # Explicit v6 disabled set before enabling, as previously qualified.
        self.call(cmd('SCHED','set',{'.id':row['.id'],'disabled':'true'}))
        row=self.item(a);self.same(a,row);need(yes(row.get('disabled')),'SCHEDULER_DISABLED')
        self.call(cmd('SCHED','set',{'.id':row['.id'],'disabled':'false'}))
        row=self.item(a);self.same(a,row);need(row.get('disabled','false') in ('no','false'),'SCHEDULER_ENABLE')
        return {'resources':len(j['resources']),'disabled_policy_rules':3}
    def observe(self):
        j=self.load()
        a=self.a(j,'state');r=self.item(a);self.same(a,r,('comment','disabled'))
        n,m=map(int,r['comment'].split(':'))
        leases=self.leases(j)
        return {'counter':n,'missed':m,'healthy':not yes(r.get('disabled')),'wan_leases':len(leases),'lease_dynamic':bool(leases),'lease_max_seconds':max([sec(r['timeout']) for r in leases],default=0)}
    def receiver(self,enabled):
        j=self.load();a=self.a(j,'rx');r=self.item(a);self.same(a,r,('disabled',))
        self.call(cmd('FILTER','set',{'.id':r['.id'],'disabled':'false' if enabled else 'true'}))
        r2=self.item(a);self.same(a,r2,('disabled',));need(yes(r2.get('disabled'))!=enabled,'RX_MODE_READBACK')
        return {'receiver_enabled':enabled}
    def cleanup(self):
        if self.journal.load() is None:return {'removed':0,'cleanup':'PASS'}
        j=self.load();removed=0
        for t in ('sched','guard','track','wan','state','rx'):
            a=self.a(j,t);r=self.item(a)
            if r is None:continue
            need(a.get('attempted') is True,'UNATTEMPTED_OBJECT')
            mutable=('comment','disabled') if t=='state' else ('disabled',) if t=='rx' else ()
            try:self.same(a,r,mutable)
            except ValueError:
                # Cleanup only an acknowledged ID with exact unique comment
                # and explicit disabled proof for a failed matcher shape.
                need(t in ('guard','track','wan') and a.get('id')==r['.id'] and r.get('comment')==a['fields']['comment'] and yes(r.get('disabled')),'CLEANUP_ID_REVIEW')
            if t=='sched':
                self.call(cmd('SCHED','set',{'.id':r['.id'],'disabled':'true'}))
                r=self.item(a);self.same(a,r);need(yes(r.get('disabled')),'SCHEDULER_DISABLE')
            if t in ('guard','track','wan'):need(yes(r.get('disabled')),'PILOT_RULE_ACTIVATED')
            self.call(cmd(a['kind'],'remove',{'.id':r['.id']}))
            need(self.item(a) is None,'PILOT_REMOVE_READBACK');removed+=1
        for r in self.leases(j):
            self.call(cmd('LIST','remove',{'.id':r['.id']}))
        need(not self.leases(j),'WAN_LEASE_CLEANUP')
        a=self.a(j,'source');r=self.item(a)
        if r:
            self.same(a,r);self.call(cmd('LIST','remove',{'.id':r['.id']}))
            need(self.item(a) is None,'SOURCE_CLEANUP');removed+=1
        self.journal.path.unlink()
        return {'removed':removed,'cleanup':'PASS'}

def exercise(v):
    run=x.run_v7 if v==7 else x.run_v6
    def action(name,*a):
        for attempt in range(3):
            try:return run(lambda *args:getattr(Pilot(args),name)(*a))
            except (ConnectionError,TimeoutError,OSError):
                if attempt==2:raise
                time.sleep(.5)
    def wait(pred,limit=30):
        end=time.monotonic()+limit
        while time.monotonic()<end:
            r=action('observe')
            if pred(r):return r
            time.sleep(1)
        raise ValueError('LEASE_TRANSITION_TIMEOUT')
    out={'version':v,'router':x.TARGETS[v][0]}
    try:
        emit('INSTALLED',dict(action('install'),version=v))
        up=wait(lambda r:r['healthy'] and not r['wan_leases'] and r['counter']>0)
        emit('UP',dict(up,version=v))
        action('receiver',False)
        down=wait(lambda r:r['missed']==3 and not r['healthy'] and r['wan_leases']==1 and r['lease_dynamic'])
        emit('DOWN_DYNAMIC_PERMISSION',dict(down,version=v))
        # A new short-lived permission must still exist after the original
        # one could have expired. Keep the API disconnected during the wait.
        time.sleep(g.LEASE+1)
        renewed=wait(lambda r:r['missed']==3 and r['wan_leases']==1 and r['lease_dynamic'])
        emit('RENEWED',dict(renewed,version=v))
        action('receiver',True)
        restored=wait(lambda r:r['healthy'] and r['counter']>down['counter'] and not r['wan_leases'])
        emit('RECOVERED_NO_WAN_PERMISSION',dict(restored,version=v))
        out['result']='PASS'
    except Exception as e:out.update(result='REVIEW',reason=code(e));emit('TEST_REVIEW',out)
    finally:
        try:out.update(action('cleanup'))
        except Exception as e:out.update(cleanup='REVIEW',cleanup_reason=code(e))
    return out

def main():
    if sys.argv[1:]==['--v7-worker']:
        emit('V7',exercise(7));return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    report=[]
    with tempfile.TemporaryDirectory(prefix='genius-r81-lease-guard-',dir='/run') as temp:
        d=Path(temp);d.chmod(0o755)
        for n in (Path(__file__).name,'failover_lease_guard81.py','source_failover_router_stage81.py','source_failover_cleanup_exact81.py','source_manual_audit81.py','source_failover_probe81.py','source_failover_lease81.py','source_failover_counter81.py','r8125_disabled_stage.py','r8125_port_policy.py'):
            shutil.copyfile(HERE/n,d/n);(d/n).chmod(0o644)
        p=subprocess.run(['systemd-run','--quiet','--wait','--pipe','--collect','--property=User=geniusautovpn5','--property=Group=geniusautovpn5','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18','--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key','--property=RuntimeMaxSec=420s','/usr/bin/python3','-B',str(d/Path(__file__).name),'--v7-worker'],capture_output=True,text=True,timeout=440)
        for line in p.stdout.splitlines():
            if line.startswith(('R81_LEASE_GUARD_','R81_EXACT_CLEANUP_')):print(line,flush=True)
        rows=[json.loads(l.split('=',1)[1]) for l in p.stdout.splitlines() if l.startswith('R81_LEASE_GUARD_V7=')]
        report.extend(rows if p.returncode==0 and len(rows)==1 else [{'version':7,'result':'REVIEW','reason':'V7_WORKER'}])
    r=exercise(6);emit('V6',r);report.append(r)
    ok=len(report)==2 and all(r.get('result')=='PASS' and r.get('cleanup')=='PASS' for r in report)
    print('CUSTOMER_ROUTING_WRITES=0; PRODUCTION_FIREWALL_WRITES=0; EXISTING_SERVICE_RESTARTS=0; PRODUCTION_ACTIVATION=NO',flush=True)
    print('RESULT=R81_LOCAL_WAN_PERMISSION_LEASE_'+('PASS' if ok else 'REVIEW'),flush=True)
    if not ok:sys.exit(1)
if __name__=='__main__':
    try:main()
    except Exception as e:emit('REVIEW',code(e));sys.exit(1)
