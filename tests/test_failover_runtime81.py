import copy,hashlib,json,unittest
from unittest.mock import patch
from pathlib import Path
import failover_runtime81 as f
from failover_strict81 import strict_script, strengthen
from failover_lease_guard81 import rule_plan
from source_failover_activate81 import patch7,patch6,patch_transport
from failover_production_plan81 import decision

class RouterMock:
    def __init__(self,j):
        self.j=j;self.rows={k:[] for k in f.PATHS};self.n=1;self.writes=[]
        self.rows['FILTER']=[{'.id':'*A0','chain':'forward','action':'accept','disabled':'false','dynamic':'false'}]
        self.rows['MANGLE']=[{'.id':'*B0','chain':'prerouting','action':'mark-routing','disabled':'false','dynamic':'false'}]
    def call(self,w):
        if w[0].endswith('/print'):
            assert f.is_read(self.j,w),w
            if w[0] in f.EXTRA:return []
            k=next(k for k,v in f.PATHS.items() if w[0]==v+'print')
            rows=copy.deepcopy(self.rows[k])
            for x in w[2:]:
                a,b=x[1:].split('=',1);rows=[r for r in rows if r.get(a)==b]
            return rows
        assert f.permit(self.j,w),w
        self.writes.append(w)
        k=next(k for k,v in f.PATHS.items() if w[0].startswith(v))
        op=w[0].split('/')[-1];a=dict(x[1:].split('=',1) for x in w[1:])
        if 'disabled' in a:a['disabled']='true' if a['disabled']=='yes' else 'false'
        if 'passthrough' in a:a['passthrough']='true' if a['passthrough']=='yes' else 'false'
        if op=='add':
            before=a.pop('place-before',None);a['.id']=f'*{self.n:X}';self.n+=1;a['dynamic']='false'
            if before:self.rows[k].insert(next(i for i,r in enumerate(self.rows[k]) if r['.id']==before),a)
            else:self.rows[k].append(a)
        if op=='set':
            r=next(r for r in self.rows[k] if r['.id']==a['.id']);r.update(a)
        if op=='remove':
            self.rows[k]=[r for r in self.rows[k] if r['.id']!=a['.id']]
        return []

def plan(port='5222'):
    src='10.100.0.0/16'
    common={'in-interface':'LAN-ZONE','src-address':src,'dst-address-type':'!local'}
    return strengthen(rule_plan(6,'abcdef','10.253.247.3',['8.8.8.0/24'],['8.0.0.0/8'],
       [dict(common,protocol='tcp'),dict(common,protocol='udp')],
       [dict(common,protocol='tcp',**{'dst-port':port}),dict(common,protocol='udp',**{'dst-port':port})],
       [src],['g8125-0123456789ab']),['g8125-0123456789ab'])

class TestRuntime(unittest.TestCase):
    def test_persisted_command_order(self):
        for k,fields in plan()['resources']:
            cmd=f.words(k,'add',fields)
            for anchor in ([None,'*A0'] if k in ('FILTER','MANGLE') else [None]):
                args=dict(fields)
                if anchor:args['place-before']=anchor
                cmd=f.words(k,'add',args)
                j={'failover81':{'schema':1,'tag':plan()['tag'],'phase':'PREPARE',
                    'items':[{'kind':k,'fields':fields,'id':None}],
                    'pending':{'kind':k,'op':'add','key':f.key(k,fields),'words':cmd}}}
                persisted=json.loads(json.dumps(j,sort_keys=True))
                self.assertTrue(f.permit(persisted,cmd),k)
                self.assertFalse(f.permit(persisted,cmd+['=disabled=no']))
    def test_contract_and_script(self):
        for v in (6,7):
            s=strict_script('g81fg0123456789ab',v,['g8125-0123456789ab'])
            self.assertIn('($loc = "U")',s)
            self.assertIn('($loc != "D")',s)
            self.assertIn('timeout=8s',s)
            self.assertIn('$tick',s)
            self.assertEqual(s.count('{'),s.count('}'))
            self.assertLess(len(s.encode()),4090)
        self.assertEqual(decision(reverse_heartbeat='DOWN',local_tunnel='UP',controller_proven=True,misses=8),'VPN_ONLY')
        self.assertEqual(decision(reverse_heartbeat='DOWN',local_tunnel='UNKNOWN',controller_proven=True,misses=8),'BLOCK_WAN')

    def test_activation_update_and_withdrawal(self):
        j={};m=RouterMock(j);r=f.Runtime(j,lambda:None,m.call,lambda:None)
        with patch.object(r,'compile',return_value=plan()),patch.object(r,'safe_receivers'),patch.object(r,'qualify'):
            self.assertTrue(r.sync(6,'abcdef','10.253.247.3',['8.8.8.0/24'],[5222]))
        self.assertEqual(j['failover81']['phase'],'ACTIVE')
        self.assertTrue(j['failover81']['local_heartbeat_absence']=='PASS')
        # Guard enables must precede fallback enables.
        sets=[w for w in m.writes if w[0].endswith('/set') and '=disabled=no' in w]
        fg=[i for i,w in enumerate(sets) if w[0]==f.PATHS['FILTER']+'set']
        mg=[i for i,w in enumerate(sets) if w[0]==f.PATHS['MANGLE']+'set']
        self.assertLess(max(fg),min(mg))
        r.verify()
        self.assertEqual(len(r.project('MANGLE',m.rows['MANGLE'])),1)
        self.assertEqual(len(r.project('FILTER',m.rows['FILTER'])),1)
        # Replace the selected-port set without removing original rules.
        with patch.object(r,'compile',return_value=plan('5222,5223')),patch.object(r,'safe_receivers'),patch.object(r,'qualify'):
            self.assertTrue(r.sync(6,'abcdef','10.253.247.3',['8.8.8.0/24'],[5222,5223]))
        self.assertEqual(j['failover81']['phase'],'ACTIVE')
        self.assertTrue(any(a['fields'].get('dst-port')=='5222,5223' for a in j['failover81']['items']))
        self.assertFalse(any(a['fields'].get('dst-port')=='5222' for a in j['failover81']['items']))
        r.withdraw();self.assertNotIn('failover81',j)
        self.assertEqual(len(m.rows['MANGLE']),1);self.assertEqual(len(m.rows['FILTER']),1)

    def test_anchor_patches(self):
        for rel,fn in (('source-r8125/production_router.py',patch7),('payload/opt/genius-auto-vpn-r55/fleet_transport.py',patch_transport),('payload/opt/genius-l2tp-r70/route71.py',patch6)):
            source=Path(rel).read_text()
            compile(fn(source),rel,'exec')
            with self.assertRaises(ValueError):fn(fn(source))
if __name__=='__main__':unittest.main()
