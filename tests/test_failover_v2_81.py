import copy,json,unittest,tempfile
from pathlib import Path
from unittest.mock import patch
import failover_runtime81 as r
from failover_lease_guard81 import rule_plan
from failover_strict81 import strengthen,strict_script
import source_failover_activate81 as v1
import source_failover_relaunch81 as v2

MARKS=['g47-0123456789abcdef','g8125-0123456789ab']

def plan():
    src='10.100.0.0/16'
    common={'in-interface':'LAN-ZONE','src-address':src,'dst-address-type':'!local'}
    return strengthen(rule_plan(7,'abcdef','10.253.246.6',['8.8.8.0/24'],['8.0.0.0/8'],
      [dict(common,protocol=x) for x in ('tcp','udp')],
      [dict(common,protocol=x,**{'dst-port':'5222'}) for x in ('tcp','udp')],[src],MARKS),MARKS)

def journal():
    p=plan()
    return {'failover81':{'schema':1,'tag':p['tag'],'phase':'PREPARE','version':7,'pending':None,
       'items':[{'kind':k,'fields':dict(f,disabled='false'),'id':'*%X'%(i+1)} for i,(k,f) in enumerate(p['resources'])]}}

def row(i='*AA',s='10.100.0.10:1111',d='8.8.8.8:443',proto='tcp',ft='true'):
    return {'.id':i,'protocol':proto,'src-address':s,'dst-address':d,'fasttrack':ft,'hw-offload':'false','connection-mark':'no-mark'}

class FT(unittest.TestCase):
    def test_exact_selected(self):
        p=journal()['failover81']
        self.assertTrue(r.selected(p,row()))
        self.assertTrue(r.selected(p,row(d='8.9.1.2:5222',proto='udp')))
        for x in (row(s='10.200.0.10:1111'),row(d='8.9.1.2:443'),row(d='9.9.9.9:5222')):
            self.assertFalse(r.selected(p,x))
        legacy=copy.deepcopy(p)
        for a in legacy['items']:
            if a['kind']=='FILTER' and '-guard-' in a['fields'].get('comment',''):a['fields'].pop('src-address',None)
        with self.assertRaisesRegex(ValueError,'FT_SOURCE_UNPROVEN'):r.selected(legacy,row(s='10.200.0.10:1111'))
    def test_shields_exact_existing_marks(self):
        p=plan();sh=[f for k,f in p['resources'] if k=='MANGLE' and '-shield-' in f.get('comment','')]
        self.assertEqual(len(sh),4)
        for f in sh:
            self.assertEqual(f['connection-mark'],'no-mark')
            self.assertEqual(f['src-address-list'],'!'+p['tag']+'-down')
            self.assertEqual(f['action'],'mark-connection')
            self.assertEqual(f['new-connection-mark'],MARKS[1 if 'dst-port' in f else 0])
            self.assertNotIn('new-routing-mark',f)
        self.assertLess(len(strict_script(p['tag'],7,MARKS).encode()),4090)
    def test_exact_removal_and_reused_id(self):
        j=journal();p=j['failover81'];selected=row();foreign=row('*AB',d='9.9.9.9:443');slow=row('*AC',ft='false')
        rows={x['.id']:x for x in (selected,foreign,slow)};removed=[]
        def call(w):
            if w[0].endswith('/print'):
                self.assertTrue(r.is_read(j,w))
                key,val=w[-1][1:].split('=',1)
                return [dict(z) for z in rows.values() if z.get(key)==val]
            self.assertTrue(r.permit(json.loads(json.dumps(j,sort_keys=True)),w))
            self.assertEqual(w,[r.CONN+'remove','=.id=*AA'])
            del rows['*AA'];removed.append('*AA');return []
        rt=r.Runtime(j,lambda:None,call,lambda:None)
        self.assertEqual(rt.drain_fasttrack(),1)
        self.assertEqual(set(rows),{'*AB','*AC'})
        p['flush_pending']={'id':'*AB','digest':r.conn_digest(selected)}
        rt.resolve_flush()
        self.assertEqual(removed,['*AA'])
        self.assertFalse(r.permit(j,[r.CONN+'remove','=.id=*AB']))
    def test_missing_ft_flag_is_review(self):
        j=journal();x=row();x.pop('fasttrack')
        rt=r.Runtime(j,lambda:None,lambda w:[x],lambda:None)
        with self.assertRaisesRegex(ValueError,'FT_FLAG_UNAVAILABLE'):rt.drain_fasttrack()
    def test_transient_invalid(self):
        a={'kind':'FILTER','fields':{'action':'drop','disabled':'false'},'id':'*AA'}
        bad={'.id':'*AA','action':'drop','disabled':'false','invalid':'true'}
        good=dict(bad,invalid='false');rt=r.Runtime({},lambda:None,lambda w:[],lambda:None)
        with patch.object(rt,'lookup',return_value=good),patch.object(r.time,'sleep'):
            self.assertEqual(rt.checked(a,bad),good)
        with patch.object(rt,'lookup',return_value=bad),patch.object(r.time,'sleep'):
            with self.assertRaisesRegex(ValueError,'FAILOVER_INVALID_RULE'):rt.checked(a,bad)
    def test_hardware_ft_probe(self):
        j={'fasttrack':{'.id':'*FF'}}
        def call(w):
            if w[0]=='/ip/firewall/filter/print':return [{'.id':'*FF','action':'fasttrack-connection','connection-mark':'no-mark','hw-offload':'true'}]
            return {
                '/system/resource/print':[{'board-name':'CCR2004-16G-2S+'}],
                '/interface/ethernet/switch/print':[{'type':'Marvell-88E6191X'}],
                '/interface/ethernet/switch/port/print':[],
                '/ip/route/print':[],
                '/interface/wireguard/peers/print':[{'interface':'genius-auto-vpn-r16','persistent-keepalive':'25s','last-handshake':'10s'}],
            }[w[0]]
        rt=r.Runtime(j,lambda:None,call,lambda:None)
        rt.safe_receivers(7);self.assertTrue(rt.fasttrack)
        j['fasttrack']['.id']='*FE'
        with self.assertRaisesRegex(ValueError,'FASTTRACK_REVIEW'):rt.safe_receivers(7)
    def test_source_update_exact_and_retirement(self):
        for path,fn in v1.PATCHES.items():
            rel={'production_router.py':'source-r8125/production_router.py','fleet_transport.py':'payload/opt/genius-auto-vpn-r55/fleet_transport.py','route71.py':'payload/opt/genius-l2tp-r70/route71.py'}[path.name]
            s=fn(Path(rel).read_text());new=v2.upgrade_source(path,s)
            compile(new,str(path),'exec')
            with self.assertRaises(ValueError):v2.upgrade_source(path,new)
            if path.name=='production_router.py':
                self.assertIn('self._fo.withdraw()\n        if self.j[\'state\']==\'OWNED\':',new)
    def test_activation_acceptance_gate(self):
        row={'phase':'ACTIVE','status':'ACTIVE','local':'PASS','fasttrack':'PASS','port_active':True,'pending':False,'updated':10,'resources':2}
        self.assertTrue(v2.passed(row,10))
        for k,val in (('local','PENDING'),('fasttrack',None),('phase','PREPARE'),('pending',True),('updated',9)):
            self.assertFalse(v2.passed(dict(row,**{k:val}),10))
if __name__=='__main__':unittest.main()
