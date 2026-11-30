import base64,copy,ipaddress,struct,unittest
from unittest.mock import Mock,patch
import source_ddos_forward_canary81 as m

KEY=base64.b64encode(b'x'*32).decode()
ARGS=[KEY,KEY,'172.16.0.2/32','162.159.192.1',2408,50000,'198.18.22.2','198.18.22.1','genius-auto-vpn-r16','8.8.8.8']
TAG='g81fc12345678'
def frame(src,dst,sport=50001,dport=443,flags=2,proto=6,fragment=0):
    t=struct.pack('!HHIIBBHHH',sport,dport,0,0,0x50,flags,5000,0,0)
    return struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(t),0,fragment,64,proto,0,ipaddress.IPv4Address(src).packed,ipaddress.IPv4Address(dst).packed)+t

class TestCanary(unittest.TestCase):
    def setUp(self):
        self.items=m.plan(TAG,*ARGS);self.by={a['label']:a for a in self.items}
    def test_scope(self):
        s,d=ARGS[6],ARGS[9];ports=set()
        self.assertTrue(m.tcp_scope(frame(s,d),s,d,False,ports))
        self.assertTrue(m.tcp_scope(frame(d,s,443,50001,18),s,d,True,ports))
        self.assertFalse(m.tcp_scope(frame(d,s,443,50002,18),s,d,True,ports))
    def test_udp_preserved(self):
        s,d=ARGS[6],ARGS[9]
        self.assertFalse(m.tcp_scope(frame(s,d,dport=3478,proto=17),s,d,False,set()))
        self.assertFalse(m.tcp_scope(frame(s,d,dport=3478),s,d,False,set()))
        self.assertEqual(self.by['send']['match']['dst-port'],'443')
        self.assertEqual(self.by['mark']['match']['dst-port'],'443')
    def test_bad_packets(self):
        s,d=ARGS[6],ARGS[9]
        for f in (frame(s,d,fragment=8192),frame(s,d)+b'X',frame(s,'1.1.1.1'),frame(s,d,flags=16),frame('198.18.1.3',d)):
            self.assertFalse(m.tcp_scope(f,s,d,False,set()))
    def test_cap_flows(self):
        s,d=ARGS[6],ARGS[9];ports=set()
        for i in range(4):self.assertTrue(m.tcp_scope(frame(s,d,sport=50001+i),s,d,False,ports))
        self.assertFalse(m.tcp_scope(frame(s,d,sport=50008),s,d,False,ports))
    def test_planned_guards(self):
        self.assertEqual(self.by['allow-outer']['match']['src-address'],m.LOCAL+'/32')
        self.assertEqual(self.by['allow-outer']['match']['in-interface'],ARGS[8])
        self.assertEqual(self.by['raw-spoof']['match']['in-interface'],'!'+ARGS[8])
        self.assertEqual(self.by['drop-ipip-in']['match']['action'],'drop')
        self.assertEqual(self.by['drop-warp-out']['match']['action'],'drop')
        self.assertEqual(self.by['send']['match']['out-interface'],TAG+'w')
        self.assertEqual(self.by['return']['match']['in-interface'],TAG+'w')
        self.assertEqual(self.by['peer']['match']['allowed-address'],ARGS[9]+'/32')
    def test_journal(self):
        j=dict(schema=3,route_mode='FORWARDED_IPIP_V1',peer=m.PEER,binding='bound',tag=TAG,args=ARGS,items=copy.deepcopy(self.items),foreign_order={menu:[] for menu in m.MENUS})
        self.assertEqual(m.validate(j,'bound'),self.items)
        j['items'][5]['match']['in-interface']='WAN'
        with self.assertRaises(ValueError):m.validate(j,'bound')
    def test_journal_target(self):
        args=ARGS.copy();args[-1]='192.168.1.1'
        j=dict(schema=3,route_mode='FORWARDED_IPIP_V1',peer=m.PEER,binding='bound',tag=TAG,args=args,items=m.plan(TAG,*args),foreign_order={menu:[] for menu in m.MENUS})
        with self.assertRaises(ValueError):m.validate(j,'bound')
    def test_hidden_selector(self):
        a=self.by['send'];r=dict(a['match'],**{'.id':'*1','disabled':'false'})
        self.assertTrue(m.objmatch(a,r))
        r['src-address-list']='customer'
        self.assertFalse(m.objmatch(a,r))
    def test_match_ipip(self):
        a=self.by['ipip'];r=dict(a['match'],**{'.id':'*1','keepalive':'0,0','allow-fast-path':'false'})
        self.assertTrue(m.objmatch(a,r))
        r['remote-address']='10.253.246.2'
        self.assertFalse(m.objmatch(a,r))
    def test_unset_keepalive_and_default_cleanup(self):
        a=self.by['ipip'];a['attempted']=True
        self.assertEqual(a['match']['keepalive'],'')
        r=dict(a['match'],**{'.id':'*1','disabled':'true'})
        del r['keepalive']
        self.assertTrue(m.objmatch(a,r))
        r['keepalive']='10s,10'
        self.assertFalse(m.objmatch(a,r))
        self.assertTrue(m.cleanup_match(a,r))
        r['disabled']='false'
        self.assertFalse(m.cleanup_match(a,r))
        r['disabled']='true';r['remote-address']='10.253.246.2'
        self.assertFalse(m.cleanup_match(a,r))
    def test_legacy_keepalive_journal(self):
        j=dict(schema=3,route_mode='FORWARDED_IPIP_V1',peer=m.PEER,binding='bound',tag=TAG,args=ARGS,items=copy.deepcopy(self.items),foreign_order={menu:[] for menu in m.MENUS})
        j['items'][1]['match']['keepalive']='0s,0'
        self.assertEqual(m.validate(j,'bound'),j['items'])
        j['items'][1]['match']['keepalive']='10s,10'
        with self.assertRaises(ValueError):m.validate(j,'bound')
    def test_fib_flag_readback(self):
        a=self.by['table'];r=dict(a['match'],**{'.id':'*1','fib':''})
        self.assertTrue(m.objmatch(a,r))
        del r['fib']
        self.assertFalse(m.objmatch(a,r))
    def test_ipip_add_omits_keepalive(self):
        a=self.by['ipip'];f=m.ipip_add_fields(a)
        self.assertNotIn('keepalive',f)
        self.assertEqual(f['disabled'],'yes')
        self.assertEqual(f['local-address'],m.PEER)
        self.assertEqual(f['remote-address'],m.LOCAL)
        self.assertEqual(a['match']['keepalive'],'')
    def test_ipip_unset_exact_disabled_object(self):
        a=self.by['ipip'];a['attempted']=True
        row=dict(a['match'],**{'.id':'*1','disabled':'true','keepalive':'10s,10'})
        after=dict(row,keepalive='')
        journal=Mock();call=Mock()
        j={'items':self.items}
        def write(words):
            self.assertEqual(a['id'],'*1')
            journal.save.assert_called_once_with(j)
            self.assertEqual(words,[m.IPIP+'unset','=.id=*1','=value-name=keepalive'])
        call.side_effect=write
        with patch.object(m,'fieldrow',side_effect=[row,after]):
            self.assertEqual(m.finish_ipip(None,call,a,j,journal),after)
        call.assert_called_once()
    def test_ipip_already_unset_no_mutation(self):
        a=self.by['ipip'];a['attempted']=True
        row=dict(a['match'],**{'.id':'*1','disabled':'true'})
        call=Mock();journal=Mock()
        with patch.object(m,'fieldrow',return_value=row):
            self.assertEqual(m.finish_ipip(None,call,a,{},journal),row)
        call.assert_not_called()
    def test_ipip_unset_stops_for_foreign_or_active(self):
        a=self.by['ipip'];a['attempted']=True;a['id']='*1'
        r=dict(a['match'],**{'.id':'*1','disabled':'true','keepalive':'10s,10'})
        for changes in ({'disabled':'false'},{'.id':'*2'},{'comment':'other'},{'keepalive':'20s,10'}):
            call=Mock();journal=Mock()
            with patch.object(m,'fieldrow',return_value=dict(r,**changes)):
                with self.assertRaisesRegex(ValueError,'IPIP_DISABLED_ADD_IDENTITY'):
                    m.finish_ipip(None,call,a,{},journal)
            call.assert_not_called()
            journal.save.assert_not_called()
    def test_ipip_unset_must_be_read_back(self):
        a=self.by['ipip'];a['attempted']=True
        r=dict(a['match'],**{'.id':'*1','disabled':'true','keepalive':'10s,10'})
        call=Mock()
        with patch.object(m,'fieldrow',return_value=r):
            with self.assertRaisesRegex(ValueError,'OBJECT_IDENTITY'):
                m.finish_ipip(None,call,a,{},Mock())
        call.assert_called_once()
        self.assertTrue(m.cleanup_match(a,r))
    def test_ipip_trap_no_raw_text(self):
        t=m.classify_ipip_trap(['!trap','=category=1','=message=invalid keepalive: hidden data'])
        self.assertEqual(t,{'reason':'IPIP_KEEPALIVE_REJECTED','category':'1'})
        self.assertEqual(m.classify_ipip_trap(['!trap','=message=not allowed by device-mode'])['reason'],'IPIP_PERMISSION_OR_DEVICE_MODE')
        self.assertEqual(m.classify_ipip_trap(['!trap','=category=1','=message=invalid value'])['reason'],'IPIP_ARGUMENT_REJECTED')
        self.assertEqual(m.classify_ipip_trap(['!trap','=category=secret','=message=unknown'])['category'],None)
    def test_dynamic_unknown(self):
        self.assertFalse(m.dynamic_safe([],{'action':'jump','jump-target':'hs','hotspot':'from-client'},'dstnat',self.by,False))
        self.assertTrue(m.dynamic_safe([],{'action':'jump','jump-target':'hs','hotspot':'from-client'},'dstnat',self.by,True))
    def test_rule_order_intent(self):
        for path,chain,first in [(m.FILTER,'forward','send'),(m.FILTER,'input','allow-outer'),(m.MANGLE,'prerouting','mark')]:
            self.assertEqual(next(a for a in reversed(self.items) if a['path']==path and a['match']['chain']==chain)['label'],first)
    def order_fixture(self):
        rows={menu:[] for menu in m.MENUS}
        for n,a in enumerate(self.items,1):
            a.update(id='*%X'%n,attempted=a['path'] not in (m.ADDR,m.ROUTE))
        for menu,chain,owned in m.fence_groups(self.items):
            rows[menu].extend(dict(a['match'],**{'.id':a['id'],'disabled':'false'}) for a in owned)
        return rows
    def test_input_dynamic_exact_other_ingress_disjoint_only_remaining(self):
        remaining=[self.by['drop-test-input']]
        names={TAG+'w',TAG+'i',ARGS[8],'LAN'}
        row={'in-interface':'LAN','action':'accept'}
        self.assertTrue(m.input_disjoint(row,remaining,names))
        self.assertFalse(m.input_disjoint(row,remaining+[self.by['drop-spoof']],names))
        self.assertTrue(m.input_disjoint(dict(row,protocol='tcp'),remaining+[self.by['drop-spoof']],names))
        for x in ('!LAN',TAG+'i','UNKNOWN',''):
            self.assertFalse(m.input_disjoint(dict(row,**{'in-interface':x}),remaining,names))
        self.assertFalse(m.input_disjoint(dict(row,invalid='true'),remaining,names))
    def test_input_dynamic_prefix_proof(self):
        rows=self.order_fixture()
        owned=next(a for p,c,a in m.fence_groups(self.items) if p==m.FILTER and c=='input')
        rs=[r for r in rows[m.FILTER] if r['chain']=='input']
        row={'.id':'*F0','chain':'input','action':'accept','in-interface':'LAN','dynamic':'true'}
        with patch.object(m,'rules',return_value=rs[:3]+[row]+rs[3:]):
            live=m.effective_rows(None,m.FILTER,'input',owned,self.by,False,(False,{TAG+'w',TAG+'i',ARGS[8],'LAN'}))
            self.assertTrue(m.order_good(live,owned))
        # Same row above spoof guard has insufficient proof.
        with patch.object(m,'rules',return_value=[row]+rs):
            live=m.effective_rows(None,m.FILTER,'input',owned,self.by,False,(False,{TAG+'w',TAG+'i',ARGS[8],'LAN'}))
            self.assertFalse(m.order_good(live,owned))
    def run_order_fixture(self,kind):
        rows=self.order_fixture()
        inp=[r for r in rows[m.FILTER] if r['chain']=='input']
        foreign={'.id':'*F0','chain':'input','action':'accept','comment':'private unrelated'}
        if kind=='dynamic':foreign['dynamic']='true'
        rest=[r for r in rows[m.FILTER] if r['chain']!='input']
        rows[m.FILTER]=rest+inp[:3]+[foreign]+inp[3:]
        if kind=='reverse':rows[m.FILTER]=rest+list(reversed(inp))+[foreign]
        baseline={menu:[r['.id'] for r in rs if r['.id']=='*F0' and kind!='dynamic'] for menu,rs in rows.items()}
        def check(reader,a,enabled=True):
            return dict(a['match'],**{'.id':a['id'],'disabled':'false' if a['path'] in m.MENUS else 'true'})
        def move(words):
            menu=words[0].removesuffix('move')
            self.assertTrue(words[0].endswith('move'))
            a=words[1].split('=',2)[2];b=words[2].split('=',2)[2]
            self.assertIn(a,{x['id'] for x in self.items if x['path']==menu})
            r=next(r for r in rows[menu] if r['.id']==a);dest=next(r for r in rows[menu] if r['.id']==b)
            self.assertEqual(r['chain'],dest['chain'])
            self.assertFalse(m.p.switch_set(dest,'dynamic'))
            rows[menu].remove(r);rows[menu].insert(rows[menu].index(dest),r)
        call=Mock(side_effect=move)
        with patch.object(m,'rules',side_effect=lambda reader,menu:rows[menu].copy()),patch.object(m,'check',side_effect=check),patch.object(m,'fence_context',return_value=(False,set())),patch.object(m,'emit'):
            if kind=='dynamic':
                with self.assertRaisesRegex(ValueError,'GUARD_DYNAMIC_ORDER_UNPROVEN'):m.stage_order(None,call,self.items,baseline)
                call.assert_not_called()
            else:
                self.assertTrue(m.stage_order(None,call,self.items,baseline))
                self.assertGreater(call.call_count,0)
                self.assertEqual(m.foreign(None,self.items),baseline)
                self.assertEqual([r['.id'] for r in rows[m.FILTER] if r['chain']=='input'],[r['.id'] for r in inp]+['*F0'])
    def test_repair_static_interleave(self):self.run_order_fixture('static')
    def test_repair_reverse_order(self):self.run_order_fixture('reverse')
    def test_unknown_dynamic_never_moved(self):self.run_order_fixture('dynamic')
    def test_order_stage_refuses_active_interface(self):
        self.order_fixture()
        with patch.object(m,'check',return_value={'disabled':'false'}):
            call=Mock()
            with self.assertRaisesRegex(ValueError,'GUARD_STAGE_INTERFACE_ACTIVE'):m.stage_order(None,call,self.items,{})
            call.assert_not_called()
    def test_order_stage_refuses_address_already_attempted(self):
        self.order_fixture();self.by['warp-address']['attempted']=True
        with patch.object(m,'check',return_value={'disabled':'true'}):
            call=Mock()
            with self.assertRaisesRegex(ValueError,'GUARD_STAGE_ADDRESS_PRESENT'):m.stage_order(None,call,self.items,{})
            call.assert_not_called()
    def test_order_diagnostics_no_customer_details(self):
        self.order_fixture()
        owned=[self.by['drop-test-input']]
        with patch.object(m,'emit') as emit:
            m.order_diag(m.FILTER,'input',[{'.id':'*FF','action':'private string','comment':'secret','in-interface':'customer name','protocol':'private'}],owned,'INITIAL')
            output=str(emit.call_args)
            for text in ('*FF','private','secret','customer name'):self.assertNotIn(text,output)
            self.assertIn('OTHER',output)
if __name__=='__main__':unittest.main()
