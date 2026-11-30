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
        j=dict(schema=4,route_mode='FORWARDED_IPIP_RAW_V2',peer=m.PEER,binding='bound',tag=TAG,args=ARGS,items=copy.deepcopy(self.items),foreign_order={menu:[] for menu in m.MENUS})
        self.assertEqual(m.validate(j,'bound'),self.items)
        j['items'][5]['match']['in-interface']='WAN'
        with self.assertRaises(ValueError):m.validate(j,'bound')
    def test_journal_target(self):
        args=ARGS.copy();args[-1]='192.168.1.1'
        j=dict(schema=4,route_mode='FORWARDED_IPIP_RAW_V2',peer=m.PEER,binding='bound',tag=TAG,args=args,items=m.plan(TAG,*args),foreign_order={menu:[] for menu in m.MENUS})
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
        j=dict(schema=3,route_mode='FORWARDED_IPIP_V1',peer=m.PEER,binding='bound',tag=TAG,args=ARGS,items=m.plan(TAG,*ARGS,legacy=True),foreign_order={menu:[] for menu in m.MENUS})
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
        if kind.startswith('dynamic'):foreign['dynamic']='true'
        if kind=='dynamic':foreign.update(action='jump',**{'jump-target':'unknown'})
        rest=[r for r in rows[m.FILTER] if r['chain']!='input']
        rows[m.FILTER]=rest+inp[:3]+[foreign]+inp[3:]
        if kind=='reverse':rows[m.FILTER]=rest+list(reversed(inp))+[foreign]
        baseline={menu:[r['.id'] for r in rs if r['.id']=='*F0' and not kind.startswith('dynamic')] for menu,rs in rows.items()}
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
            elif kind=='dynamic-accept':
                self.assertTrue(m.stage_order(None,call,self.items,baseline))
                call.assert_not_called()
                self.assertIn(foreign,rows[m.FILTER])
                self.assertEqual(m.foreign(None,self.items),baseline)
            else:
                self.assertTrue(m.stage_order(None,call,self.items,baseline))
                self.assertGreater(call.call_count,0)
                self.assertEqual(m.foreign(None,self.items),baseline)
                self.assertEqual([r['.id'] for r in rows[m.FILTER] if r['chain']=='input'],[r['.id'] for r in inp]+['*F0'])
    def test_repair_static_interleave(self):self.run_order_fixture('static')
    def test_repair_reverse_order(self):self.run_order_fixture('reverse')
    def test_unknown_dynamic_never_moved(self):self.run_order_fixture('dynamic')
    def test_existing_dynamic_accept_no_move_with_early_proof(self):self.run_order_fixture('dynamic-accept')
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
    def test_raw_ingress_exact_tuple_and_legacy(self):
        self.assertEqual(len(self.items),32)
        self.assertEqual(len(m.plan(TAG,*ARGS,legacy=True)),25)
        self.assertEqual(self.by['raw-ipip-tcp']['match']['src-address'],ARGS[6]+'/32')
        self.assertEqual(self.by['raw-ipip-tcp']['match']['dst-address'],ARGS[9]+'/32')
        self.assertEqual(self.by['raw-ipip-tcp']['match']['dst-port'],'443')
        self.assertEqual(self.by['raw-ipip-tcp']['match']['src-port'],'1024-65535')
        self.assertEqual(self.by['raw-warp-tcp']['match']['src-address'],ARGS[9]+'/32')
        self.assertEqual(self.by['raw-warp-tcp']['match']['dst-address'],ARGS[2])
        self.assertEqual(self.by['raw-warp-tcp']['match']['src-port'],'443')
        self.assertEqual(self.by['raw-warp-tcp']['match']['dst-port'],'1024-65535')
        for label,dev in [('ipip',TAG+'i'),('warp',TAG+'w')]:
            a=self.by['raw-'+label+'-drop']
            self.assertEqual(a['match']['in-interface'],dev)
            self.assertEqual(a['match']['action'],'drop')
            self.assertNotIn('protocol',a['match'])
        self.assertEqual(next(m.fence_groups(self.items))[0],m.RAW)
    def test_raw_hidden_match_refused(self):
        a=self.by['raw-warp-drop']
        r=dict(a['match'],**{'.id':'*1','disabled':'false'})
        self.assertTrue(m.objmatch(a,r))
        for key,value in [('port','53'),('packet-size','64'),('src-address-list','unexpected'),('in-bridge-port','LAN')]:
            self.assertFalse(m.objmatch(a,dict(r,**{key:value})))
    def test_raw_proof_requires_exact_active_owned_order(self):
        rows=self.order_fixture()
        raw=rows[m.RAW]
        lookup={r['.id']:r for r in raw}
        with patch.object(m,'rules',return_value=raw),patch.object(m,'fieldrow',side_effect=lambda r,p,a:lookup.get(a['id'])):
            self.assertEqual(m.raw_ingress_proof(None,self.by),frozenset((TAG+'i',TAG+'w')))
        for bad in (list(reversed(raw)),raw[:-1],raw+[{'.id':'*F0','chain':'prerouting','action':'passthrough','dynamic':'true'}], [dict(raw[0],invalid='true')]+raw[1:]):
            with patch.object(m,'rules',return_value=bad),patch.object(m,'fieldrow',side_effect=lambda r,p,a:lookup.get(a['id'])):
                with self.assertRaisesRegex(ValueError,'RAW_INGRESS_ORDER'):m.raw_ingress_proof(None,self.by)
        with patch.object(m,'rules',return_value=raw),patch.object(m,'fieldrow',side_effect=lambda r,p,a:dict(lookup[a['id']],**{'src-address-list':'unexpected'})),patch.object(m,'emit'):
            with self.assertRaisesRegex(ValueError,'OBJECT_IDENTITY'):m.raw_ingress_proof(None,self.by)
    def test_dynamic_input_protocol_proof_only_with_raw(self):
        remaining=[a for a in reversed(self.items) if a['path']==m.FILTER and a['match']['chain']=='input']
        names={TAG+'w',TAG+'i',ARGS[8],'LAN'}
        for protocol in ('udp','17','icmp','1'):
            r={'action':'accept','protocol':protocol,'dynamic':'true'}
            self.assertFalse(m.input_disjoint(r,remaining,names))
            self.assertTrue(m.input_disjoint(r,remaining,names,{TAG+'w',TAG+'i'}))
        for protocol in ('tcp','6','4','ipencap','!tcp','unknown',None):
            r={'action':'accept','protocol':protocol,'dst-port':'64872','dynamic':'true'}
            self.assertFalse(m.input_disjoint(r,remaining,names,{TAG+'w',TAG+'i'}))
        self.assertFalse(m.input_disjoint({'protocol':'udp','invalid':'true'},remaining,names,{TAG+'w',TAG+'i'}))
        self.assertFalse(m.input_disjoint({'protocol':'udp'},remaining,names,{TAG+'w'}))
    def test_dynamic_input_effective_proof_no_rule_mutation(self):
        rows=self.order_fixture()
        owned=next(a for p,c,a in m.fence_groups(self.items) if p==m.FILTER and c=='input')
        rs=[r for r in rows[m.FILTER] if r['chain']=='input']
        row={'.id':'*F0','chain':'input','action':'accept','protocol':'udp','dynamic':'true'}
        with patch.object(m,'rules',return_value=[row]+rs),patch.object(m,'emit') as emit:
            live=m.effective_rows(None,m.FILTER,'input',owned,self.by,False,(False,{TAG+'w',TAG+'i',ARGS[8]}),{TAG+'w',TAG+'i'})
            self.assertTrue(m.order_good(live,owned))
            self.assertEqual(emit.call_args[0][0],'DYNAMIC_INPUT_RAW_PROOF')
        self.assertEqual(row['action'],'accept')
    def test_schema4_exact_raw_and_schema3_recovery(self):
        j=dict(schema=4,route_mode='FORWARDED_IPIP_RAW_V2',peer=m.PEER,binding='bound',tag=TAG,args=ARGS,items=copy.deepcopy(self.items),foreign_order={menu:[] for menu in m.MENUS})
        self.assertEqual(m.validate(j,'bound'),self.items)
        next(a for a in j['items'] if a['label']=='raw-warp-tcp')['match']['src-port']='53'
        with self.assertRaisesRegex(ValueError,'JOURNAL_ITEM'):m.validate(j,'bound')
        j.update(schema=3,route_mode='FORWARDED_IPIP_V1',items=m.plan(TAG,*ARGS,legacy=True))
        self.assertEqual(len(m.validate(j,'bound')),25)
    def test_early_input_exact_and_filter_dynamic_accept(self):
        rows=self.order_fixture()
        inp=[r for r in rows[m.MANGLE] if r['chain']=='input']
        lookup={r['.id']:r for r in inp}
        context=(False,{TAG+'w',TAG+'i',ARGS[8]})
        with patch.object(m,'rules',return_value=inp),patch.object(m,'fieldrow',side_effect=lambda r,p,a:lookup.get(a['id'])):
            self.assertTrue(m.early_input_proof(None,self.by,context))
        owned=next(a for p,c,a in m.fence_groups(self.items) if p==m.FILTER and c=='input')
        rs=[r for r in rows[m.FILTER] if r['chain']=='input']
        for proto in ('tcp','udp','4',None):
            row={'.id':'*FF','chain':'input','action':'accept','protocol':proto,'dynamic':'true'}
            with patch.object(m,'rules',return_value=[row]+rs),patch.object(m,'emit'):
                self.assertTrue(m.order_good(m.effective_rows(None,m.FILTER,'input',owned,self.by,False,context,early_input=True),owned))
                self.assertFalse(m.order_good(m.effective_rows(None,m.FILTER,'input',owned,self.by,False,context),owned))
    def test_early_input_unknown_predecessor_and_hidden_selector_fail(self):
        rows=self.order_fixture()
        inp=[r for r in rows[m.MANGLE] if r['chain']=='input']
        lookup={r['.id']:r for r in inp}
        context=(False,{TAG+'w',TAG+'i',ARGS[8]})
        blocker={'.id':'*FF','chain':'input','action':'accept','dynamic':'true'}
        for bad in ([blocker]+inp,inp[:-1],list(reversed(inp)),[dict(inp[0],invalid='true')]+inp[1:]):
            with patch.object(m,'rules',return_value=bad),patch.object(m,'fieldrow',side_effect=lambda r,p,a:lookup.get(a['id'])):
                with self.assertRaisesRegex(ValueError,'EARLY_INPUT_ORDER'):m.early_input_proof(None,self.by,context)
        with patch.object(m,'rules',return_value=inp),patch.object(m,'fieldrow',side_effect=lambda r,p,a:dict(lookup[a['id']],**{'packet-size':'64'})),patch.object(m,'emit'):
            with self.assertRaisesRegex(ValueError,'OBJECT_IDENTITY'):m.early_input_proof(None,self.by,context)
    def test_early_spoof_guard_does_not_filter_legitimate_management(self):
        a=self.by['early-spoof-input']['match']
        self.assertEqual(a['in-interface'],'!'+ARGS[8])
        self.assertEqual(a['protocol'],'4')
        self.assertEqual(a['src-address'],m.LOCAL+'/32')
        self.assertEqual(a['dst-address'],m.PEER+'/32')
        self.assertEqual(a['action'],'drop')
        self.assertEqual(self.by['early-test-input']['match']['chain'],'input')
        self.assertEqual(self.by['early-warp-input']['match']['chain'],'input')
        self.assertFalse(any(x['match'].get('action')=='accept' for x in self.items if x['label'].startswith('early-')))
    def test_outage_toggle_exact_owned_journal(self):
        for label in ('route','peer'):
            a=self.by[label];a.update(id='*A',attempted=True)
            j={'items':self.items};journal=Mock();call=Mock()
            before=dict(a['match'],**{'.id':'*A','disabled':'false'})
            after=dict(before,disabled='true')
            def mutate(words):
                self.assertEqual(words,[a['path']+'set','=.id=*A','=disabled=yes'])
                self.assertEqual(j['outage_intent'],{'label':label,'disabled':True})
                journal.save.assert_called_once_with(j)
            call.side_effect=mutate
            with patch.object(m,'fieldrow',side_effect=[before,after]):
                m.owned_toggle(None,call,j,journal,a,True)
            self.assertNotIn('outage_intent',j);self.assertEqual(journal.save.call_count,2)
            call=Mock();journal=Mock()
            with patch.object(m,'fieldrow',side_effect=[after,before]):
                m.owned_toggle(None,call,j,journal,a,False)
            self.assertEqual(call.call_args[0][0],[a['path']+'set','=.id=*A','=disabled=no'])
    def test_outage_toggle_wrong_state_no_mutation(self):
        a=self.by['route'];a.update(id='*A',attempted=True)
        for row in (dict(a['match'],**{'.id':'*B','disabled':'false'}),dict(a['match'],**{'.id':'*A','disabled':'true'}),dict(a['match'],**{'.id':'*A','disabled':'UNKNOWN'})):
            call=Mock();journal=Mock()
            with patch.object(m,'fieldrow',return_value=row),patch.object(m,'emit'):
                with self.assertRaises(ValueError):m.owned_toggle(None,call,{'items':self.items},journal,a,True)
            call.assert_not_called();journal.save.assert_not_called()
    def test_outage_toggle_never_foreign_or_nonroute(self):
        a=self.by['warp'];a.update(id='*A',attempted=True)
        for item in (a,dict(self.by['peer'],id='*A',attempted=True),dict(self.by['route'],id='*A',attempted=True)):
            with patch.object(m,'check') as check:
                call=Mock()
                with self.assertRaisesRegex(ValueError,'OUTAGE_TOGGLE_SCOPE'):m.owned_toggle(None,call,{'items':self.items},Mock(),item,True)
                call.assert_not_called();check.assert_not_called()
    def test_outage_toggle_uncertain_retains_intent(self):
        a=self.by['route'];a.update(id='*A',attempted=True)
        j={'items':self.items}
        row=dict(a['match'],**{'.id':'*A','disabled':'false'})
        with patch.object(m,'fieldrow',return_value=row):
            with self.assertRaises(TimeoutError):m.owned_toggle(None,Mock(side_effect=TimeoutError),j,Mock(),a,True)
        self.assertEqual(j['outage_intent'],{'label':'route','disabled':True})
    def phase(self,expected_mode,delta,**overrides):
        mode=expected_mode
        up=mode in ('UP','RECOVERED')
        result=dict(mode=mode,sent=4,received=3 if up else 0,tls=up,returncode=0 if up else 28)
        result.update(overrides)
        before=[100]*6;after=[a+b for a,b in zip(before,delta)]
        with patch.object(m,'emit'):
            return m.phase_evidence(mode,result,before,after)
    def test_phase_positive_recovery_requires_actual_byte_and_packet_counters(self):
        for mode in ('UP','RECOVERED'):
            self.assertEqual(self.phase(mode,[40,50,4,4,3,0])['warp_rx_delta'],40)
            for delta in ([0,50,4,4,3,0],[40,50,0,4,3,0],[40,50,4,0,3,0],[40,50,4,4,0,0]):
                with self.assertRaises(ValueError):self.phase(mode,delta)
            with self.assertRaises(ValueError):self.phase(mode,[40,50,4,4,3,0],tls=False)
    def test_phase_route_down_attributed_no_send_or_return(self):
        for drops in (0,4):
            self.assertEqual(self.phase('ROUTE_DOWN',[0,0,4,0,0,drops])['forward_drop_packets'],drops)
        for delta in ([0,0,0,0,0,0],[0,0,4,1,0,4],[0,0,4,0,1,4],[0,0,4,0,0,-1]):
            with self.assertRaises(ValueError):self.phase('ROUTE_DOWN',delta)
    def test_phase_peer_down_requires_actual_wg_direction(self):
        self.assertEqual(self.phase('PEER_DOWN',[-100,-100,4,4,0,0])['forward_send_packets'],4)
        for delta in ([0,0,4,0,0,0],[0,0,4,4,1,0]):
            with self.assertRaises(ValueError):self.phase('PEER_DOWN',delta)
    def test_negative_phase_rejects_tls_return_wrong_error_no_traffic(self):
        for mode,delta in (('ROUTE_DOWN',[0,0,4,0,0,4]),('PEER_DOWN',[0,0,4,4,0,0])):
            for overrides in ({'tls':True},{'received':1},{'returncode':60},{'returncode':0},{'sent':0},{'mode':'UP'}):
                with self.assertRaises(ValueError):self.phase(mode,delta,**overrides)
    def test_outage_disabled_flag_encoding(self):
        for row,expected in (({},(False,'ABSENT')),({'disabled':'false'},(False,'FALSE')),({'disabled':'no'},(False,'FALSE')),({'disabled':'true'},(True,'TRUE')),({'disabled':'yes'},(True,'TRUE')),({'disabled':''},(True,'PRESENT_FLAG'))):
            self.assertEqual(m.disabled_flag(row),expected)
        for v in ('maybe','0','1',None):
            with self.assertRaisesRegex(ValueError,'OUTAGE_DISABLED_FLAG_UNKNOWN'):m.disabled_flag({'disabled':v})
    def test_outage_missing_unset_only_and_positive_disabled_proof(self):
        for label in ('route','peer'):
            a=self.by[label];a.update(id='*A',attempted=True)
            j={'items':self.items}
            before=dict(a['match'],**{'.id':'*A'})
            after=dict(before,disabled='')
            with patch.object(m,'fieldrow',side_effect=[before,after]),patch.object(m,'emit'):
                m.owned_toggle(None,Mock(),j,Mock(),a,True)
            with patch.object(m,'fieldrow',side_effect=[after,before]),patch.object(m,'emit'):
                m.owned_toggle(None,Mock(),j,Mock(),a,False)
            # A missing flag after disable is never sufficient.
            with patch.object(m,'fieldrow',side_effect=[before,before]),patch.object(m,'emit'):
                with self.assertRaisesRegex(ValueError,'OUTAGE_DISABLED_UNPROVEN'):m.owned_toggle(None,Mock(),j,Mock(),a,True)
            self.assertEqual(j['outage_intent'],{'label':label,'disabled':True})
    def test_outage_counter_zero_only_allowed_initial(self):
        self.assertEqual(m.packet_counter({},True),0)
        self.assertEqual(m.packet_counter({'packets':'0'}),0)
        self.assertEqual(m.packet_counter({'packets':'12'}),12)
        for row in ({},{'packets':''},{'packets':'-1'},{'packets':'unknown'}):
            with self.assertRaises(ValueError):m.packet_counter(row)
    def test_outage_counter_exact_stats_fallback(self):
        a=self.by['raw-ipip-tcp'];a.update(id='*A',attempted=True)
        row=dict(a['match'],**{'.id':'*A'})
        stats={'comment':a['match']['comment'],'.id':'*A','packets':'12'}
        with patch.object(m,'check',return_value=row),patch.object(m.p,'rows',return_value=[stats]) as read:
            self.assertEqual(m.owned_packet_counter(None,a),12)
            read.assert_called_once_with(None,a['path'],'comment,packets',['=stats=','?comment='+a['match']['comment']])
        with patch.object(m,'check',return_value=row),patch.object(m.p,'rows',return_value=[dict(stats,**{'.id':'*B'})]):
            with self.assertRaisesRegex(ValueError,'OUTAGE_STATS_IDENTITY'):m.owned_packet_counter(None,a)
if __name__=='__main__':unittest.main()
