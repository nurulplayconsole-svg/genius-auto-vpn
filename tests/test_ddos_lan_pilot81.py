import base64, contextlib, copy, io, ipaddress, json, os, sys, tempfile, types, unittest
from pathlib import Path
from contextlib import ExitStack
from unittest.mock import Mock,patch
import source_ddos_lan_pilot81 as m
K=base64.b64encode(b'x'*32).decode()
ARGS=[K,K,'172.16.0.2/32','162.159.192.1',2408,50000,'LAN-ZONE','10.100.0.0/16','8.8.8.8']
TAG='g81dp12345678'
class TestLanPilot(unittest.TestCase):
    def setUp(self):
        self.items=m.plan(TAG,*ARGS);self.by={a['label']:a for a in self.items}
        self.j=dict(schema=1,route_mode=m.MODE,peer=m.c.PEER,binding='b',tag=TAG,args=ARGS[:],items=self.items,foreign_order={k:[] for k in m.c.MENUS},lease_attempted=False,lease_id=None,admitted=False)
        for i,a in enumerate(self.items):a['id']='*'+format(i+1,'X');a['attempted']=True
    def row(self,a,disabled='false'):
        return dict(a['match'],**{'.id':a['id'],'disabled':disabled})
    def lease(self,**kw):
        return dict({'list':TAG+'-lease','comment':TAG+'-lease','address':'8.8.8.8','dynamic':'true','disabled':'false','timeout':'00:00:54','.id':'*99'},**kw)
    def test_plan_exact_shared_lease_and_scope(self):
        for label in ('mark','guard','nat'):
            f=self.by[label]['match'];self.assertEqual(f['dst-address'],'8.8.8.8/32');self.assertEqual(f['dst-address-list'],TAG+'-lease')
            self.assertEqual((f['protocol'],f['dst-port'],f['src-address']),('tcp','443','10.100.0.0/16'))
        self.assertEqual(self.by['mark']['match']['in-interface'],'LAN-ZONE')
        self.assertEqual(self.by['guard']['match']['out-interface'],'!'+TAG+'w')
        self.assertFalse(any(a['match'].get('action')=='accept' for a in self.items))
    def test_mark_egress_guard_independent_of_expiry(self):
        f=self.by['mark-egress-guard']['match']
        self.assertEqual(f['routing-mark'],TAG+'t');self.assertEqual(f['action'],'drop');self.assertEqual(f['out-interface'],'!'+TAG+'w')
        self.assertNotIn('dst-address-list',f)
    def test_return_counter_never_accepts(self):
        f=self.by['return-counter']['match'];self.assertEqual(f['action'],'return');self.assertEqual(f['src-port'],'443')
        self.assertEqual(f['connection-state'],'established')
    def test_ingress_guards(self):
        self.assertNotIn('drop-warp-new',self.by)
        jump=self.by['return-jump']['match'];drop=self.by['return-drop']['match'];ret=self.by['return-counter']['match']
        self.assertEqual((jump['chain'],jump['action'],jump['in-interface'],jump['jump-target']),('forward','jump',TAG+'w',TAG+'r'))
        self.assertEqual(drop,{'chain':TAG+'r','action':'drop','comment':TAG+'-return-drop'})
        self.assertEqual(ret,{'chain':TAG+'r','action':'return','comment':TAG+'-return-counter','in-interface':TAG+'w','out-interface':'LAN-ZONE','src-address':'8.8.8.8/32','dst-address':'10.100.0.0/16','protocol':'tcp','src-port':'443','connection-state':'established'})
        self.assertEqual(self.by['drop-warp-unleased']['match']['dst-address-list'],'!'+TAG+'-lease')
    def test_shape_journal(self):
        m.validate(self.j,'b')
        self.by['mark']['match']['dst-port']='3478'
        with self.assertRaises(ValueError):m.validate(self.j,'b')
    def test_journal_binding(self):
        with self.assertRaises(ValueError):m.validate(self.j,'other')
    def test_lease_identity(self):
        self.assertTrue(m.lease_identity(self.j,self.lease(),60))
        for drift in ({'dynamic':'false'},{'timeout':'1m1s'},{'address':'8.8.8.0/24'},{'comment':'foreign'},{'timeout':'0s'},{'timeout':'never'},{'disabled':'true'}):
            self.assertFalse(m.lease_identity(self.j,self.lease(**drift),60))
    def test_lease_id_drift(self):
        self.j['lease_id']='*123'
        self.assertFalse(m.lease_identity(self.j,self.lease(),60))
    def test_lease_reject_second_entry(self):
        with patch.object(m.p,'rows',return_value=[self.lease(),self.lease()]),self.assertRaises(ValueError):m.lease_rows(Mock(),self.j)
    def test_grant_journal_before_write(self):
        journal=Mock()
        def call(w):
            self.assertTrue(self.j['lease_attempted']);journal.save.assert_called()
            self.assertIn('=timeout=60s',w)
        with patch.object(m,'lease_rows',side_effect=[[],[self.lease()]]):m.grant(self.j,journal,Mock(),call,60)
        self.assertEqual(self.j['lease_id'],'*99')
    def test_no_renewal(self):
        self.j['lease_attempted']=True;call=Mock()
        with self.assertRaises(ValueError):m.grant(self.j,Mock(),Mock(),call,60)
        call.assert_not_called()
    def test_expiry_clears_intent(self):
        self.j.update(lease_attempted=True,admitted=True,lease_id='*99')
        with patch.object(m,'lease_rows',return_value=[]):self.assertTrue(m.expire(self.j,Mock(),Mock(),2))
        self.assertFalse(self.j['lease_attempted']);self.assertFalse(self.j['admitted'])
    def test_revoke_only_exact_dynamic(self):
        self.j.update(lease_attempted=True,lease_id='*99')
        with patch.object(m,'lease_rows',side_effect=[[self.lease()],[]]):
            call=Mock();m.revoke(self.j,Mock(),Mock(),call);self.assertEqual(call.call_args.args[0],['/ip/firewall/address-list/remove','=.id=*99'])
    def test_revoke_reject_foreign(self):
        call=Mock()
        with patch.object(m,'lease_rows',return_value=[self.lease(comment='foreign')]),self.assertRaises(ValueError):m.revoke(self.j,Mock(),Mock(),call)
        call.assert_not_called()
    def test_zero_timeout_saved_exact_lease_is_cleanup_only(self):
        self.j.update(lease_attempted=True,lease_id='*99')
        row=self.lease(timeout='00:00:00')
        self.assertFalse(m.lease_identity(self.j,row,60))
        self.assertTrue(m.lease_cleanup_identity(self.j,row))
        with patch.object(m,'lease_rows',side_effect=[[row],[]]):
            call=Mock();m.revoke(self.j,Mock(),Mock(),call)
            call.assert_called_once_with(['/ip/firewall/address-list/remove','=.id=*99'])
        self.assertFalse(self.j['lease_attempted'])

    def test_unrecognized_timeout_requires_recorded_id_for_cleanup(self):
        row=self.lease(timeout='unknown')
        self.j.update(lease_attempted=True,lease_id=None)
        self.assertFalse(m.lease_cleanup_identity(self.j,row))
        self.j['lease_id']='*99'
        self.assertTrue(m.lease_cleanup_identity(self.j,row))
        self.assertFalse(m.lease_identity(self.j,row,60))

    def test_cleanup_identity_rejects_static_mismatched_or_unknown_flags(self):
        self.j.update(lease_attempted=True,lease_id='*99')
        for drift in ({'dynamic':'false'},{'.id':'*98'},{'comment':'foreign'},{'address':'8.8.8.0/24'},{'invalid':'unknown'},{'disabled':'true'}):
            r=self.lease(timeout='0s',**drift)
            self.assertFalse(m.lease_cleanup_identity(self.j,r),drift)

    def test_expiry_final_fresh_session_can_confirm_absence(self):
        self.j.update(lease_attempted=True,lease_id='*99')
        reader=m.PilotAPI(Mock(),Mock());now=[0]
        with patch.object(m.time,'monotonic',side_effect=lambda:now[0]),patch.object(m.time,'sleep',side_effect=lambda x:now.__setitem__(0,now[0]+x)),patch.object(m,'lease_rows',side_effect=[[self.lease(timeout='0s')],[]]),patch.object(reader,'refresh') as refresh,patch.object(m,'emit'):
            self.assertTrue(m.expire(self.j,Mock(),reader,1))
            refresh.assert_called_once()
        self.assertFalse(self.j['lease_attempted'])

    def test_zero_timeout_present_after_reconnect_is_not_expired(self):
        self.j.update(lease_attempted=True,lease_id='*99')
        reader=m.PilotAPI(Mock(),Mock());now=[0]
        with patch.object(m.time,'monotonic',side_effect=lambda:now[0]),patch.object(m.time,'sleep',side_effect=lambda x:now.__setitem__(0,now[0]+x)),patch.object(m,'lease_rows',return_value=[self.lease(timeout='0s')]),patch.object(reader,'refresh') as refresh,patch.object(m,'emit') as emit:
            self.assertFalse(m.expire(self.j,Mock(),reader,1))
            refresh.assert_called_once()
            self.assertEqual(emit.call_args.args[0],'LEASE_EXPIRY_REVIEW')
            self.assertEqual(emit.call_args.args[1]['timeout_class'],'ZERO')
        self.assertTrue(self.j['lease_attempted'])

    def test_recovery_job_exact_cleanup_no_grant_or_new_plan(self):
        with tempfile.TemporaryDirectory() as d:
            journal=Mock(path=Path(d)/'journal');journal.load.return_value=self.j
            with patch.object(m,'Journal',return_value=journal),patch.object(m,'cleanup') as cleanup,patch.object(m,'grant') as grant,patch.object(m,'emit'):
                reader=Mock();call=Mock()
                self.assertTrue(m.recovery_job(7,m.c.PEER,'b',Mock(path=Path(d)/'base'),reader,call))
                cleanup.assert_called_once_with(self.j,journal,'b',reader,call)
                grant.assert_not_called();call.assert_not_called()

    def test_recovery_root_requires_no_warp_profile_dns_or_feed(self):
        with tempfile.TemporaryDirectory() as workspace:
            base=Path(workspace);source=base/'source';source.mkdir()
            stage=base/'stage';stage.mkdir()
            proc=Mock(stdout=[m.RECOVERY_MARKER+'\n']);proc.wait.return_value=0
            launch=Mock();launch.__enter__=Mock(return_value=proc);launch.__exit__=Mock(return_value=False)
            with ExitStack() as stack:
                stack.enter_context(patch.object(m,'HERE',source))
                stack.enter_context(patch.object(m.os,'geteuid',return_value=0))
                stack.enter_context(patch.object(m,'v7',return_value=[(None,'OPSS',m.c.PEER,m.c.DEV,1)]))
                stack.enter_context(patch.object(m,'route_ok',return_value=True))
                stack.enter_context(patch.object(m.p,'profile_lock',return_value=contextlib.nullcontext()))
                stack.enter_context(patch.object(m.p,'check_profile_journals'))
                stack.enter_context(patch.object(m.tempfile,'TemporaryDirectory',return_value=contextlib.nullcontext(str(stage))))
                fire=stack.enter_context(patch.object(m.subprocess,'Popen',return_value=launch))
                profile=stack.enter_context(patch.object(m,'safe_profile'))
                dns=stack.enter_context(patch.object(m,'resolve4'))
                feed=stack.enter_context(patch.object(m.pre,'readjson'))
                m.root(recovery=True)
                args=fire.call_args.args[0]
                self.assertEqual(args[-1],'--recovery-worker')
                self.assertFalse(any('warp-profile' in x for x in args))
                self.assertTrue(any('monitor-key' in x for x in args))
                profile.assert_not_called();dns.assert_not_called();feed.assert_not_called()

    def test_recovery_requires_original_journal_and_binding(self):
        journal=Mock();journal.load.return_value=None
        with patch.object(m,'Journal',return_value=journal),patch.object(m,'cleanup') as cleanup:
            with self.assertRaisesRegex(ValueError,'RECOVERY_JOURNAL_ABSENT'):
                m.recovery_job(7,m.c.PEER,'b',Mock(path=Path('/tmp/base')),Mock(),Mock())
            journal.load.return_value=self.j
            with self.assertRaisesRegex(ValueError,'JOURNAL_BINDING'):
                m.recovery_job(7,m.c.PEER,'wrong',Mock(path=Path('/tmp/base')),Mock(),Mock())
            cleanup.assert_not_called()

    def test_active_and_disabled_identity(self):
        for a in self.items:
            self.assertTrue(m.identity(a,self.row(a)),a['label'])
            self.assertTrue(m.identity(a,self.row(a,'true')),a['label'])
    def test_negated_network_must_be_exact(self):
        a=next(a for a in m.legacy_plan(TAG,*ARGS) if a['label']=='drop-warp-other-net');a['id']='*99';r=self.row(a);r['dst-address']='10.100.0.0/16'
        self.assertFalse(m.identity(a,r))
    def test_hidden_selector_rejected(self):
        a=self.by['mark'];r=self.row(a);r['connection-mark']='foreign'
        self.assertFalse(m.identity(a,r))
    def test_active_disabled_flag_variants(self):
        a=self.by['mark']
        for flag in ('false','no'):
            with patch.object(m.s,'row',return_value=self.row(a,flag)):m.checked(Mock(),a,False)
        with patch.object(m.s,'row',return_value=self.row(a,'true')),self.assertRaises(ValueError):m.checked(Mock(),a,False)
    def test_toggle_journal_before_write(self):
        a=self.by['mark'];journal=Mock()
        def call(w):
            self.assertEqual(self.j['toggle'],{'label':'mark','disabled':False})
            self.assertIn('=disabled=no',w)
        with patch.object(m.s,'row',side_effect=[self.row(a,'true'),self.row(a)]):m.toggle(self.j,journal,Mock(),call,a,False)
        self.assertNotIn('toggle',self.j)
    def test_dynamic_forward_reject_accept(self):
        row={'dynamic':'true','chain':'forward','action':'accept'}
        self.assertFalse(m.dynamic_safe([row],row,'forward',self.by,True))
        row['action']='drop';self.assertTrue(m.dynamic_safe([row],row,'forward',self.by,True))
    def test_dynamic_nat_single_source_only(self):
        row={'dynamic':'true','action':'masquerade','chain':'srcnat'}
        self.assertFalse(m.dynamic_safe([row],row,'srcnat',self.by,False))
        self.assertTrue(m.dynamic_safe([row],row,'srcnat',self.by,True))
        row['to-addresses']='1.1.1.1';self.assertFalse(m.dynamic_safe([row],row,'srcnat',self.by,True))
    def test_dynamic_mangle_non_bypass(self):
        row={'dynamic':'true','chain':'prerouting','action':'mark-routing'}
        self.assertFalse(m.dynamic_safe([row],row,'prerouting',self.by,True))
    def test_no_existing_target(self):
        with patch.object(m.p,'rows',return_value=[]):self.assertTrue(m.no_existing_candidate(Mock(),self.j))
        with patch.object(m.p,'rows',return_value=[{'dst-address':'8.8.8.8:443'}]),self.assertRaises(ValueError):m.no_existing_candidate(Mock(),self.j)
    def test_cleanup_withdraw_before_disabling(self):
        self.j.update(lease_attempted=True,lease_id='*99',admitted=True)
        events=[]
        def revoke(*a):events.append('revoke')
        def toggle(j,journal,reader,call,a,disabled):events.append(a['label']);self.assertTrue(disabled)
        with patch.object(m,'lease_rows',return_value=[self.lease()]),patch.object(m,'revoke',side_effect=revoke),patch.object(m,'toggle',side_effect=toggle),patch.object(m.s,'row',side_effect=lambda reader,a:self.row(a,'true') if a['label']!='drop-warp-other-net' else None),patch.object(m.s,'cleanup',side_effect=lambda *a:events.append('cleanup')):
            m.cleanup(self.j,Mock(),'b',Mock(),Mock())
        self.assertEqual(events[:2],['revoke','mark']);self.assertLess(events.index('warp'),events.index('input-guard'));self.assertEqual(events[-1],'cleanup')
        self.assertLess(events.index('return-jump'),events.index('return-counter'));self.assertLess(events.index('return-counter'),events.index('return-drop'))
    def test_cleanup_bad_lease_stops_admission_and_refuses_foreign_remove(self):
        self.j.update(lease_attempted=True,lease_id='*99',admitted=True)
        call=Mock()
        with patch.object(m,'lease_rows',return_value=[self.lease(dynamic='false')]),patch.object(m,'toggle') as toggle,self.assertRaises(ValueError):
            m.cleanup(self.j,Mock(),'b',Mock(),call)
        self.assertEqual(toggle.call_args.args[-2]['label'],'mark');call.assert_not_called()
    def test_expiry_requires_reader_and_is_bounded(self):
        self.j.update(lease_attempted=True,lease_id='*99')
        now=[0]
        with patch.object(m.time,'monotonic',side_effect=lambda:now[0]),patch.object(m.time,'sleep',side_effect=lambda n:now.__setitem__(0,now[0]+n)),patch.object(m,'lease_rows',return_value=[self.lease()]) as rows:
            reader=Mock()
            self.assertFalse(m.expire(self.j,Mock(),reader,3))
            self.assertEqual(now[0],3)
            self.assertEqual(rows.call_count,3)
            self.assertTrue(all(a.args[0] is reader for a in rows.call_args_list))
        self.assertTrue(self.j['lease_attempted'])
    def exercise_job(self,fail_pretest=False,invalid_guard=None,foreign_peer=False,transient_group=False,order_only_invalid=False,peer_drift_after_group=False,transient_object=None,order_only_object=None):
        # Execute the real job, grant and expire with a router-like address
        # list and clock. Do not mock expire: both call sites must pass the
        # actual reader and exercise router-local expiration.
        clock=[0];lease=[None];state={};events=[];saved=[];messages=[];settle_deadlines={}
        def sleep(n):
            clock[0]+=n
            for label,deadline in settle_deadlines.items():
                if clock[0]>=deadline:state[label]['invalid']='false'
        def router_rows(reader,path,fields,q=()):
            if path==m.c.WG:return []
            if path in (m.c.PEERS,m.c.ADDR,m.c.ROUTE):
                labels={m.c.PEERS:('peer',),m.c.ADDR:('address',),m.c.ROUTE:('route','blackhole')}[path]
                rs=[dict(state[label]) for label in labels if label in state]
                if path==m.c.PEERS and (foreign_peer or (peer_drift_after_group and state.get('return-drop',{}).get('disabled')=='false')) and rs:
                    rs.append(dict(rs[0],**{'.id':'*FF','disabled':'false'}))
                if path==m.c.ADDR:
                    for r in rs:r.update({'actual-interface':r['interface'],'vrf':'main'})
                return rs
            if path in ('/interface/bridge/port/','/ip/hotspot/','/routing/rule/','/interface/list/member/'):return []
            if path==m.AL:
                if lease[0] is None:return []
                tag,end=lease[0]
                if clock[0]>=end and not fail_pretest:
                    lease[0]=None;return []
                remain=max(1,int(end-clock[0]))
                return [dict(list=tag,comment=tag,address=ARGS[-1],dynamic='true',disabled='false',timeout=str(remain)+'s',**{'.id':'*AA'})]
            raise AssertionError(path)
        def call(words):
            path,op=words[0].rsplit('/',1);path+='/'
            fields=dict(w[1:].split('=',1) for w in words[1:])
            if path==m.AL:
                self.assertEqual(op,'add');self.assertTrue(saved[-1]['lease_attempted'])
                ttl=int(fields['timeout'][:-1]);events.append(('grant',ttl))
                # No surviving prior grant; pretest cannot admit traffic.
                self.assertIsNone(lease[0])
                if ttl==8:self.assertTrue(all(r.get('disabled')=='true' for r in state.values() if r.get('disabled') is not None))
                lease[0]=(fields['list'],clock[0]+ttl)
                return []
            if op=='add':
                label=next(a['label'] for a in saved[-1]['items'] if a['attempted'] and a['label'] not in state)
                a=next(a for a in saved[-1]['items'] if a['label']==label)
                state[label]=dict(a['match'],**{'.id':'*'+format(len(state)+1,'X')})
                if path!=m.c.TABLE:state[label]['disabled']='true'
                return []
            if op=='set':
                label,row=next((label,r) for label,r in state.items() if r['.id']==fields['.id']);row['disabled']='false' if fields['disabled']=='no' else 'true'
                events.append(('toggle',label,fields['disabled']))
                if label==invalid_guard and fields['disabled']=='no':row['invalid']=''
                if label==transient_object and fields['disabled']=='no':
                    row['invalid']='true';settle_deadlines[label]=clock[0]+2
                if transient_group and label in ('return-drop','return-counter') and fields['disabled']=='no':
                    row['invalid']='true'
                if transient_group and label=='return-jump' and fields['disabled']=='no':
                    for key in ('return-drop','return-counter'):state[key]['invalid']='false'
                return []
            raise AssertionError(words[0])
        def row(reader,a):return state.get(a['label'])
        def rules(reader,menu):
            rs=[dict(r) for r in reversed(list(state.values())) if 'chain' in r]
            for r in rs:
                if r.get('disabled')=='false' and ((order_only_invalid and r.get('comment','').endswith('-return-drop')) or
                    (order_only_object and r.get('comment','').split('-',1)[-1]==order_only_object)):
                    r['invalid']='true'
            return rs
        def cleanup(j,*args):
            events.append(('cleanup',j['admitted']))
            if not fail_pretest:
                self.assertFalse(j['lease_attempted']);self.assertIsNone(lease[0])
        def emit(k,d):messages.append((k,d))
        def save(j):saved.append(copy.deepcopy(j))
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            d=Path(tmp);(d/'lan-pilot.json').write_text(json.dumps(dict(endpoint=ARGS[3],target=ARGS[-1],ports=[],feed=[])))
            (d/'warp-profile').write_text('[Interface]\nAddress = '+ARGS[2]+'\nPrivateKey = '+K+'\n[Peer]\nPublicKey = '+K+'\nEndpoint = '+ARGS[3]+':2408\n')
            journal=Mock();journal.load.return_value=None;journal.save.side_effect=save
            stack.enter_context(patch.dict(os.environ,{'CREDENTIALS_DIRECTORY':tmp}))
            stack.enter_context(patch.object(m,'HERE',d))
            stack.enter_context(patch.object(m,'Journal',return_value=journal))
            stack.enter_context(patch.object(m.s,'qualify',return_value=(ARGS[-3],ARGS[-2])))
            stack.enter_context(patch.object(m,'route_paths',return_value=['outer','target']))
            stack.enter_context(patch.object(m.p,'pub',return_value=K))
            stack.enter_context(patch.object(m.p,'rows',side_effect=router_rows))
            stack.enter_context(patch.object(m.p,'exact_projection',side_effect=lambda *a:dict(state['warp'],type='wg',running='true')))
            stack.enter_context(patch.object(m.c,'foreign',return_value={k:[] for k in m.c.MENUS}))
            stack.enter_context(patch.object(m.c,'rules',side_effect=rules))
            stack.enter_context(patch.object(m.s,'row',side_effect=row))
            stack.enter_context(patch.object(m.s,'add_fields',side_effect=lambda a,private,reader:a['match']))
            stack.enter_context(patch.object(m,'active_order',return_value=True))
            stack.enter_context(patch.object(m,'route_proof',return_value=True))
            stack.enter_context(patch.object(m,'current_candidate',return_value=True))
            stack.enter_context(patch.object(m,'current_host_policy',return_value=True))
            stack.enter_context(patch.object(m,'no_existing_candidate',return_value=True))
            stack.enter_context(patch.object(m.p,'fresh_peer',return_value=True))
            stack.enter_context(patch.object(m,'counters',side_effect=[{'mark':0,'guard':0,'nat':0,'return-counter':0},{'mark':4,'guard':0,'nat':1,'return-counter':3}]))
            stack.enter_context(patch.object(m,'cleanup',side_effect=cleanup))
            stack.enter_context(patch.object(m,'emit',side_effect=emit))
            stack.enter_context(patch.object(m.time,'monotonic',side_effect=lambda:clock[0]))
            stack.enter_context(patch.object(m.time,'sleep',side_effect=sleep))
            reader=Mock()
            result=m.job(7,m.c.PEER,'b',Mock(path=d/'base'),reader,call)
        return result,events,messages,saved
    def test_job_reaches_live_lease_and_automatic_expiry(self):
        result,events,messages,saved=self.exercise_job()
        self.assertTrue(result)
        self.assertEqual([x for x in events if x[0]=='grant'],[('grant',8),('grant',60)])
        self.assertEqual(events[-1],('cleanup',False))
        keys=[k for k,_ in messages]
        self.assertLess(keys.index('LEASE_PRETEST'),keys.index('FENCE_STAGE'))
        self.assertLess(keys.index('FENCE_STAGE'),keys.index('LIVE_ADMISSION'))
        self.assertLess(keys.index('LIVE_ADMISSION'),keys.index('LEASE_EXPIRED'))
        entry=dict(messages)['LIVE_COUNTERS']
        self.assertTrue(entry['actual_lan_packets_observed'])
        self.assertFalse(entry['customer_tls_egress_proven'])
        self.assertFalse(saved[-1]['lease_attempted'])
    def test_job_pretest_timeout_never_admits(self):
        result,events,messages,saved=self.exercise_job(fail_pretest=True)
        self.assertFalse(result)
        self.assertEqual([x for x in events if x[0]=='grant'],[('grant',8)])
        self.assertFalse(any(x[0]=='toggle' for x in events))
        self.assertEqual(dict(messages)['REVIEW'],{'stage':'LEASE_PRETEST_EXPIRY','reason':'LEASE_PRETEST_NOT_EXPIRED'})
        self.assertNotIn('LIVE_ADMISSION',dict(messages))
    def test_bootstrap_uses_unconnected_interface_before_fences(self):
        result,events,messages,saved=self.exercise_job()
        self.assertTrue(result)
        self.assertEqual([e for e in events if e[0]=='toggle'][:2],
            [('toggle','warp','no'),('toggle','input-guard','no')])
        order=[e[1] for e in events if e[0]=='toggle']
        self.assertLess(order.index('output-fence'),order.index('address'))
        self.assertLess(order.index('return-drop'),order.index('return-counter'))
        self.assertLess(order.index('return-counter'),order.index('return-jump'))
        self.assertLess(order.index('return-jump'),order.index('address'))
        self.assertLess(order.index('address'),order.index('nat'))
        self.assertLess(order.index('mark'),order.index('peer'))
        self.assertLess(order.index('route'),order.index('peer'))
        self.assertEqual(dict(messages)['WG_BOOTSTRAP']['customer_admission'],False)
        self.assertTrue(dict(messages)['FENCE_STAGE']['nat_sole_source_proven'])
    def test_invalid_fence_blocks_address_peer_and_admission(self):
        result,events,messages,saved=self.exercise_job(invalid_guard='mark-egress-guard')
        self.assertFalse(result)
        self.assertEqual([e for e in events if e[0]=='grant'],[('grant',8)])
        self.assertNotIn('LIVE_ADMISSION',dict(messages))
        self.assertFalse(any(e[0]=='toggle' and e[1] in ('address','peer','mark','route') for e in events))
        self.assertEqual(dict(messages)['INVALID_OBJECT']['label'],'mark-egress-guard')
        self.assertEqual(dict(messages)['INVALID_OBJECT']['invalid_form'],'PRESENT_FLAG')
        self.assertEqual(dict(messages)['REVIEW'],{'stage':'ARM_MARK_EGRESS_GUARD','reason':'OBJECT_INVALID'})
    def test_foreign_peer_blocks_bootstrap(self):
        result,events,messages,saved=self.exercise_job(foreign_peer=True)
        self.assertFalse(result)
        self.assertFalse(any(e[0]=='toggle' for e in events))
        self.assertEqual(dict(messages)['REVIEW'],{'stage':'WG_BOOTSTRAP_DISABLED_DEPENDENCIES','reason':'WG_BOOTSTRAP_PEER'})
    def test_private_chain_exact_graph(self):
        labels=('return-jump','return-counter','return-drop')
        for disabled in (True,False):
            rs=[self.row(self.by[k],'true' if disabled else 'false') for k in labels]
            # The order projection intentionally lacks connection-state.
            reduced=[{k:v for k,v in r.items() if k!='connection-state'} for r in rs]
            with patch.object(m.c,'rules',return_value=reduced),patch.object(m.s,'row',side_effect=lambda reader,a:next(r for r in rs if r['.id']==a['id'])):
                self.assertTrue(m.private_chain_proof(Mock(),self.j,disabled))
    def test_private_chain_rejects_extra_or_reordered_rows(self):
        rs=[self.row(self.by[k]) for k in ('return-jump','return-counter','return-drop')]
        for changed in (rs+[dict(rs[1],**{'.id':'*FF','action':'accept','disabled':'true'})],
                        rs+[dict(rs[0],**{'.id':'*FF','chain':'input','dynamic':'true'})],
                        [rs[0],rs[2],rs[1]],rs[:-1]):
            with patch.object(m.c,'rules',return_value=changed),self.assertRaisesRegex(ValueError,'PRIVATE_RETURN_CHAIN_IDENTITY'):
                m.private_chain_proof(Mock(),self.j,False)
    def test_private_chain_collision(self):
        for r in ({'chain':TAG+'r'},{'chain':'forward','jump-target':TAG+'r','disabled':'true'}):
            with patch.object(m.c,'rules',return_value=[r]),self.assertRaisesRegex(ValueError,'COLLISION'):
                m.private_chain_absent(Mock(),TAG)
    def test_private_chain_live_order_invalid_rejected(self):
        rs=[self.row(self.by[k]) for k in ('return-jump','return-counter','return-drop')]
        rs[2]['invalid']='true'
        with patch.object(m.c,'rules',return_value=rs),patch.object(m.s,'row',side_effect=lambda reader,a:self.row(a)),self.assertRaisesRegex(ValueError,'PRIVATE_RETURN_ORDER_INVALID'):
            m.private_chain_proof(Mock(),self.j,False)
    def test_private_chain_wrong_state(self):
        rs=[self.row(self.by[k]) for k in ('return-jump','return-counter','return-drop')]
        rs[1]['disabled']='true'
        with patch.object(m.c,'rules',return_value=rs),patch.object(m.s,'row',side_effect=lambda reader,a:next(r for r in rs if r['.id']==a['id'])),self.assertRaisesRegex(ValueError,'PRIVATE_RETURN_CHAIN_STATE'):
            m.private_chain_proof(Mock(),self.j,False)
    def test_invalid_private_return_blocks_address_peer_and_admission(self):
        for label in m.RETURN_GROUP:
            result,events,messages,saved=self.exercise_job(invalid_guard=label)
            self.assertFalse(result)
            self.assertTrue(any(e[0]=='toggle' and e[1]=='return-jump' for e in events))
            self.assertFalse(any(e[0]=='toggle' and e[1] in ('address','peer','mark','route') for e in events))
            self.assertEqual([e for e in events if e[0]=='grant'],[('grant',8)])
            self.assertEqual(dict(messages)['INVALID_OBJECT']['label'],label)
            self.assertEqual(dict(messages)['REVIEW'],{'reason':'OBJECT_INVALID','stage':'ARM_PRIVATE_RETURN_GROUP'})
            self.assertEqual(len([k for k,_ in messages if k=='RETURN_GROUP_SETTLE']),m.SETTLE_SAMPLES)
    def test_disconnected_group_transient_invalid_resolves(self):
        result,events,messages,saved=self.exercise_job(transient_group=True)
        self.assertTrue(result)
        stages=[d for k,d in messages if k=='RETURN_GROUP_STAGE']
        self.assertEqual(stages[0]['flags']['return-drop']['exact'],'TRUE')
        self.assertEqual(stages[-1]['flags']['return-drop']['exact'],'FALSE')
        self.assertTrue(all(d['peer_disabled'] and not d['customer_admission'] for d in stages))
        self.assertEqual(len([k for k,_ in messages if k=='RETURN_GROUP_SETTLE']),2)
        self.assertTrue(dict(messages)['RETURN_GROUP_VALID']['all_valid'])
        self.assertEqual([e for e in events if e[0]=='grant'],[('grant',8),('grant',60)])
    def test_group_order_projection_invalid_blocks_admission(self):
        result,events,messages,saved=self.exercise_job(order_only_invalid=True)
        self.assertFalse(result)
        self.assertEqual(dict(messages)['REVIEW'],{'reason':'PRIVATE_RETURN_GROUP_INVALID','stage':'ARM_PRIVATE_RETURN_GROUP'})
        self.assertFalse(any(e[0]=='toggle' and e[1] in ('address','peer','mark','route') for e in events))
    def test_group_peer_drift_blocks_before_jump(self):
        result,events,messages,saved=self.exercise_job(peer_drift_after_group=True)
        self.assertFalse(result)
        self.assertEqual(dict(messages)['REVIEW'],{'reason':'WG_BOOTSTRAP_PEER','stage':'ARM_PRIVATE_RETURN_GROUP'})
        self.assertFalse(any(e[0]=='toggle' and e[1] in ('return-jump','address','peer','mark','route') for e in events))
    def test_unknown_flag_not_normalized(self):
        for r,want in (({},'ABSENT'),({'invalid':'false'},'FALSE'),({'invalid':''},'PRESENT_FLAG'),({'invalid':'true'},'TRUE'),({'invalid':'other'},'UNKNOWN')):
            self.assertEqual(m.invalid_form(r),want)
    def test_all_pre_admission_objects_can_settle_transient_invalid(self):
        for label in ('guard','mark-egress-guard','drop-warp-unleased','input-guard','output-fence','nat','mark','blackhole','route','peer','address','warp'):
            result,events,messages,saved=self.exercise_job(transient_object=label)
            self.assertTrue(result,label)
            samples=[d for k,d in messages if k=='OBJECT_SETTLE' and d['label']==label]
            self.assertEqual(samples[0]['flags']['exact'],'TRUE',label)
            self.assertEqual(samples[-1]['consecutive_valid'],2,label)
            self.assertTrue(all(not d['customer_admission'] for d in samples))
            self.assertEqual(sum(e==('toggle',label,'no') for e in events),1)
    def test_guard_persistent_invalid_blocks_address_peer_and_lease(self):
        result,events,messages,saved=self.exercise_job(invalid_guard='guard')
        self.assertFalse(result)
        self.assertEqual(dict(messages)['REVIEW'],{'stage':'ARM_GUARD','reason':'OBJECT_INVALID'})
        self.assertFalse(any(e[0]=='toggle' and e[1] in ('address','peer','route','mark') for e in events))
        self.assertEqual(len([d for k,d in messages if k=='OBJECT_SETTLE' and d['label']=='guard']),m.SETTLE_SAMPLES)
    def test_guard_invalid_order_only_blocks(self):
        result,events,messages,saved=self.exercise_job(order_only_object='guard')
        self.assertFalse(result)
        self.assertEqual(dict(messages)['REVIEW'],{'stage':'ARM_GUARD','reason':'OBJECT_SETTLE_UNPROVEN'})
        self.assertFalse(any(e[0]=='toggle' and e[1] in ('address','peer','route','mark') for e in events))
    def test_settle_rejects_any_existing_lease_before_write(self):
        call=Mock();a=self.by['guard']
        with patch.object(m.s,'row',return_value=self.row(a,'true')),patch.object(m,'lease_rows',return_value=[self.lease()]),self.assertRaisesRegex(ValueError,'PREMATURE_LEASE'):
            m.toggle(self.j,Mock(),Mock(),call,a,False,settle=True)
        call.assert_not_called()
    def test_settle_rejects_admitted_journal(self):
        self.j['admitted']=True;call=Mock();a=self.by['guard']
        with patch.object(m.s,'row',return_value=self.row(a,'true')),self.assertRaisesRegex(ValueError,'PREMATURE_LEASE'):
            m.toggle(self.j,Mock(),Mock(),call,a,False,settle=True)
        call.assert_not_called()
    def test_settle_never_accepts_identity_or_unknown_flags(self):
        a=self.by['guard'];r=self.row(a)
        for drift in ({'invalid':'unrecognized'},{'action':'accept'}):
            with patch.object(m.s,'row',return_value=r),patch.object(m,'lease_rows',return_value=[]),patch.object(m.c,'rules',return_value=[dict(r,**drift)]),self.assertRaises(ValueError):
                m.settled_enabled(Mock(),self.j,a)
    def test_live_check_does_not_wait_on_invalid(self):
        a=self.by['guard'];r=dict(self.row(a),invalid='true')
        with patch.object(m.s,'row',return_value=r),patch.object(m.time,'sleep') as sleep,patch.object(m,'emit'),self.assertRaisesRegex(ValueError,'OBJECT_INVALID'):
            m.checked(Mock(),a,False)
        sleep.assert_not_called()
    def test_legacy_journal_still_validates_and_cleans(self):
        j=dict(self.j,route_mode=m.LEGACY_MODE,items=m.legacy_plan(TAG,*ARGS))
        for i,a in enumerate(j['items']):a['id']='*'+format(i+1,'X');a['attempted']=True
        self.assertEqual(m.validate(j,'b'),j['items'])
        with patch.object(m,'lease_rows',return_value=[]),patch.object(m,'toggle'),patch.object(m.s,'row',return_value=None),patch.object(m.s,'cleanup') as cleanup:
            m.cleanup(j,Mock(),'b',Mock(),Mock())
        self.assertIs(cleanup.call_args.args[-2],m.legacy_plan)
        self.assertEqual(cleanup.call_args.args[-1],m.LEGACY_MODE)
    def test_invalid_flag_unrecognized_not_valid(self):
        a=self.by['guard']
        for val in ('','true','yes','unknown'):
            with patch.object(m.s,'row',return_value=dict(self.row(a),invalid=val)),patch.object(m,'emit') as emit,self.assertRaisesRegex(ValueError,'OBJECT_INVALID'):
                m.checked(Mock(),a,False)
            self.assertEqual(emit.call_args.args[1]['label'],'guard')
        for val in ('false','no'):
            with patch.object(m.s,'row',return_value=dict(self.row(a),invalid=val)):
                m.checked(Mock(),a,False)
    def test_api_transport_refresh_and_close(self):
        first,second=Mock(),Mock();connect=Mock(side_effect=[first,second]);exchange=Mock(return_value=[{'ok':True}])
        with m.PilotAPI(connect,exchange) as api:
            self.assertEqual(api('/menu/','field',['?key=secret']),[{'ok':True}])
            exchange.assert_called_once_with(first,['/menu/print','=.proplist=field','?key=secret'])
            api.refresh();first.close.assert_called_once()
            api.write(['/menu/set','=val=secret'])
            exchange.assert_called_with(second,['/menu/set','=val=secret'])
        second.close.assert_called_once()
    def test_api_write_failure_never_replayed(self):
        sock=Mock();connect=Mock(return_value=sock);exchange=Mock(side_effect=TimeoutError('secret'))
        with patch.object(m,'emit') as emit,m.PilotAPI(connect,exchange) as api:
            with self.assertRaises(TimeoutError):api.write(['/menu/add','=private-key=secret'])
            exchange.assert_called_once()
            connect.assert_called_once()
            sock.close.assert_called_once()
            self.assertIsNone(api.sock)
            emit.assert_called_once_with('API_TRANSPORT',{'command':'/menu/add','operation':'WRITE','reason':'TimeoutError'})
    def admission_setup(self,stack,api,events,failures,initial_grant=False):
        steps=('no_admission','active_order','checked','route_proof','current_candidate','no_existing_candidate','counters','current_host_policy')
        for step in steps:
            def run(*args,step=step):
                events.append(step)
                remaining=failures.get(step,[])
                if remaining:
                    exc=remaining.pop(0)
                    if exc is not None:raise exc
                if step=='checked':return {'fresh':True}
                if step=='counters':return {'mark':0,'guard':0,'nat':0,'return-counter':0}
                return True
            stack.enter_context(patch.object(m,step,side_effect=run))
        stack.enter_context(patch.object(m.p,'fresh_peer',return_value=True))
        stack.enter_context(patch.object(m,'emit'))
        stack.enter_context(patch.object(api,'refresh',side_effect=lambda:events.append('refresh')))
        return stack.enter_context(patch.object(api,'write'))
    def test_admission_restarts_whole_read_gate_after_late_timeout(self):
        api=m.PilotAPI(Mock(),Mock());events=[]
        with ExitStack() as stack:
            writer=self.admission_setup(stack,api,events,{'no_existing_candidate':[TimeoutError('late timeout')]})
            before=m.admission_readback(api,Mock(),self.j,['main'])
            self.assertEqual(before['mark'],0)
            self.assertEqual(events,['refresh','no_admission','active_order','checked','route_proof','current_candidate','no_existing_candidate',
                                     'refresh','no_admission','active_order','checked','route_proof','current_candidate','no_existing_candidate','counters','no_admission','current_host_policy'])
            writer.assert_not_called();self.assertFalse(self.j['lease_attempted'])
    def test_admission_persistent_transport_failure_stops_without_write(self):
        api=m.PilotAPI(Mock(),Mock());events=[]
        with ExitStack() as stack:
            writer=self.admission_setup(stack,api,events,{'route_proof':[TimeoutError(),ConnectionError()]})
            with self.assertRaises(ConnectionError):m.admission_readback(api,Mock(),self.j,['main'])
            self.assertEqual(events.count('refresh'),2);self.assertNotIn('counters',events);writer.assert_not_called()
    def test_final_fresh_host_policy_drift_stops_admission(self):
        api=m.PilotAPI(Mock(),Mock());events=[]
        with ExitStack() as stack:
            writer=self.admission_setup(stack,api,events,{'current_host_policy':[ValueError('GENIUS_POLICY_DRIFT')]})
            with self.assertRaisesRegex(ValueError,'GENIUS_POLICY_DRIFT'):m.admission_readback(api,Mock(),self.j,['main'])
            self.assertEqual(events[-1],'current_host_policy')
            self.assertEqual(events.count('refresh'),1)
            writer.assert_not_called()
            self.assertFalse(self.j['lease_attempted'])

    def test_admission_policy_drift_is_not_retried(self):
        api=m.PilotAPI(Mock(),Mock());events=[]
        with ExitStack() as stack:
            writer=self.admission_setup(stack,api,events,{'current_candidate':[ValueError('GENIUS_POLICY_DRIFT')]})
            with self.assertRaisesRegex(ValueError,'GENIUS_POLICY_DRIFT'):m.admission_readback(api,Mock(),self.j,['main'])
            self.assertEqual(events.count('refresh'),1);writer.assert_not_called()
    def test_admission_retry_rechecks_drift_before_grant(self):
        api=m.PilotAPI(Mock(),Mock());events=[]
        with ExitStack() as stack:
            writer=self.admission_setup(stack,api,events,{'active_order':[None,ValueError('FOREIGN_ORDER_CHANGED')],'counters':[TimeoutError()]})
            with self.assertRaisesRegex(ValueError,'FOREIGN_ORDER_CHANGED'):m.admission_readback(api,Mock(),self.j,['main'])
            self.assertEqual(events.count('refresh'),2);self.assertEqual(events.count('current_candidate'),1);writer.assert_not_called()
    def test_admission_session_connect_failure_can_retry_once(self):
        api=m.PilotAPI(Mock(),Mock());events=[]
        with ExitStack() as stack:
            writer=self.admission_setup(stack,api,events,{})
            api.refresh.side_effect=[ConnectionError(),None]
            self.assertEqual(m.admission_readback(api,Mock(),self.j,['main'])['mark'],0)
            self.assertEqual(api.refresh.call_count,2);writer.assert_not_called()
    def test_admission_lease_drift_at_last_read_blocks(self):
        api=m.PilotAPI(Mock(),Mock());events=[]
        with ExitStack() as stack:
            writer=self.admission_setup(stack,api,events,{'no_admission':[None,ValueError('PREMATURE_LEASE')]})
            with self.assertRaisesRegex(ValueError,'PREMATURE_LEASE'):m.admission_readback(api,Mock(),self.j,['main'])
            self.assertEqual(events.count('refresh'),1);writer.assert_not_called()
if __name__=='__main__':unittest.main()


class TestHostPolicyGate(unittest.TestCase):
    def test_each_request_rereads_fixed_target_no_snapshot(self):
        writer=io.StringIO()
        with patch.object(m,'host_overlap',side_effect=[False,True,False]) as check:
            for _ in range(3):self.assertTrue(m.host_policy_reply(m.POLICY_REQUEST,'8.8.8.8',writer))
        self.assertEqual(writer.getvalue(),'CLEAR\nOVERLAP\nCLEAR\n')
        self.assertEqual(check.call_args_list,[unittest.mock.call('8.8.8.8')]*3)

    def test_root_source_failure_fails_closed_then_fresh_read(self):
        writer=io.StringIO()
        with patch.object(m,'host_overlap',side_effect=[PermissionError('private path'),False]):
            self.assertTrue(m.host_policy_reply(m.POLICY_REQUEST,'8.8.8.8',writer))
            self.assertTrue(m.host_policy_reply(m.POLICY_REQUEST,'8.8.8.8',writer))
        self.assertEqual(writer.getvalue(),'REVIEW\nCLEAR\n')

    def test_arbitrary_request_cannot_select_file_or_target(self):
        writer=io.StringIO()
        with patch.object(m,'host_overlap') as check:
            for line in ('OTHER',m.POLICY_REQUEST+'/etc/passwd',m.POLICY_REQUEST+' 1.1.1.1'):
                self.assertFalse(m.host_policy_reply(line,'8.8.8.8',writer))
        check.assert_not_called()
        self.assertEqual(writer.getvalue(),'')

    def test_worker_rejects_overlap_rejection_and_malformed_response(self):
        for reply,expected in ((b'OVERLAP\n','GENIUS_POLICY_DRIFT'),(b'REVIEW\n','HOST_POLICY_UNAVAILABLE'),(b'','HOST_POLICY_UNAVAILABLE'),(b'UNKNOWN\n','HOST_POLICY_UNAVAILABLE')):
            with patch.object(m,'read_policy_reply',return_value=reply),patch('builtins.print'):
                with self.assertRaisesRegex(ValueError,expected):m.current_host_policy()
        with patch.object(m,'read_policy_reply',return_value=b'CLEAR\n'),patch('builtins.print') as write:
            self.assertTrue(m.current_host_policy())
            write.assert_called_once_with(m.POLICY_REQUEST,flush=True)

    def test_worker_pipe_close_or_timeout_is_review(self):
        for error in (PermissionError(),TimeoutError(),BrokenPipeError()):
            with patch.object(m,'read_policy_reply',side_effect=error),patch('builtins.print'):
                with self.assertRaisesRegex(ValueError,'HOST_POLICY_UNAVAILABLE'):m.current_host_policy()

    def test_actual_pipe_read_bounded_and_exact(self):
        rd,wr=os.pipe()
        try:
            os.write(wr,b'CLEAR\n')
            self.assertEqual(m.read_policy_reply(rd,.2),b'CLEAR\n')
            with self.assertRaises(TimeoutError):m.read_policy_reply(rd,.02)
            os.close(wr);wr=None
            self.assertEqual(m.read_policy_reply(rd,.2),b'')
        finally:
            os.close(rd)
            if wr is not None:os.close(wr)

    def test_host_policy_uses_current_feed_and_ports(self):
        with patch.object(m.pre,'readjson',side_effect=[{'destinations':['1.1.1.1/32']},{'destinations':['8.8.8.0/24']},{'destinations':[]}]),patch.object(m.port_config81,'current_ports',side_effect=[(3478,5349),(3478,5349),(443,)]):
            self.assertFalse(m.host_overlap('8.8.8.8'))
            self.assertTrue(m.host_overlap('8.8.8.8'))
            self.assertTrue(m.host_overlap('8.8.8.8'))

    def test_candidate_live_journal_and_late_host_policy_drift(self):
        from types import SimpleNamespace
        j={'args':ARGS,'items':[]}
        mod=types.ModuleType('durable_router_stage')
        mod.Store=Mock(return_value=Mock(load=Mock(return_value={'pending':None})))
        scope={('LAN-ZONE',ipaddress.IPv4Network('10.100.0.0/16')):{'tcp','udp'}}
        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules,{'durable_router_stage':mod}))
            gate=stack.enter_context(patch.object(m,'current_host_policy',side_effect=[True,ValueError('GENIUS_POLICY_DRIFT')]))
            stack.enter_context(patch.object(m.stage,'prefix_items',return_value=[]))
            stack.enter_context(patch.object(m.stage,'port_items',return_value={'objects':[]}))
            stack.enter_context(patch.object(m.p,'topology',return_value=(None,'WAN')))
            stack.enter_context(patch.object(m.pre,'owned_scopes',return_value=scope))
            stack.enter_context(patch.object(m.pre,'live_scope_summary',return_value={'source_network_blockers':[]}))
            stack.enter_context(patch.object(m.p,'rows',return_value=[]))
            stack.enter_context(patch.object(m.policy,'analyze',return_value=[{'possible_overlap':0}]))
            stack.enter_context(patch.object(m.c,'rules',return_value=[]))
            rootread=stack.enter_context(patch.object(m.pre,'readjson',side_effect=PermissionError()))
            with self.assertRaisesRegex(ValueError,'GENIUS_POLICY_DRIFT'):
                m.current_candidate(Mock(),SimpleNamespace(path=Path('/tmp/mock/journal')),j)
            self.assertEqual(gate.call_count,2)
            rootread.assert_not_called()

    def test_candidate_local_journal_permission_not_router_transport(self):
        mod=types.ModuleType('durable_router_stage')
        mod.Store=Mock(side_effect=PermissionError(13,'private file'))
        with patch.dict(sys.modules,{'durable_router_stage':mod}):
            with self.assertRaisesRegex(ValueError,'BASE_JOURNAL_UNAVAILABLE'):
                m.current_candidate(Mock(),types.SimpleNamespace(path=Path('/tmp/mock/journal')),{'args':ARGS})
