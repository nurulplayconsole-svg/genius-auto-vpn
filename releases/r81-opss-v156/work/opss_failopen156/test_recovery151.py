import copy, time, unittest, importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import opss_multi81 as m
import test_opss_multi81 as suite

class Recovery(suite.Cases):
    def rolled(self):
        self.migrate()
        self.x.rollback()
        return m.side(self.store).load()

    def allow(self):
        q={'schema':1,'peer':m.PEER,'digest':self.req['digest'],'pair_nonce':self.a['nonce'],'created':int(time.time())}
        return patch.object(m,'read_authorization',return_value=q)

    def test_verified_rollback_restarts_exact_pair_without_journal_delete(self):
        d=self.rolled()
        self.assertFalse(d['ids'])
        self.assertFalse(d['leases'])
        self.assertTrue((self.store.d/m.SIDE).exists())
        with self.allow():
            self.open().start(self.a,retry=True)
            x=self.open();x.reconcile()
            self.assertEqual(x.d['phase'],'ACTIVE')
            self.assertEqual(set(x.lease_rows()),{m.TCP,m.UDP})
            x.proof()

    def test_unauthorized_retry_never_writes(self):
        self.rolled()
        before=len(self.f.writes)
        with patch.object(m,'read_authorization',side_effect=FileNotFoundError()):
            with self.assertRaisesRegex(ValueError,'PAIR_RECOVERY_AUTH'):
                self.open().start(self.a,retry=True)
        self.assertEqual(len(self.f.writes),before)
        self.assertEqual(m.side(self.store).load()['phase'],'ROLLED_BACK')

    def test_recovery_grant_bound_and_no_incomplete_journal(self):
        d=self.rolled()
        with self.allow():
            self.assertTrue(m.recovery_auth(self.req,d))
            for changes in ({'phase':'ROLLBACK'},{'ids':{'stun-mark':'*AA'}},{'leases':{m.UDP:'*AB'}},
                            {'pending':{'op':'add'}},{'nonce':'c'*32},{'schema':2},{'digest':'wrong'}):
                self.assertFalse(m.recovery_auth(self.req,dict(d,**changes)))

    def test_recovery_rate_limit_persisted(self):
        d=self.rolled()
        now=int(time.time())
        with patch.object(m.time,'time',return_value=now):
            self.assertTrue(m.recovery_slot(self.store,d,commit=True))
            self.assertFalse(m.recovery_slot(self.store,d))
        for t in (now+600,now+1200):
            with patch.object(m.time,'time',return_value=t):
                self.assertTrue(m.recovery_slot(self.store,d,commit=True))
        with patch.object(m.time,'time',return_value=now+1800):
            self.assertFalse(m.recovery_slot(self.store,d))
        with patch.object(m.time,'time',return_value=now+3600):
            self.assertTrue(m.recovery_slot(self.store,d,commit=True))

    def legacy_overlay(self):
        self.rolled()
        # Simulate the legacy path already renewed, with the exact single
        # lease, sealed fields and healthy result at this worker cycle.
        self.j.update(admitted=True,lease_attempted=True,lease_id='*FE')
        self.j['production_live']['phase']='ACTIVE'
        self.f.data[m.l.AL]=[{'.id':'*FE','list':self.j['tag']+'-lease','comment':self.j['tag']+'-lease',
                              'address':m.TCP+'/32','timeout':'850s','dynamic':'true','disabled':'false','invalid':'false'}]
        o=SimpleNamespace(j=self.j,req=self.req,st=self.j['production_live'],base=self.b,store=self.store,
                          desired=('1.1.1.1/32',),reader=self.x.reader,suspended=False,result=Mock(),
                          renew_route_proof=Mock())
        def suspend():
            self.j.update(admitted=False,lease_attempted=False,lease_id=None)
            self.j['production_live']['phase']='PAUSED'
            self.f.data[m.l.AL]=[]
        o.suspend=Mock(side_effect=suspend)
        overlay=m.Overlay.__new__(m.Overlay)
        overlay.args=(self.store,self.b,self.f.call,o.desired,True,lambda:None)
        overlay.pair=None;overlay.legacy=o
        return overlay,o

    def test_natural_worker_retry_recovers_and_preserves_no_unowned_edits(self):
        overlay,o=self.legacy_overlay()
        with self.allow(),patch.object(m.old,'active_order'),patch.object(m.old,'independent_ready',return_value=True):
            overlay.result(self.b,True)
        o.suspend.assert_called_once()
        self.assertEqual(m.side(self.store).load()['phase'],'ACTIVE')
        self.open().proof()
        self.assertEqual(set(self.open().lease_rows()),{m.TCP,m.UDP})

    def test_port_not_ready_never_starts_recovery(self):
        overlay,o=self.legacy_overlay()
        before=len(self.f.writes)
        with self.allow():
            overlay.result(self.b,False)
        o.suspend.assert_not_called()
        self.assertEqual(len(self.f.writes),before)

    def test_failed_preflight_keeps_original_lease_and_terminal_receipt(self):
        overlay,o=self.legacy_overlay()
        before=len(self.f.writes)
        with self.allow(),patch.object(m.old,'independent_ready',return_value=True),patch.object(m.old,'active_order',side_effect=BrokenPipeError()):
            overlay.result(self.b,True)
        o.suspend.assert_not_called()
        self.assertEqual(self.f.data[m.l.AL][0]['.id'],'*FE')
        self.assertEqual(m.side(self.store).load()['phase'],'ROLLED_BACK')
        self.assertEqual(len(self.f.writes),before)

    def test_lost_transport_during_suspend_never_rolls_back_old_receipt(self):
        overlay,o=self.legacy_overlay()
        old=m.side(self.store).load()
        o.suspend.side_effect=BrokenPipeError
        with self.allow(),patch.object(m.old,'active_order'),patch.object(m.old,'independent_ready',return_value=True),patch.object(m.Pair,'rollback') as rollback:
            overlay.result(self.b,True)
            rollback.assert_not_called()
        self.assertEqual(m.side(self.store).load(),old)
        self.assertTrue((self.store.d/m.RECOVERY_ATTEMPT).exists())

    def test_foreign_pair_static_label_prevents_retry(self):
        overlay,o=self.legacy_overlay()
        a=m.definitions(self.j)['stun-route']
        self.f.data.setdefault(a['path'],[]).append(dict(a['match'],**{'.id':'*ABC','disabled':'true','dynamic':'false','invalid':'false'}))
        before=len(self.f.writes)
        with self.allow(),patch.object(m.old,'active_order'),patch.object(m.old,'independent_ready',return_value=True):
            overlay.result(self.b,True)
        o.suspend.assert_not_called()
        self.assertEqual(len(self.f.writes),before)

class Installer(unittest.TestCase):
    def test_legacy_readback_does_not_require_active_pair_when_receipt_clean(self):
        p=Path(__file__).resolve().parents[2]/'R81_OPSS_RECOVERY151.py'
        spec=importlib.util.spec_from_file_location('installer151',p)
        i=importlib.util.module_from_spec(spec);spec.loader.exec_module(i)
        now=time.time()
        j={'binding':'b:g'};b={'state':'OWNED','objects':[{}],'port81':{'phase':'ACTIVE','expanded':True,'objects':[{}]}}
        r={'digest':'d'*64};a={'nonce':'a'*32}
        d={'state':'ACTIVE_READBACK','routing':'SYNCED','port_binding':'CURRENT','catalog_automatic_enabled':True,'phase':'ACTIVE',
           'target':i.TARGET,'pair_state':'ROLLED_BACK','reason':'LAST_READBACK','lease_until_estimate':now+500,'extra_scope':[]}
        with patch.object(i.os.path,'lexists',return_value=False),patch.object(i,'known_authorities',return_value=(j,b,r,1000,a,{},{})),patch.object(i,'sample',return_value=d),patch.object(i,'rollback_receipt',return_value=True):
            self.assertEqual(i.baseline(),(r,a,{},{}))
            d['routing']='STALE'
            self.assertEqual(i.baseline(),(r,a,{},{})) # stage only; runtime still requires live proof
            d['pair_state']='ACTIVE'
            with self.assertRaisesRegex(ValueError,'CURRENT_READBACK_REQUIRED'):i.baseline()
            d['routing']='SYNCED';d['pair_state']='ROLLBACK'
            with self.assertRaisesRegex(ValueError,'CURRENT_PAIR_REQUIRED'):i.baseline()

    def test_rollback_receipt_requires_empty_state_and_private_owner(self):
        import json
        p=Path(__file__).resolve().parents[2]/'R81_OPSS_RECOVERY151.py'
        spec=importlib.util.spec_from_file_location('installer151',p)
        i=importlib.util.module_from_spec(spec);spec.loader.exec_module(i)
        r={'digest':'d'*64};a={'nonce':'a'*32};j={'binding':'b:g'}
        d={'schema':1,'peer':i.PEER,'binding':j['binding'],'digest':r['digest'],
           'nonce':a['nonce'],'phase':'ROLLED_BACK','ids':{},'leases':{},'pending':None,
           'main':[[],[]],'ever':list(sorted(x[0] for x in i.BASE_TARGETS))}
        with patch.object(i,'ROOT',Mock(glob=Mock(return_value=[Path('/fake/r81-warp-router-pilot.json')]))),patch.object(i,'read',side_effect=lambda *a,**k:(json.dumps(d).encode(),SimpleNamespace(st_mode=0o600))):
            self.assertTrue(i.rollback_receipt(j,r,a,1000))
            d['pending']={'op':'remove'}
            with self.assertRaisesRegex(ValueError,'PAIR_ROLLBACK_RECEIPT'):
                i.rollback_receipt(j,r,a,1000)

    def test_status_never_claims_restoration_on_stale_routing(self):
        p=Path(__file__).resolve().parents[2]/'R81_OPSS_RECOVERY151.py'
        spec=importlib.util.spec_from_file_location('installer151',p)
        i=importlib.util.module_from_spec(spec);spec.loader.exec_module(i)
        d={'state':'ACTIVE_READBACK','pair_state':'ACTIVE','routing':'STALE','port_binding':'CURRENT',
           'pair_nonce':'a'*32,'lease_until_estimate':time.time()+500,'verified_scope_enabled':True,
           'extra_scope':[{'host':'ip.me'}]}
        with patch.object(i,'installed',return_value=True),patch.object(i,'sample',return_value=d),patch.object(i,'known_authorities',return_value=({}, {}, {}, 0, {'nonce':'a'*32}, {}, {})),patch.object(i.os.path,'lexists',return_value=False),patch.object(i,'emit'),patch('builtins.print') as pr:
            i.status()
            self.assertIn('PAIR_NOT_CONFIRMED',pr.call_args.args[0])
            d['routing']='SYNCED'
            i.status()
            self.assertIn('NEW_CONTROLLER_READBACK_PASS',pr.call_args.args[0])
