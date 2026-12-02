import copy, time, unittest
from unittest.mock import patch
import opss_multi81 as m
import test_opss_multi81 as suite
import ddos_active_status81 as status
class Failover(suite.Cases):
    def mode(self):
        q=patch.object(m.old,'isp_failover',return_value=True)
        q.start();self.addCleanup(q.stop)
        self.x=self.open()
    def test_live_change_disables_unconditional_guards_only(self):
        self.migrate()
        before=copy.deepcopy(self.x.d)
        self.mode()
        self.x.reconcile()
        self.x.proof()
        self.assertEqual(self.x.d['leases'],before['leases'])
        self.assertEqual(self.x.d['ids'],before['ids'])
        self.assertTrue(m.c.disabled_flag(self.x.static_read('failclosed'))[0])
        self.assertTrue(m.c.disabled_flag(self.x.static_read('stun-failclosed'))[0])
        for k in ('mark','stun-mark','guard','stun-guard','blackhole','stun-blackhole'):
            self.assertFalse(m.c.disabled_flag(self.x.static_read(k))[0])
    def test_handshake_failure_and_recovery_keep_exact_pair(self):
        self.mode();self.migrate()
        before=copy.deepcopy(self.x.d['ids'])
        peer=next(r for r in self.f.data[m.c.PEERS] if r['.id']==self.x.by['peer']['id'])
        peer['last-handshake']='180s'
        self.x.result(self.b,True)
        self.assertEqual(self.x.d['phase'],'READY')
        self.assertEqual(self.x.d['ids'],before)
        self.assertFalse(self.x.lease_rows())
        for k in ('mark','stun-mark','failclosed','stun-failclosed'):
            self.assertTrue(m.c.disabled_flag(self.x.static_read(k))[0])
        oldwrites=len(self.f.writes)
        self.open().result(self.b,True)
        self.assertEqual(len(self.f.writes),oldwrites)
        peer['last-handshake']='10s'
        self.x=self.open();self.x.result(self.b,True)
        self.assertEqual(self.x.d['phase'],'ACTIVE')
        self.assertEqual(self.x.d['ids'],before)
        self.assertEqual(set(self.x.lease_rows()),{m.TCP,m.UDP})
        self.x.proof()
    def test_lease_expiry_no_unconditional_target_drop(self):
        self.mode();self.migrate()
        self.f.data[m.l.AL]=[]
        for k in ('mark','stun-mark','guard','stun-guard'):
            self.assertEqual(self.x.a(k)['match']['dst-address-list'],self.j['tag']+'-lease')
        for k in ('failclosed','stun-failclosed'):
            self.assertTrue(m.c.disabled_flag(self.x.static_read(k))[0])
    def test_port_not_ready_rolls_back(self):
        self.mode();self.migrate()
        self.x.result(self.b,False)
        self.assertEqual(self.x.d['phase'],'ROLLED_BACK')
        self.assertFalse(self.x.lease_rows())
        self.assertTrue(m.c.disabled_flag(self.x.static_read('mark'))[0])

class MultiScope(suite.CatalogExpansion):
    def test_catalog_expansion_fallback_and_return(self):
        q=patch.object(m.old,'isp_failover',return_value=True)
        q.start();self.addCleanup(q.stop)
        self.x=self.open();self.migrate();self.x.expand()
        self.assertEqual(len(self.x.d['leases']),5)
        before=copy.deepcopy(self.x.d['ids'])
        peer=next(r for r in self.f.data[m.c.PEERS] if r['.id']==self.x.by['peer']['id'])
        peer['last-handshake']='180s'
        self.x.result(self.b,True)
        self.assertEqual(self.x.d['phase'],'READY')
        self.assertEqual(self.x.d['ids'],before)
        self.assertFalse(self.x.lease_rows())
        for k in ('mark','failclosed',*[k for k in before if k.endswith(('-mark','-failclosed'))]):
            self.assertTrue(m.c.disabled_flag(self.x.static_read(k))[0])
        peer['last-handshake']='10s'
        self.x=self.open();self.x.result(self.b,True)
        self.assertEqual(self.x.d['phase'],'ACTIVE')
        self.assertEqual(self.x.d['ids'],before)
        self.assertEqual(len(self.x.d['leases']),5)
        self.x.proof()

class ReportEvidence(unittest.TestCase):
    def test_mode_readback_requires_new_event_and_exact_scope(self):
        import json
        now=time.time()
        a={'created':int(now)-60,'nonce':'a'*32}
        isp={'created':int(now)-20}
        d={'peer':status.PEER,'nonce':a['nonce'],'readback_epoch':now-5,'selectors':2,'leases_remaining':0,
            'selection_disabled':True,'customer_egress_proven':False,'extra_epoch':None,
            'targets':[{'address':ip,'protocol':proto,'port':port} for ip,proto,port in status.PAIR_TARGETS]}
        def line(t):
            return json.dumps({'MESSAGE':'PEER_SYNC_PASS R81_DDOS_PAIR_ISP_FALLBACK='+json.dumps(d),
                 '__REALTIME_TIMESTAMP':str(int(t*1e6))})
        self.assertEqual(status.pair_event(line(now),now,a,isp=isp)['kind'],'FALLBACK')
        self.assertIsNone(status.pair_event(line(now-25),now,a,isp=isp))
        d['targets'][0]['address']='1.1.1.1'
        self.assertEqual(status.pair_event(line(now),now,a,isp=isp)['kind'],'REVIEW')

class Installer(unittest.TestCase):
    def test_marker_binds_exact_profile(self):
        from runpy import run_path
        from pathlib import Path
        i=run_path(str(Path(__file__).resolve().parents[2]/'R81_OPSS_FAILOVER156.py'))
        r={'digest':'a'*64};w={'nonce':'b'*32}
        a={'schema':1,'peer':m.PEER,'digest':r['digest'],'legacy_nonce':w['nonce'],'mode':'ISP_FALLBACK','created':int(time.time())}
        self.assertTrue(i['marker_ok'](a,r,w))
        self.assertFalse(i['marker_ok'](dict(a,peer='10.253.246.9'),r,w))
        self.assertFalse(i['marker_ok'](dict(a,legacy_nonce='c'*32),r,w))
        self.assertFalse(i['marker_ok'](dict(a,created=int(time.time())+100),r,w))
