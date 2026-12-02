import base64,copy,json,tempfile,time,unittest
from pathlib import Path
from unittest.mock import Mock,patch
import ddos_active81 as m
import ddos_active_status81 as reporter

def fixture():
    b={'ip':m.PEER,'binding':'b','generation':'g','state':'OWNED','pending':None,'objects':[{}],
       'port81':{'objects':[{}],'phase':'ACTIVE','pending':None,'expanded':True}}
    key=base64.b64encode(b'x'*32).decode()
    j={'schema':1,'route_mode':m.l.MODE,'peer':m.PEER,'binding':'b:g','tag':'g81dp0123abcd',
       'args':[key,key,'172.16.0.2/32','162.159.192.1',2408,52000,'bridge','192.168.5.0/24',m.PILOT_TARGET],
       'foreign_order':{k:[] for k in m.c.MENUS},'lease_attempted':False,'lease_id':None,'admitted':False,'production_prepared':True}
    j['items']=m.l.plan(j['tag'],*j['args'])
    for i,x in enumerate(j['items']):x.update(id='*%X'%(i+1),attempted=True)
    d=m.inert.digest(j)
    a={'schema':1,'peer':m.PEER,'target':m.PILOT_TARGET,'digest':d,'nonce':'a'*32,'created':int(time.time())}
    req={'schema':1,'peer':m.PEER,'digest':d,'enabled':True,'continuous':a}
    g=m.guard_spec(j);g.update(id='*AA',attempted=True)
    j['production_live']={'phase':'PAUSED','guard':g,'main':[{}],'pending':None}
    return b,j,req

class Cases(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.path=Path(d.name)/'marker'
        pp=patch.object(m.fo,'MARKER',self.path);pp.start();self.addCleanup(pp.stop)
    def runtime(self):
        b,j,r=fixture();x=object.__new__(m.Overlay)
        x.base,x.j,x.req=b,j,r;x.desired=('1.1.1.1/32',)
        x.st=j['production_live'];x.by={a['label']:a for a in j['items']}
        x.journal=Mock();x.call=Mock();x.reader=Mock();x.suspended=False;x.fallback=None
        x.toggle=Mock();return x
    def test_activation_does_not_enable_legacy_request(self):
        b,j,r=fixture();raw={k:r[k] for k in ('schema','peer','digest','enabled')}
        self.assertIsNone(m.activation(raw))
        self.assertIsNone(reporter.activation(raw))
    def test_permit_only_exact_bound_lease(self):
        b,j,r=fixture();j['production_live'].update(phase='HOLD',pending='LEASE_ADD',fence_verified=True,activation_nonce=r['continuous']['nonce'])
        j['lease_attempted']=True
        w=m.lease_add_words(j)
        with patch.object(m,'load',return_value=(j,None,r)):
            self.assertTrue(m.permit(None,b,w));self.assertFalse(m.permit(None,b,w[:-1]+['=timeout=1d']))
            self.assertFalse(m.permit(None,b,[x.replace(m.PILOT_TARGET,'8.8.8.8') for x in w]))
            self.assertFalse(m.permit(None,dict(b,ip='10.253.246.6'),w))
            r['enabled']=False;self.assertFalse(m.permit(None,b,w))
    def test_exact_guard_only(self):
        b,j,r=fixture();g=j['production_live']['guard']
        j['toggle']={'label':'failclosed','disabled':False}
        w=m.p.cmd(g['path'],'set',{'.id':g['id'],'disabled':'no'})
        with patch.object(m,'load',return_value=(j,None,r)):
            self.assertTrue(m.permit(None,b,w))
            self.assertFalse(m.permit(None,b,w+['=dst-port=444']))
            self.assertFalse(m.permit(None,b,m.add_guard_words(j,g)))
            self.assertFalse(m.permit(None,b,m.probe_words(j)))
            r['enabled']=False;self.assertFalse(m.permit(None,b,w))
    def test_read_allowlist_no_secrets(self):
        b,j,r=fixture()
        with patch.object(m,'load',return_value=(j,None,r)):
            for w in m.read_commands(j,b):self.assertTrue(m.permit(None,b,list(w)))
            self.assertFalse(m.permit(None,b,[m.c.WG+'print','=.proplist=.id,private-key']))
    def test_renew_keeps_good_current_lease(self):
        x=self.runtime();a=x.req['continuous'];x.st.update(phase='ACTIVE',activation_nonce=a['nonce'])
        x.j.update(lease_id='*FF',lease_attempted=True,admitted=True)
        x.renew_route_proof=Mock();x.revoke=Mock();x.grant=Mock()
        with patch.object(m,'candidate'),patch.object(m,'active_order'),patch.object(m.l,'lease_rows',return_value=[{'timeout':'800s'}]),patch.object(m.l,'lease_identity',return_value=True):
            x.renew()
        x.revoke.assert_not_called();x.grant.assert_not_called()
    def test_renew_early_when_ttl_low(self):
        x=self.runtime();a=x.req['continuous'];x.st.update(phase='ACTIVE',activation_nonce=a['nonce'])
        x.j.update(lease_id='*FF',lease_attempted=True,admitted=True)
        x.renew_route_proof=Mock();x.revoke=Mock();x.grant=Mock()
        with patch.object(m,'candidate'),patch.object(m,'active_order'),patch.object(m.l,'lease_rows',return_value=[{'timeout':'300s'}]),patch.object(m.l,'lease_identity',return_value=True):
            x.renew()
        x.revoke.assert_called_once();x.grant.assert_called_once()
    def test_paused_first_grant_protects_existing_connections(self):
        x=self.runtime();x.renew_route_proof=Mock();x.revoke=Mock();x.grant=Mock()
        with patch.object(m,'candidate'),patch.object(m.l,'no_admission'),patch.object(m.l,'no_existing_candidate',side_effect=ValueError('EXISTING_CANDIDATE_CONNECTION')):
            with self.assertRaisesRegex(ValueError,'EXISTING_CANDIDATE_CONNECTION'):x.renew()
        x.toggle.assert_not_called();x.grant.assert_not_called()
    def test_failure_suspends_before_claiming_success(self):
        x=self.runtime();x.renew=Mock(side_effect=ValueError('CANDIDATE_DNS_DRIFT'));x.recover_pending=Mock();x.suspend=Mock()
        with patch.object(m,'request',return_value=x.req):x.result(x.base,port_ready=True)
        x.suspend.assert_called_once()
    def test_overlapping_genius_priority(self):
        x=self.runtime();x.desired=(m.PILOT_TARGET+'/32',)
        self.assertTrue(m.overlaps(x.desired,x.j))
        x.renew=Mock();x.suspend=Mock()
        with patch.object(m,'request',return_value=x.req):x.result(x.base,port_ready=False)
        x.renew.assert_not_called()
    def test_report_only_current_nonce(self):
        now=time.time();r={'peer':m.PEER,'admission':True,'fail_closed':True,'routing_controller_synced':True,'scope':'one IPv4 /32 TCP443','ttl_seconds':800,'continuous_lease':True,'activation_nonce':'a'*32,'readback_epoch':now-1}
        def raw(d):return json.dumps({'MESSAGE':reporter.ACTIVE+json.dumps(d),'__REALTIME_TIMESTAMP':str(int(now*1000000))})
        self.assertEqual(reporter.last_event(raw(r),now,now-5,'a'*32)['kind'],'ACTIVE')
        self.assertEqual(reporter.last_event(raw(r),now,now-5,'b'*32)['kind'],'REVIEW')
        self.assertEqual(reporter.last_event(raw(dict(r,ttl_seconds=901)),now,now-5,'a'*32)['kind'],'REVIEW')
        self.assertIsNone(reporter.last_event(raw(r),now,now+1,'a'*32))
if __name__=='__main__':unittest.main()
