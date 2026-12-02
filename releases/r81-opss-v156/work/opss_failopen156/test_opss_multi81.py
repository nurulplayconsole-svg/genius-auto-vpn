import copy, tempfile, unittest, time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, Mock
import opss_multi81 as m
import test_opss_continuous81 as fixture

class RouterFixture:
    """Exercise actual API word generation, permission, static matcher,
    ordered chains and the exact migration/renew/rollback state machine."""
    def __init__(self,j,permit):
        self.j=j;self.permit=permit;self.data={};self.writes=[];self.serial=1000
        self.fail=None;self.fail_mode='before'
        by={a['label']:a for a in j['items']}
        w=by['warp']['match']['name']
        for a in reversed(j['items']+[j['production_live']['guard']]):
            r=dict(a['match'],**{'.id':a['id'],'disabled':'true' if a['label'] in ('mark','failclosed') else 'false','dynamic':'false','invalid':'false'})
            if a['label']=='peer':r.update({'last-handshake':'10s','current-endpoint-address':j['args'][3],'current-endpoint-port':str(j['args'][4])})
            if a['label']=='address':r.update({'actual-interface':w,'vrf':'main'})
            if a['path']==m.c.TABLE:r.pop('disabled',None)
            if a['path']==m.c.ROUTE:r.update(active='false' if a['label']=='blackhole' else 'true', **{'immediate-gw':w if a['label']=='route' else ''})
            self.data.setdefault(a['path'],[]).append(r)
        self.data['/interface/']=[{'.id':by['warp']['id'],'name':w,'type':'wg','disabled':'false','running':'true'}]
    def call(self,w):
        assert self.permit(w),('DENIED',w[0],w[1:])
        path,op=w[0].rsplit('/',1);path+='/'
        if path=='/routing/route/':path=m.c.ROUTE
        rows=self.data.setdefault(path,[])
        if op=='print':
            rs=rows
            for x in w[1:]:
                if x.startswith('?') and '=' in x:
                    k,v=x[1:].split('=',1);rs=[r for r in rs if r.get(k)==v]
            fields=set(w[1][11:].split(',')) if w[1].startswith('=.proplist=') else None
            return [{k:v for k,v in r.items() if fields is None or k in fields} for r in copy.deepcopy(rs)]
        self.writes.append(w)
        fs={word[1:].split('=',1)[0]:word[1:].split('=',1)[1] for word in w[1:]}
        if self.fail and self.fail(w) and self.fail_mode=='before':raise TimeoutError('SIMULATED')
        if op=='add':
            self.serial+=1;oid='*%X'%self.serial
            before=fs.pop('place-before',None)
            r=dict(fs,**{'.id':oid,'invalid':'false','dynamic':'false'})
            if path==m.l.AL:r.update(dynamic='true',disabled='false')
            else:r['disabled']='true' if r.get('disabled')=='yes' else 'false'
            if path==m.c.ROUTE:r.update(active='false',**{'immediate-gw':fs.get('gateway','').removesuffix('@main')})
            pos=next((i for i,x in enumerate(rows) if x['.id']==before),len(rows))
            rows.insert(pos,r)
        elif op=='set':
            oid=fs.pop('.id');r=next(r for r in rows if r['.id']==oid)
            if 'disabled' in fs:fs['disabled']='true' if fs['disabled']=='yes' else 'false'
            r.update(fs)
            if path==m.c.ROUTE:r['active']='true' if r.get('disabled')=='false' and r.get('distance')=='1' else 'false'
        elif op=='remove':
            oid=fs['.id'];rows[:]=[r for r in rows if r['.id']!=oid]
        else:raise AssertionError(op)
        if self.fail and self.fail(w) and self.fail_mode=='after':raise TimeoutError('SIMULATED')
        return []

class Cases(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.store=SimpleNamespace(d=Path(self.tmp.name))
        self.b,self.j,self.req=fixture.fixture()
        self.a={'schema':1,'peer':m.PEER,'digest':self.req['digest'],'legacy_nonce':'a'*32,
                'nonce':'b'*32,'target':m.UDP,'port':m.PORT,'created':int(time.time())}
        self.main=[{}, {'gateway':'wan'}];self.j['production_live']['main']=self.main
        self.journal=Mock()
        for obj,k,fn in [
            (m.old,'load',lambda *a:(copy.deepcopy(self.j),self.journal,copy.deepcopy(self.req))),
            (m.old,'request',lambda:self.req),(m,'auth',lambda req:self.a),
            (m,'candidate',lambda *a:True),(m.l,'route_paths',lambda *a:copy.deepcopy(self.main))]:
            q=patch.object(obj,k,side_effect=fn);q.start();self.addCleanup(q.stop)
        self.f=RouterFixture(self.j,lambda w:m.permit(self.store,self.b,w))
        self.x=self.open()
    def open(self):
        return m.Pair(self.store,self.b,self.f.call,('1.1.1.1/32',),True,lambda:None)
    def migrate(self):
        self.x.start(self.a);self.x.reconcile()
    def test_full_migration_activation_and_exact_rollback(self):
        orig=copy.deepcopy(self.f.data)
        self.migrate()
        self.assertEqual(self.x.d['phase'],'ACTIVE')
        self.assertEqual(set(self.x.lease_rows()),{m.TCP,m.UDP})
        self.assertEqual(len(self.x.d['ids']),7)
        self.x.proof();self.x.snapshot()
        for k,rows in self.x.rows.items():
            self.assertEqual(self.x.project(k,list(rows.values())),[])
        self.x.rollback()
        self.assertEqual(self.x.d['phase'],'ROLLED_BACK')
        for path,rs in orig.items():self.assertEqual(self.f.data[path],rs)
    def test_renew_one_preserves_other_id(self):
        self.migrate();before=dict(self.x.d['leases'])
        for r in self.f.data[m.l.AL]:
            if r['address']==m.UDP+'/32':r['timeout']='300s'
        self.x.reconcile()
        self.assertEqual(self.x.d['leases'][m.TCP],before[m.TCP])
        self.assertNotEqual(self.x.d['leases'][m.UDP],before[m.UDP])
    def test_request_revocation_rolls_back(self):
        self.migrate();self.a=None
        self.x.result(port_ready=True)
        self.assertEqual(self.x.d['phase'],'ROLLED_BACK')
    def test_loss_before_add_rolls_back(self):
        self.f.fail=lambda w:w[0]==m.c.ROUTE+'add' and any('stun-blackhole' in q for q in w)
        with self.assertRaises(TimeoutError):self.x.start(self.a)
        self.f.fail=None;self.open().rollback()
        self.assertEqual(m.side(self.store).load()['phase'],'ROLLED_BACK')
    def test_lost_add_not_adopted(self):
        self.f.fail=lambda w:w[0]==m.c.ROUTE+'add';self.f.fail_mode='after'
        with self.assertRaises(TimeoutError):self.x.start(self.a)
        self.f.fail=None
        with self.assertRaisesRegex(ValueError,'PAIR_UNCONFIRMED_STATIC_ADD'):self.open().rollback()
        self.assertEqual(len(self.f.writes),1)
        self.assertFalse(self.x.d['ids'])
    def test_peer_edit_lost_ack_recover(self):
        self.f.fail=lambda w:w[0]==m.c.PEERS+'set';self.f.fail_mode='after'
        with self.assertRaises(TimeoutError):self.x.start(self.a)
        self.f.fail=None;self.open().rollback()
        self.assertEqual(m.side(self.store).load()['phase'],'ROLLED_BACK')
    def test_no_write_without_pending(self):
        self.x.start(self.a)
        self.assertFalse(m.permit(self.store,self.b,[m.c.ROUTE+'remove','=.id=*AB']))
        self.assertFalse(m.permit(self.store,self.b,[m.c.PEERS+'print','=.proplist=private-key']))
    def test_foreign_route_drift_fail_closed(self):
        self.migrate()
        self.f.data[m.c.ROUTE].append({'.id':'*ABC','dst-address':'1.2.3.4/32','routing-table':self.x.by['table']['match']['name'],'gateway':'other','disabled':'false'})
        self.x.result(port_ready=True)
        self.assertEqual(self.x.d['phase'],'ROLLED_BACK')
        self.assertTrue(any(r['.id']=='*ABC' for r in self.f.data[m.c.ROUTE]))
    def test_foreign_lease_not_removed(self):
        self.migrate()
        self.f.data[m.l.AL][0]['.id']='*ABC'
        with self.assertRaisesRegex(ValueError,'PAIR_LEASE_ID'):self.x.lease_rows()
        self.assertFalse(any('=.id=*ABC' in w for w in self.f.writes))
    def test_port_conflict_rolls_back(self):
        self.migrate()
        self.x.result(port_ready=False)
        self.assertEqual(self.x.d['phase'],'ROLLED_BACK')

class Expansion(Cases):
    def setUp(self):
        super().setUp()
        self.allowed=True
        self.row={'host':'stun1.l.google.com','address':'74.125.250.130'}
        self.dns={self.row['address']}
        for n,v in [('extra_auth',lambda *a:self.allowed),('discover_extra',lambda:[self.row]),('dns4',lambda h:self.dns),('stun_binding',lambda *a:True)]:
            q=patch.object(m,n,side_effect=v);q.start();self.addCleanup(q.stop)
    def test_expansion_contract_preserves_base(self):
        self.migrate();base=copy.deepcopy(self.f.data);leases=dict(self.x.d['leases'])
        self.x.expand()
        self.assertEqual(self.x.d['schema'],2)
        self.assertEqual(self.x.d['phase'],'ACTIVE')
        self.assertEqual(set(self.x.lease_rows()),{m.TCP,m.UDP,self.row['address']})
        self.x.proof()
        self.x.snapshot()
        for k,rows in self.x.rows.items():self.assertEqual(self.x.project(k,list(rows.values())),[])
        self.assertEqual({t:self.x.d['leases'][t] for t in leases},leases)
        self.x.contract()
        self.assertEqual(self.x.d['schema'],1)
        self.assertEqual(self.x.d['leases'],leases)
        self.x.proof()
        self.assertEqual(self.f.data,base)
    def test_dns_drift_withdraws_extra_only(self):
        self.migrate();self.x.expand();self.dns=set()
        self.x.result(port_ready=True)
        self.assertEqual(self.x.d['schema'],1)
        self.assertEqual(set(self.x.lease_rows()),{m.TCP,m.UDP})
        self.x.proof()
    def test_revoked_authority_withdraws_extra_only(self):
        self.migrate();self.x.expand();self.allowed=False
        self.x.result(port_ready=True)
        self.assertEqual(self.x.d['schema'],1)
        self.x.proof()
    def test_existing_connection_keeps_pair(self):
        self.migrate();base=copy.deepcopy(self.f.data)
        # query exact destination address.
        self.f.data['/ip/firewall/connection/']=[{'.id':'*321','protocol':'udp','dst-address':self.row['address'],'dst-port':'19302'}]
        self.x.expand()
        self.assertEqual(self.x.d['schema'],1)
        self.x.proof()
        self.assertEqual(self.f.writes[-1][0],m.l.AL+'add')
    def test_partial_expansion_before_add_exact_cleanup(self):
        self.migrate();before=dict(self.x.d['leases'])
        self.f.fail=lambda w:w[0]==m.c.ROUTE+'add' and any('ex' in q and 'blackhole' in q for q in w)
        self.x.expand()
        self.assertEqual(self.x.d['schema'],1)
        self.assertEqual(self.x.d['leases'],before)
        self.x.proof()
    def test_no_extra_without_authority(self):
        self.migrate();before=len(self.f.writes);self.allowed=False
        self.x.expand()
        self.assertEqual(before,len(self.f.writes))
    def test_recovery_after_expansion_interruption(self):
        self.migrate();self.x.expand();self.x.phase('EXPANDING')
        self.x=self.open()
        self.x.contract();self.x.proof()
        self.assertEqual(self.x.d['schema'],1)

    def test_port_not_ready_never_renews_pair(self):
        self.migrate();self.x.expand()
        self.x.result(port_ready=False)
        self.assertEqual(self.x.d['phase'],'ROLLED_BACK')
        self.assertFalse(self.x.d['leases'])
    def test_extra_candidate_conflict_before_mutation(self):
        self.migrate();prior=len(self.f.writes)
        with patch.object(m,'candidate',side_effect=ValueError('PAIR_GENIUS_POLICY_CONFLICT')):
            self.x.expand()
        self.assertEqual(self.x.d['schema'],1)
        self.assertEqual(len(self.f.writes),prior)
    def test_stun_probe_failure_keeps_pair(self):
        self.migrate();prior=len(self.f.writes)
        with patch.object(m,'stun_binding',return_value=False):self.x.expand()
        self.assertEqual(self.x.d['schema'],1)
        self.assertEqual(len(self.f.writes),prior)
        self.x.expand()
        self.assertEqual(len(self.f.writes),prior) # cooldown
    def test_lost_extra_add_ack_not_guessed(self):
        self.migrate();prior=dict(self.x.d['leases'])
        self.f.fail=lambda w:w[0]==m.c.ROUTE+'add' and any('ex' in q for q in w)
        self.f.fail_mode='after'
        with self.assertRaisesRegex(ValueError,'PAIR_UNCONFIRMED_STATIC_ADD'):
            self.x.expand()
        self.assertEqual(self.x.d['leases'],prior)
        self.assertEqual(self.x.d['phase'],'EXPANDING')

class Probe(unittest.TestCase):
    def test_checked_binding(self):
        import struct
        tx=b'x'*12;cookie=0x2112a442
        mapped=int(m.ip.IPv4Address('8.8.8.8'))^cookie
        attr=struct.pack('!HHBBHI',0x0020,8,0,1,50000^(cookie>>16),mapped)
        resp=struct.pack('!HHI12s',0x0101,len(attr),cookie,tx)+attr
        sock=Mock();sock.__enter__=Mock(return_value=sock);sock.__exit__=Mock(return_value=False);sock.recv.return_value=resp
        with patch.object(m.os,'urandom',return_value=tx),patch.object(m.socket,'socket',return_value=sock):
            self.assertTrue(m.stun_binding('74.125.250.130'))
            sock.recv.return_value=resp[:8]+b'z'*12+resp[20:]
            self.assertFalse(m.stun_binding('74.125.250.130'))
            self.assertFalse(m.stun_binding('10.0.0.1'))

if __name__=='__main__':unittest.main()

class HTTPSExpansion(Cases):
    def setUp(self):
        super().setUp()
        self.allowed=True
        self.row={'host':m.HTTPS_HOST,'address':'5.9.17.75'}
        self.dns={self.row['address']}
        for n,v in [('extra_auth',lambda *a:self.allowed),('discover_extra',lambda:[self.row]),('dns4',lambda h:self.dns)]:
            q=patch.object(m,n,side_effect=v);q.start();self.addCleanup(q.stop)
        for name in ('https_catalog_ok','https_check'):
            q=patch.object(m,name,return_value=True);q.start();self.addCleanup(q.stop)
    def test_https_protocol_and_matching_firewall(self):
        self.migrate();self.x.expand()
        self.assertIn((self.row['address'],'tcp',443,m.HTTPS_HOST),m.entries(self.x.d))
        pr=m.extra_prefix(self.row)
        for k in ('mark','nat','guard','failclosed'):
            f=self.x.a(pr+'-'+k)['match']
            self.assertEqual((f['protocol'],f['dst-port']),('tcp','443'))
        f=self.x.a(pr+'-return')['match']
        self.assertEqual((f['protocol'],f['src-port']),('tcp','443'))
        self.x.proof();self.x.contract();self.x.proof()
    def test_https_bound_to_catalog(self):
        self.migrate()
        with patch.object(m,'https_catalog_ok',return_value=False):
            self.x.expand()
        self.assertEqual(self.x.d['schema'],1)
        self.x.proof()
    def test_https_bad_cert_or_body_no_admission(self):
        self.migrate()
        with patch.object(m,'https_check',return_value=False):
            self.x.expand()
        self.assertEqual(self.x.d['schema'],1)
        self.x.proof()

class CatalogExpansion(HTTPSExpansion):
    def setUp(self):
        super().setUp()
        self.catalog_enabled=True
        self.new=[{'host':'ifconfig.me','address':'34.160.111.145'},{'host':'api.ip.sb','address':'185.225.69.5'}]
        for n,v in [('catalog_auth',lambda *a:self.catalog_enabled),('discover_catalog',lambda existing:self.new),('dns4',lambda h:{r['address'] for r in [self.row,*self.new] if r['host']==h})]:
            q=patch.object(m,n,side_effect=v);q.start();self.addCleanup(q.stop)
    def next_attempt(self):
        m.old.Journal(self.store.d/m.ATTEMPT).save({'schema':1,'nonce':self.x.d['nonce'],'at':int(time.time())-m.RETRY_SECONDS-1})
    def test_batch_add_multiple_and_selective_withdrawal(self):
        self.migrate()
        before=dict(self.x.d['leases']);ids=dict(self.x.d['ids'])
        self.x.expand()
        self.assertEqual(len(self.x.d['leases']),5)
        self.x.proof()
        self.assertEqual({k:self.x.d['leases'][k] for k in before},before)
        self.assertEqual({k:self.x.d['ids'][k] for k in ids},ids)
        self.x.contract_one(self.new[0]['address'])
        self.assertEqual(len(self.x.d['leases']),4);self.x.proof()
        self.x.contract_one(self.new[1]['address'])
        self.assertEqual(len(self.x.d['leases']),3);self.x.proof()
        self.assertEqual({k:self.x.d['leases'][k] for k in before},before)

    def test_partial_second_add_recovers_prior(self):
        self.migrate()
        with patch.object(m,'discover_catalog',return_value=[]):self.x.expand()
        before=dict(self.x.d['leases'])
        self.next_attempt()
        add=self.x.add
        def fail_on_new(label):
            if label.endswith('-nat'):raise ValueError('TEST_FAILURE')
            return add(label)
        with patch.object(self.x,'add',side_effect=fail_on_new):self.x.expand()
        self.assertEqual(self.x.d['leases'],before);self.x.proof()

    def test_batch_600s_cooldown(self):
        self.migrate()
        with patch.object(m,'discover_catalog',return_value=[]):self.x.expand()
        self.x.expand()
        self.assertEqual(len(self.x.d['leases']),3)
        self.next_attempt();self.x.expand()
        self.assertEqual(len(self.x.d['leases']),5)
    def test_time_budget_defers_all_new_entries(self):
        self.migrate()
        with patch.object(m,'BATCH_START_BUDGET',0):self.x.expand()
        self.assertEqual(len(self.x.d['leases']),2);self.x.proof()
    def test_lease_budget_defers(self):
        self.migrate()
        with patch.object(m,'MIN_EXISTING_LEASE',901):self.x.expand()
        self.assertEqual(len(self.x.d['leases']),2);self.x.proof()
    def test_stale_candidate_hint_no_admission(self):
        self.migrate()
        with patch.object(m,'dns4',return_value={'1.2.3.4'}):
            self.x.expand()
        self.assertEqual(len(self.x.d['leases']),2)
    def test_duplicate_hostname_rejected(self):
        self.migrate()
        with self.assertRaises(ValueError):
            m.extra_entries({'extra':[self.row,dict(self.row,address='5.9.17.76')]})
    def test_batch_beyond_previous_five_selector_limit(self):
        self.new.extend([{'host':'ident.me','address':'5.9.17.76'},{'host':'tnedi.me','address':'5.9.17.77'}])
        self.migrate();self.x.expand()
        self.assertEqual(len(self.x.d['leases']),7)
        self.x.proof()
    def test_no_new_candidates_no_extra_router_reads(self):
        self.migrate()
        with patch.object(m,'discover_extra',return_value=[]),patch.object(m,'discover_catalog',return_value=[]),patch.object(self.x,'proof') as proof,patch.object(self.x,'mutate') as mutate:
            self.x.expand()
            proof.assert_not_called();mutate.assert_not_called()

    def test_verified_new_marker_gates_and_withdraws_exact_new_scope(self):
        self.migrate()
        self.new=[{'host':'api.seeip.org','address':'23.128.64.156'}]
        with patch.object(m,'verified_auth',return_value=False):
            self.x.expand()
        prior=dict(self.x.d['leases'])
        self.assertEqual(len(prior),3)
        self.next_attempt()
        with patch.object(m,'verified_auth',return_value=True):
            self.x.expand()
        self.assertEqual(len(self.x.d['leases']),4)
        self.assertIn('23.128.64.156',self.x.d['leases'])
        self.x.proof()
        with patch.object(m,'verified_auth',return_value=False),patch.object(m,'extra_auth',side_effect=lambda req,d: all(r['host'] not in m.VERIFIED_HOSTS for r in m.extra_entries(d))):
            self.x.prune_invalid()
        self.assertEqual(self.x.d['leases'],prior)
        self.x.proof()
