import copy,json,time,unittest
from unittest.mock import patch
from pathlib import Path
import opss_multi81 as m
import ddos_active_status81 as r
import opss_catalog_queue81 as q
import test_panel

class Authorizations(unittest.TestCase):
    def setUp(self):
        self.now=int(time.time());self.req={'digest':'d'*64}
        self.d={'nonce':'a'*32,'extra':[{'host':'tnedi.me','address':'5.9.17.75'}]}
        base={'schema':1,'peer':m.PEER,'digest':self.req['digest'],'pair_nonce':self.d['nonce'],'created':self.now}
        self.auths={m.EXTRA_AUTH:dict(base,hosts=list(m.EXTRA_HOSTS)),m.CATALOG_AUTH:dict(base,hosts=list(m.CATALOG_HOSTS),max_extra=7)}
        self.new=dict(base,hosts=list(m.VERIFIED_HOSTS),max_extra=7)
        self.hyp=dict(self.d,extra=[*self.d['extra'],{'host':'api.seeip.org','address':'23.128.64.156'}])
    def read(self,path):
        if path not in self.auths:raise FileNotFoundError()
        return self.auths[path]
    def check(self):
        with patch.object(m,'read_authorization',side_effect=self.read):
            return m.extra_auth(self.req,self.d),m.extra_auth(self.req,self.hyp)
    def test_legacy_marker_unmodified(self):
        self.assertEqual(self.check(),(True,False))
        self.auths[m.VERIFIED_AUTH]=self.new
        self.assertEqual(self.check(),(True,True))
        self.auths.pop(m.VERIFIED_AUTH)
        self.assertEqual(self.check(),(True,False))
    def test_root_new_marker_bound_to_pair(self):
        self.auths[m.VERIFIED_AUTH]=dict(self.new,pair_nonce='b'*32)
        self.assertEqual(self.check(),(True,False))
    def test_not_self_authorizing(self):
        self.auths[m.VERIFIED_AUTH]=dict(self.new,hosts=['evil.example'])
        self.assertEqual(self.check(),(True,False))
    def test_old_marker_required(self):
        self.auths[m.VERIFIED_AUTH]=self.new
        self.auths.pop(m.CATALOG_AUTH)
        self.assertEqual(self.check(),(False,False))
    def test_reporter_mirrors_runtime(self):
        a={'nonce':self.d['nonce']}
        self.auths[m.VERIFIED_AUTH]=self.new
        def reader(path,**kw):
            return self.read(m.ROOT/path.name),None
        with patch.object(r,'doc',side_effect=reader):
            self.assertTrue(r.extra_authorized(self.req,a,self.now,self.hyp['extra']))
            self.auths.pop(m.VERIFIED_AUTH)
            self.assertTrue(r.extra_authorized(self.req,a,self.now,self.d['extra']))
            self.assertFalse(r.extra_authorized(self.req,a,self.now,self.hyp['extra']))
    def test_capacity_unchanged(self):
        self.assertEqual(m.MAX_EXTRA,7)
        self.assertEqual(r.MAX_EXTRA,7)
        self.assertEqual(len(m.ALL_HOSTS),10)
        self.assertEqual(q.HOSTS,m.CATALOG_HOSTS+m.VERIFIED_HOSTS)
    def test_new_hosts_protocol(self):
        for h in m.VERIFIED_HOSTS:
            self.assertEqual(m.service(h),('tcp',443))
            self.assertEqual(m.HTTPS_PATHS[h],'/')
    def test_new_hints_only_for_fresh_unique_addresses(self):
        row={'host':'api.seeip.org','ipv4':['23.128.64.156'],'dns_status':'OK','observed_at':self.now,'genius_prefix_overlap':[],'genius_port_overlap':[]}
        d={'schema':1,'updated':self.now,'activation':'NOT_ACTIVE','route_writes':0,'planning':{'status':'CANDIDATES_ONLY','coverage':{'rows':[row],'observed_hosts':1,'total_hosts':1}}}
        self.assertEqual(q.plan(d,self.now)[1],[{'host':row['host'],'address':row['ipv4'][0]}])
        row['genius_port_overlap']=[443]
        self.assertEqual(q.plan(d,self.now)[1],[])
        row['genius_port_overlap']=[];d['planning']['coverage'].update(rows=[row,dict(row,host='unknown.example')],observed_hosts=2,total_hosts=2)
        self.assertEqual(q.plan(d,self.now)[1],[])

class Panel(test_panel.TestPanel):
    def test_expanded_authorization_and_revocation(self):
        self.expand()
        (self.root/'opss-catalog-expansion.json').touch()
        self.data['catalog_automatic_enabled']=True
        self.data['verified_scope_enabled']=True
        self.data['extra_scope'].append({'host':'api.seeip.org','address':'23.128.64.156'})
        self.data['selectors'].append({'address':'23.128.64.156','protocol':'tcp','port':443})
        self.assertEqual(self.status()['state'],'REVIEW')
        (self.root/'opss-catalog-verified-v2.json').touch()
        d=self.status()
        self.assertEqual(d['state'],'ACTIVE_READBACK')
        self.assertEqual(len(d['selectors']),4)
        self.assertIn('api.seeip.org',self.ns['controller_row'](d,self.now))
        (self.root/'opss-catalog-verified-v2.json').unlink()
        self.assertEqual(self.status()['state'],'REVIEW')
