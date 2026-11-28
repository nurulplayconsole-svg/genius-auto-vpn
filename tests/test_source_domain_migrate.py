import ast
import copy
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import source_domain_migrate as m

# Run the actual inserted methods with a fake exact-row API. No network.
class Review(Exception):pass
def need(ok,reason):
    if not ok:raise Review(reason)
def identifier(row):return row['.id']
def words(k,op,d):
    return [k,op]+list(d.items())

class Router:
    def __init__(self):
        self.ip=m.IPS[0]
        self.before={'.id':'*1','endpoint-address':m.OLD,'allowed-address':'10.253.246.1/32,1.1.1.1/32','comment':'GENIUS','endpoint-port':'51826'}
        self.original=dict(self.before,**{'allowed-address':'10.253.246.1/32'})
        self.j={'peer':copy.deepcopy(self.before),'original_peer':copy.deepcopy(self.original),'pending':None}
        self.row=copy.deepcopy(self.before);self.calls=0;self.fail=False
    def current(self,*a):return copy.deepcopy(self.row)
    def mutate(self,w,k,d,check,commit):
        self.j['pending']={'words':w,'kind':k,'detail':copy.deepcopy(d)}
        self.calls+=1
        self.row['endpoint-address']=m.DOMAIN
        if self.fail:raise TimeoutError()
        commit(check());self.j['pending']=None

ns=globals().copy();ns['domain_migration_allowed']=lambda ip: True
exec('class Mixin:\n'+m.METHOD,ns)
class R(ns['Mixin'],Router):pass

class Tests(unittest.TestCase):
    def test_change_only_endpoint(self):
        r=R();r.migrate_domain()
        self.assertEqual(r.j['peer'],dict(r.before,**{'endpoint-address':m.DOMAIN}))
        self.assertEqual(r.j['original_peer'],dict(r.original,**{'endpoint-address':m.DOMAIN}))
        self.assertIsNone(r.j['pending'])
        r.migrate_domain();self.assertEqual(r.calls,1)
    def test_timeout_after_apply(self):
        r=R();r.fail=True
        with self.assertRaises(TimeoutError):r.migrate_domain()
        d=r.j['pending']['detail']
        r.finish_domain_migration(d,r.current())
        self.assertEqual(r.j['peer']['endpoint-address'],m.DOMAIN)
        self.assertEqual(r.j['original_peer']['endpoint-address'],m.DOMAIN)
    def test_timeout_before_apply(self):
        r=R()
        r.finish_domain_migration({'before':r.before,'original':r.original},r.before)
        self.assertEqual(r.j['peer'],r.before)
    def test_foreign_change_refused(self):
        r=R();r.row['comment']='foreign'
        with self.assertRaises(Review):r.migrate_domain()
        self.assertEqual(r.calls,0)
    def test_unexpected_readback_refused(self):
        r=R()
        with self.assertRaises(Review):
            r.finish_domain_migration({'before':r.before,'original':r.original},dict(r.before,**{'endpoint-address':m.DOMAIN,'endpoint-port':'22'}))
    def test_baseline_drift_refused(self):
        r=R();r.j['original_peer']['endpoint-address']='other'
        with self.assertRaises(Review):r.migrate_domain()
    def test_busy_wait(self):
        ip=m.IPS[0]
        busy={ip:{'status':'SYNCED','pending':True,'domain':False}}
        ready={ip:{'status':'SYNCED','pending':False,'domain':False}}
        with patch.object(m,'states',side_effect=[busy,ready]),patch.object(m.time,'sleep'):
            self.assertEqual(m.wait_quiescent(ip),ready)
    def test_review_not_ready(self):
        ip=m.IPS[0]
        review={ip:{'status':'REVIEW','pending':False,'domain':False}}
        ready={ip:{'status':'SYNCED','pending':False,'domain':False}}
        with patch.object(m,'states',side_effect=[review,ready]),patch.object(m.time,'sleep'):
            self.assertEqual(m.wait_quiescent(ip),ready)
    def test_domain_required(self):
        ip=m.IPS[0]
        old={ip:{'status':'SYNCED','pending':False,'domain':False}}
        new={ip:{'status':'SYNCED','pending':False,'domain':True}}
        with patch.object(m,'states',side_effect=[old,new]),patch.object(m.time,'sleep'):
            self.assertEqual(m.wait_quiescent(require_domain=True),new)
    def test_patch_source(self):
        root=pathlib.Path(__file__).resolve().parents[2]/'r81-source/reference'
        if not root.is_dir():self.skipTest('private captured source not in public repository')
        for path,(before,after) in m.BASELINES.items():
            raw=(root/path.lstrip('/')).read_bytes()
            self.assertEqual(m.digest(raw),before)
            transformed=m.patch(path,raw.decode())
            compile(transformed,path,'exec')
            self.assertEqual(m.digest(transformed.encode()),after)

if __name__=='__main__':unittest.main()
