"""Owner manual IPv4/CIDR selection, existing-feed preservation, recovery."""
import copy,datetime as dt,hashlib,importlib.util,ipaddress,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import manual_prefix81 as m
import recovery_snapshot as snap
import source_manual_prefix81 as deploy
from test_recovery_snapshot import fixture
P=Path(__file__).resolve().parents[1]/'payload/opt'
E='34.2.142.71'
def doc(rows):
    return {'schema':1,'scope':'desired IPv4 destination policy, not app-exclusive; no live routes','routing_active':False,'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),'source_counts':{'collector':1,'AS36131':0,'AS212879':0},'destinations':rows,'prefix_count':len(rows),'ipv4_addresses':sum(ipaddress.ip_network(x).num_addresses for x in rows),'policy_sha256':m.revision(rows)}
def resolved_net(s):return m.net(s,E)
def data(*rows):return {'schema':1,'prefixes':list(rows)}
class Manual(unittest.TestCase):
    def test_normalization_and_duplicate_noop(self):
        c=m.change(data(),'add','8.8.8.9/24,8.8.8.8 9.9.9.9',E,['1.1.1.1/32'])
        self.assertEqual(c,data('8.8.8.0/24','9.9.9.9/32'))
        self.assertEqual(m.change(c,'add','8.8.8.3,9.9.9.9',E,None),c)
        self.assertEqual(m.change(c,'remove','8.8.8.0/24',E,None),data('9.9.9.9/32'))
        with self.assertRaises(ValueError):m.change(c,'remove','8.8.8.3/32',E,None)
    def test_protected_and_invalid(self):
        for s in ('0.0.0.0/0','10.0.0.1','100.64.0.1','127.0.0.1','169.254.169.254','192.168.0.0/24','34.2.142.71','34.2.142.0/24','224.0.0.1','240.0.0.1','::1','1.2.3.4/15','8.8.8.8;reboot','8.8.8.999','8.8.8.8/33'):
            with self.subTest(s=s),self.assertRaises(ValueError):m.change(data(),'add',s,E,[])
    def test_policy_union_and_noop(self):
        p=doc(['8.8.8.0/24']);q={'schema':1,'updated':1,'revision':'a'*32,'policy_revision':p['policy_sha256'],'prefixes':1,'rows':[]}
        x,r=m.policy_union(p,q,data('8.8.8.8/32','9.9.9.9/32'),resolved_net)
        self.assertEqual(x['destinations'],['8.8.8.0/24','9.9.9.9/32'])
        self.assertEqual(x['ipv4_addresses'],257)
        self.assertEqual(x['policy_sha256'],m.revision(x['destinations']))
        self.assertEqual(r['manual']['status'],'INCLUDED')
        self.assertEqual(r['manual']['automatic_destinations'],p['destinations'])
        self.assertEqual(p['destinations'],['8.8.8.0/24'])
        self.assertEqual(m.policy_union(p,q,data(),resolved_net)[0],p)
    def test_capacity_and_target_endpoint_protection(self):
        p=doc(['8.8.0.0/16'])
        with self.assertRaises(ValueError):m.change(data(),'add','9.9.9.9',E,p['destinations'])
        for c in (data('9.9.9.9/32'),data('34.2.142.71/32'),None):
            x,r=m.policy_union(p,{},c,resolved_net)
            self.assertEqual(x,p);self.assertEqual(r['manual']['status'],'REVIEW');self.assertEqual(r['manual']['included'],[])
        with self.assertRaises(ValueError):m.change(data(),'add','9.9.9.9',E,None)
    def test_snapshot_capture_encrypted_format_roundtrip_and_bad_data(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);fixture(root);path=snap.S+'manual-prefixes.json'
            p=root/path;p.write_text(json.dumps(data('9.9.9.9/32')));p.chmod(0o600)
            files,_=snap.capture(root,live=False)
            self.assertEqual(json.loads(files[path]),data('9.9.9.9/32'))
            self.assertEqual(snap.decode(snap.encode(files))[path],files[path])
            files[path]=json.dumps(data('10.0.0.0/8')).encode()
            with self.assertRaises(ValueError):snap.validate(files)
    def test_source_patch_is_exact_and_preserves_port_ui(self):
        p=P/'genius-r79-sources/feeds79.py';s=p.read_text()
        old=s.replace('import manual_prefix81 as manual\n','').replace('        d,report=manual.policy_union(d,report,manual.read_for_feed(),base.net4)\n','')
        self.assertEqual(deploy.patch_feed(old),s)
        p=P/'genius-auto-vpn-r5-admin/admin_panel.py';s=p.read_text()
        old=s.replace('import manual_prefix_ui81\n','')
        a=old.index("            if self.path.startswith('/routing?manual_page='):");z=old.index("            policy_views=",a);old=old[:a]+old[z:]

        a=old.index("            if self.path=='/api/policy/routing':");z=old.index("            if self.path.startswith('/api/policy')",a);old=old[:a]+old[z:]
        a=old.index("            if self.path=='/manual-prefix':");z=old.index("            if self.path=='/api-source':",a);old=old[:a]+old[z:]
        old=old.replace("                if self.path=='/routing':b=manual_prefix_ui81.controls(s)+b.removesuffix('</div>')+manual_prefix_ui81.status()+'</div>'+r79_ui.controls(s)","                if self.path=='/routing':b+=r79_ui.controls(s)")
        self.assertEqual(deploy.patch_panel(old),s);self.assertIn('/port-add',s)
    def test_real_panel_http_owner_csrf_and_duplicate(self):
        program=r"""
import http.client,threading,sys,tempfile,os,time,json
from pathlib import Path
from http.server import HTTPServer
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode
import admin_panel as a,manual_prefix_ui81 as u,manual_prefix81 as m
with tempfile.TemporaryDirectory() as t:
    p=Path(t);m.PATH=p/'manual-prefixes.json';u.ENDPOINT='34.2.142.71'
    u.cfg.CONFIG=p/'sources.json'
    # Use the actual file writer and registry lock; only the automatic report
    # and service-account UID are fixture inputs.
    u.report=lambda:{'manual':{'automatic_destinations':['1.1.1.1/32'],'revision':None}}
    u.status=lambda:''
    a.r79_ui.controls=lambda s:''
    a.r56_ui.source_page=lambda d:''
    with patch.object(m.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=os.geteuid())):
        store=a.Store(str(p/'admin.sqlite'));store.init('test-password')
        owner=store.session(a.OWNER)
        with store.db() as c:c.execute('INSERT INTO admins VALUES(?,?,?,?)',('viewer','x','y',0))
        viewer=store.session('viewer')
        token='x'*64
        srv=HTTPServer(('127.0.0.1',0),a.handler(store,'bgp.geniusapps.store',token))
        th=threading.Thread(target=srv.serve_forever,daemon=True);th.start()
        def req(session=None,csrf=None,raw='9.9.9.9',origin='https://bgp.geniusapps.store'):
            c=http.client.HTTPConnection('127.0.0.1',srv.server_address[1],timeout=4)
            h={'Host':'bgp.geniusapps.store','X-Genius-Proxy':token,'Origin':origin,'Content-Type':'application/x-www-form-urlencoded'}
            if session:h['Cookie']='__Host-genius='+session
            try:
                c.request('POST','/manual-prefix',urlencode({'csrf':csrf or 'bad','action':'add','prefixes':raw,'confirm':'yes'}),headers=h)
                r=c.getresponse();return r.status,r.read()
            finally:c.close()
        try:
            assert req()[0]==403
            assert req(owner,'bad')[0]==403
            assert req(viewer,store.lookup(viewer)[1])[0]==403
            assert req(owner,store.lookup(owner)[1],origin='https://evil.example')[0]==403
            csrf=store.lookup(owner)[1]
            assert req(owner,csrf,'10.0.0.0/8')[0]==400 and not m.PATH.exists()
            assert req(owner,csrf,'9.9.9.9,9.9.9.9')[0]==200
            assert m.read()['prefixes']==['9.9.9.9/32']
            ino=m.PATH.stat().st_ino
            assert b'duplicates skipped' in req(owner,csrf,'9.9.9.9')[1]
            assert m.PATH.stat().st_ino==ino
        finally:srv.shutdown();srv.server_close();th.join()
"""
        r=subprocess.run([sys.executable,'-B','-c',program],cwd=P/'genius-auto-vpn-r5-admin',capture_output=True,text=True,timeout=20)
        self.assertEqual(r.returncode,0,r.stderr)
    def test_target_restore_exact_mode_and_activation_guard(self):
        from test_restore_materialize import Materialize
        import fresh_install as f
        import time
        case=Materialize('test_exact_materialize');case.setUp()
        try:
            path=snap.S+'manual-prefixes.json'
            wanted=data('9.9.9.9/32')
            case.files[path]=json.dumps(wanted).encode()
            plan=case.materialize()
            self.assertEqual(plan['manual_prefixes'],1)
            self.assertEqual((case.root/path).read_bytes(),case.files[path])
            self.assertEqual((case.root/path).stat().st_mode&0o777,0o600)
        finally:case.doCleanups()
        reg={'revision':'r','rows':[{'id':'a','enabled':True}]}
        p0=doc(['8.8.8.0/24'])
        q={'revision':'r','updated':time.time(),'rows':[{'id':'a','status':'OK'}]}
        p,r=m.policy_union(p0,q,wanted,resolved_net)
        f.check_policy_report(reg,r,p,wanted)
        with self.assertRaises(f.Review):f.check_policy_report(reg,r,p,data())
        p,r=m.policy_union(p0,q,data('34.2.142.71/32'),resolved_net)
        with self.assertRaises(f.Review):f.check_policy_report(reg,r,p,data('34.2.142.71/32'))
