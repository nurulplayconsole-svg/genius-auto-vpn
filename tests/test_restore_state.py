import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import restore_state as r
import recovery_snapshot as s
from test_recovery_snapshot import fixture,key


class RestoreState(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name)
        fixture(root)
        with sqlite3.connect(root/s.M) as c:
            c.execute('DROP TABLE managed')
            c.execute('CREATE TABLE managed(name,ip,peer,port,generation,nonce,cipher,identity,version,board)')
            name,ip,peer,port,generation,nonce='example2','10.253.246.2',key(2),8728,'a'*32,b'1'*12
            cipher=AESGCM(b'x'*32).encrypt(nonce,r.compact(['synthetic-user','synthetic-password']),r.compact(['r18-v1',name,ip,peer,port,generation]))
            c.execute('INSERT INTO managed VALUES(?,?,?,?,?,?,?,?,?,?)',(name,ip,peer,port,generation,nonce,cipher,'test','7.25','test-board'))
        with sqlite3.connect(root/r.STAGE) as c:
            c.execute('DROP TABLE tx')
            c.execute('CREATE TABLE tx(state)')
        (root/(s.V+'fleet.json')).write_bytes(r.compact({'schema':1,'rows':[{
            'slot':2,'name':'example','secret':'f'*64,'control':'active',
            'api':{'port':8728,'transport':'plain-api-v1','gen':'b'*32,'nonce':(b'2'*12).hex(),
                   'cipher':AESGCM(b'y'*32).encrypt(b'2'*12,r.compact(['synthetic-v6','synthetic-pass']),r.compact(['r70',2,'example','10.253.247.2',8728,'b'*32,'plain-api-v1'])).hex(),
                   'identity':'test','board':'test-board'}}]}))
        self.files,_=s.capture(root,live=False)
        self.files.pop(s.A+'r55-fleet/'+'a'*64+'/r49-stage.json')
        self.bid=hashlib.sha256(('10.253.246.2\n'+key(2)).encode()).hexdigest()
        self.v7path=s.A+'r55-fleet/'+self.bid+'/r49-stage.json'
        gen=hashlib.sha256(r.compact([name,ip,peer,port,generation,'test','7.25','test-board'])).hexdigest()
        self.files[self.v7path]=r.compact({'schema':1,'binding':self.bid,'generation':gen,'ip':'10.253.246.2','pending':None})
        self.v6path=s.V+'route71-2.json'
        self.files[self.v6path]=r.compact({'schema':1,'binding':[2,'example','plain-api-v1','test','test-board'],'pending':None})
        self.files[r.REGISTRY]=r.compact({'rows':[{'enabled':True}]})
    def plan(self):return r.plan(self.files,lambda x:x)
    def test_full_plan(self):
        p=self.plan()
        self.assertEqual((p['v7_vaults'],p['v6_vaults'],p['journals']),(1,1,2))
        self.assertEqual(p['entries'][s.M]['owner'],'service')
        self.assertEqual(p['entries'][r.MONITOR_KEY]['owner'],'root')
        self.assertNotIn(s.D,p['entries'])
        self.assertTrue(p['admin_reset_required'])
        self.assertIn(self.v7path,p['entries'])
    def test_wrong_v7_key(self):
        self.files[r.MONITOR_KEY]=b'z'*32
        with self.assertRaisesRegex(s.Review,'V7_VAULT_AUTHENTICATION'):self.plan()
    def test_wrong_v6_key(self):
        self.files[s.V+'vault.key']=b'z'*32
        with self.assertRaisesRegex(s.Review,'V6_VAULT_AUTHENTICATION'):self.plan()
    def test_journal_generation(self):
        j=json.loads(self.files[self.v7path]);j['generation']='b'*32
        self.files[self.v7path]=r.compact(j)
        with self.assertRaisesRegex(s.Review,'V7_JOURNAL_GENERATION'):self.plan()
    def test_journal_binding(self):
        j=json.loads(self.files[self.v6path]);j['binding'][0]=3
        self.files[self.v6path]=r.compact(j)
        with self.assertRaisesRegex(s.Review,'V6_JOURNAL_BINDING'):self.plan()
    def test_pending_preserved(self):
        j=json.loads(self.files[self.v6path]);j['pending']={'op':'add'}
        self.files[self.v6path]=r.compact(j)
        p=self.plan()
        self.assertEqual(p['journal_pending'],1)
        self.assertEqual(p['entries'][self.v6path]['sha256'],hashlib.sha256(self.files[self.v6path]).hexdigest())
    def test_legacy_pending(self):
        self.files[r.LEGACY]=r.compact({'state':'RECOVERY'})
        with self.assertRaisesRegex(s.Review,'R53_PENDING'):self.plan()
    def test_unknown_path(self):
        self.files['etc/shadow']=b'no'
        with self.assertRaisesRegex(s.Review,'FILE_SET'):self.plan()
    def test_disabled_registry(self):
        self.files[r.REGISTRY]=r.compact({'rows':[{'enabled':False}]})
        with self.assertRaisesRegex(s.Review,'NO_ENABLED_SOURCE_REVIEW'):self.plan()


if __name__=='__main__':unittest.main()
