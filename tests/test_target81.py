import hashlib,json,time,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import owner_recovery as o
import handoff_crypto as h
import activate81 as a
import render_payload as r
import tempfile

class Target(unittest.TestCase):
    def test_handoff_log_exact(self):
        d='1'*64
        env={'schema':1}
        log=('job\tstep\t2026-01-01T01:01:01Z print("RESULT=R81_OWNER_AUTHORIZED_INSTALL_HANDOFF_PASS")\n'
             +'job\tstep\t2026-01-01T01:01:02Z R81_HANDOFF_REQUEST_SHA256='+d+'\n'
             +'job\tstep\t2026-01-01T01:01:02Z R81_ENCRYPTED_HANDOFF='+h.b64(h.pack(env))+'\n'
             +'job\tstep\t2026-01-01T01:01:02Z RESULT=R81_OWNER_AUTHORIZED_INSTALL_HANDOFF_PASS\n').encode()
        self.assertEqual(o.extract_envelope(log,d),env)
        with self.assertRaises(h.Review):o.extract_envelope(log,'2'*64)
        with self.assertRaises(h.Review):o.extract_envelope(log+log,d)
    def test_distinct_purpose(self):
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        req=h.request(key.public_key(),now=100,purpose=h.INSTALL)
        h.validate_request(req,now=101,purpose=h.INSTALL)
        with self.assertRaises(h.Review):h.validate_request(req,now=101)
    def test_workflow_identity_scope(self):
        d='a'*64;s='b'*40
        run=dict(display_title='R81 restore '+d,event='workflow_dispatch',head_branch='main',head_sha=s,
                 actor={'login':o.OWNER},triggering_actor={'login':o.OWNER},id=123,run_attempt=1)
        self.assertTrue(o.matching_run(run,d,s))
        for k,v in [('head_sha','c'*40),('run_attempt',2),('actor',{'login':'another'}),('triggering_actor',{'login':'another'})]:
            self.assertFalse(o.matching_run(dict(run,**{k:v}),d,s))
    def test_activation_only_exact_current_fleet(self):
        counts={'v7_managed':4,'v6_active':2}
        p={'policy_sha256':'x','prefix_count':90}
        base=dict(updated=100,review=0,waiting=0,status='SYNCED',revision='x',prefixes=90)
        v7=dict(base,ready=4,synced=4,enrolled_managed=4,unknown_drain=0)
        v6=dict(base,ready=2,synced=2,enrolled=2,lease_until=999)
        self.assertTrue(a.ready(v7,v6,p,counts,110))
        for k,v in [('review',1),('synced',3),('updated',500),('revision','y'),('unknown_drain',1),('paused',1)]:
            self.assertFalse(a.ready(dict(v7,**{k:v}),v6,p,counts,110))
        self.assertFalse(a.ready(v7,v6,p,counts,300))
        self.assertFalse(a.ready(v7,dict(v6,lease_until=111),p,counts,110))
    def test_activation_exact_owned_table(self):
        batch,text=a.closure('ens4',True)
        self.assertTrue(batch.startswith('delete table inet genius_r81_perimeter\n'))
        self.assertNotIn('flush ruleset',batch)
        self.assertIn('policy drop',text)
        self.assertIn('iifname "g-auto-v7" oifname "ens4"',text)
        self.assertNotIn('g-auto-v7',a.closure('ens4',False)[1])
    def test_dns_command_shape(self):
        path=Path(__file__).resolve().parents[1]/'payload/opt/genius-l2tp-r70/fleet.py'
        raw=path.read_text()
        # Extract just the pure command builder (no import of host runtime).
        src=raw[raw.index('def commands('):raw.index('def issue(')]
        ns={'need':lambda x,m:None,'re':__import__('re'),'peer':lambda n:'10.253.247.2','iface':lambda n:'genius-l2tp-r70',
            'login':lambda n:'genius-r70-2','LOCAL':'10.253.247.1','PUBLIC':'203.0.113.1',
            'DOMAIN':'bgp.geniusapps.store','DNS_SCHED':'genius-r81-l2tp-dns'}
        exec(src,ns)
        import source_v6_dns as dns
        for slot in (2,3,151):
            ns['peer']=lambda n:'10.253.247.'+str(n)
            ns['login']=lambda n:'genius-r70-'+str(n)
            blocks=ns['commands'](slot,'0'*64)
            merged='{\n'+'\n'.join(x.strip()[1:-1].strip() for x in blocks)+'\n}'
            self.assertLess(len(merged),2500)
            self.assertIn('[:resolve "bgp.geniusapps.store"]',merged)
            self.assertIn('policy=read,write,test',merged)
            self.assertIn('start-time=00:00:00',merged)
            self.assertIn('connect-to=$remote',merged)
            self.assertIn('R81_DNS_SCHED_EXISTS',blocks[0])
            self.assertLess(merged.index('/system scheduler add'),merged.index('/interface l2tp-client add'))
            if slot in dns.SLOTS:
                import re
                event=re.search(r' on-event="(.*?)" comment="GENIUS-R81-L2TP-DNS"',merged).group(1)
                unquoted=re.sub(r'\\(.)',r'\1',event)
                self.assertEqual(unquoted,dns.script(slot))
