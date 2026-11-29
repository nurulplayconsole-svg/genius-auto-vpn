"""Append-only panel policy, duplicate no-op and host journal transition."""
import contextlib,copy,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
import port_config81 as cfg
P=Path(__file__).resolve().parents[1]/'payload/opt'
sys.path.insert(0,str(P/'genius-fast77'))
import port_host81 as host
import importlib.util
spec=importlib.util.spec_from_file_location('dynamic_router_intent',P/'genius-fast77/r8125_router_intent.py')
planner=importlib.util.module_from_spec(spec);spec.loader.exec_module(planner)

class Dynamic(unittest.TestCase):
    def test_duplicate_noop_and_sorted_unique(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(cfg,'PATH',Path(tmp)/'ports.json'),patch.object(cfg.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=os.geteuid())):
            self.assertEqual(cfg.append('5222, 5222'),((),(5222,)))
            self.assertFalse(cfg.PATH.exists())
            self.assertEqual(cfg.append('5222,12345,12345 12346'),((12345,12346),(5222,)))
            previous=cfg.PATH.stat().st_ino
            self.assertEqual(cfg.append('12345,5222,12346'),((),(5222,12345,12346)))
            self.assertEqual(cfg.PATH.stat().st_ino,previous)
            self.assertEqual(set(cfg.current_ports()),set(cfg.PORTS)|{12345,12346})
            for bad in ('8080','22,12347','65536','0','1-5','1;reboot','abc'):
                with self.assertRaises(ValueError):cfg.append(bad)
            self.assertEqual(set(cfg.read()),{12345,12346})
    def test_reject_config_tamper(self):
        for extras in ([5222],[8080],[12345,12345],[12346,12345],[True],[65536]):
            with self.assertRaises(ValueError):cfg.validate({'schema':1,'extra':extras})
    def test_router_exact_ports_both_versions(self):
        wanted=tuple(sorted((*cfg.PORTS,12345,12346)))
        with patch.object(planner,'current_ports',return_value=wanted):
            for v in (6,7):
                draft=planner.intent(v,'a'*64,'10.253.246.2' if v==7 else '10.253.247.2','34.2.142.71',[('bridge','192.168.1.0/24')],[])
                for proto in ('tcp','udp'):
                    rules=[f for k,f in draft['resources'] if k=='MANGLE' and f['action']=='mark-connection' and f['protocol']==proto]
                    self.assertEqual([int(p) for f in rules for p in f['dst-port'].split(',')],list(wanted))
                    self.assertTrue(all(f['disabled']=='true' and f['in-interface']=='bridge' and len(f['dst-port'].split(','))<=12 for f in rules))
    def test_host_append_preserves_handles_and_recovers_after_nft(self):
        for v in (6,7):
            t=host.TABLES[v]
            rows=[{'set':{'family':'inet','table':t,'name':host.PORTSET,'handle':11,'elem':list(cfg.PORTS)}},
                {'set':{'family':'inet','table':t,'name':host.READY,'handle':12,'elem':[]}},
                {'set':{'family':'inet','table':t,'name':host.BLOCK,'handle':13,'elem':['192.168.0.0/16']}}]
            for i,c in enumerate(sorted(host.COMMENTS)):
                rows.append({'rule':{'family':'inet','table':t,'chain':'forward','comment':c,'handle':20+i,'expr':[{'counter':None}]}})
            d={'version':v,'expected':host.canonical(rows),'confirmed':host.canonical(rows,True)}
            wanted=tuple(sorted((*cfg.PORTS,12345)))
            history=[]
            class Fast:
                def apply(self,cmd):
                    assert cmd==f'add element inet {t} {host.PORTSET} {{ 12345 }}\n'
                    rows[0]['set']['elem'].append(12345)
                def rows(self,v):return rows
            with patch.object(host,'save_state',side_effect=lambda v,d:history.append(copy.deepcopy(d))):
                host.expand(v,Fast(),d,rows,wanted)
            self.assertEqual(len(history),2)
            self.assertIn('previous',history[0]);self.assertNotIn('previous',history[1])
            self.assertEqual(host.matching_state(history[0],rows),history[0])
            self.assertEqual(host.configured_projection(history[1]['expected']),set(wanted))
            self.assertEqual(host.canonical(rows,True),history[1]['confirmed'])
            old=copy.deepcopy(rows);old[0]['set']['elem'].remove(12345)
            self.assertEqual(host.matching_state(history[0],old),history[0]['previous'])
            bad=copy.deepcopy(rows);bad[1]['set']['handle']=999
            self.assertIsNone(host.matching_state(history[0],bad))
    def test_existing_router_reconciles_extra_ports_without_touching_foreign_rules(self):
        from test_r8125_runtime import Peer
        for v in (6,7):
            peer=Peer(v)
            foreign={'.id':'*AA','comment':'old','action':'mark-routing'}
            peer.data['MANGLE'].append(foreign)
            self.assertTrue(peer.engine.sync(v,peer.draft()))
            wanted=tuple(sorted((*cfg.PORTS,12345)))
            with patch.object(planner,'current_ports',return_value=wanted),patch.object(cfg,'current_ports',return_value=wanted),patch('r8125_disabled_stage.current_ports',return_value=wanted,create=True):
                draft=planner.intent(v,'a'*64,'10.253.246.2' if v==7 else '10.253.247.2','34.2.142.71',[('bridge','192.168.10.0/24')],[])
                draft['timed_static_admission_prefixes']=('8.8.8.0/24','9.9.9.0/24')
                # The root historical qualification module may be imported by
                # other suites; explicitly load the deployed validator.
                spec=importlib.util.spec_from_file_location('dynamic_stage',P/'genius-fast77/r8125_disabled_stage.py')
                stage=importlib.util.module_from_spec(spec);spec.loader.exec_module(stage)
                with patch.object(stage,'current_ports',return_value=wanted),patch.dict(sys.modules,{'r8125_disabled_stage':stage}):
                    self.assertTrue(peer.engine.sync(v,draft))
                    self.assertEqual(peer.engine.project(peer.engine.rows())['MANGLE'],[foreign])
                    n=len(peer.writes);self.assertTrue(peer.engine.sync(v,draft));self.assertEqual(len(peer.writes),n)
                    self.assertEqual(peer.j['port81']['phase'],'ACTIVE')
                    self.assertTrue(any('12345' in a['fields'].get('dst-port','').split(',') for a in peer.j['port81']['objects']))
