import re
import tempfile
import unittest
from pathlib import Path
import r8125_port_gate as g
import r8125_port_policy as p
import r8125_port_lab as lab

class HostPortGateTest(unittest.TestCase):
    def test_exact_fixed_set_and_independent_mark(self):
        for v in (7,6):
            draft=g.gate(v,'r81wan','8.8.4.4',v6_ingress_anchor=10 if v==6 else None)
            portline=next(x for x in draft.splitlines() if 'type inet_service;' in x)
            ports=tuple(map(int,re.search(r'elements = \{ (.*?) \}',portline).group(1).split(', ')))
            self.assertEqual(ports,p.PORTS)
            self.assertEqual(len(ports),107);self.assertNotIn(8080,ports)
            self.assertIn('8.8.4.4/32',draft)
            self.assertNotIn('flow add',draft)
            self.assertNotIn('flush chain',draft)
            self.assertNotIn('delete ',draft)
            for c in ('NEW','OUT','BACK','NAT'):
                line=next(x for x in draft.splitlines() if f'R8125-PORT-{c}"' in x)
                self.assertIn(g.MARKS[v],line)
                if c!='NAT':self.assertIn('@r8125_ready',line)
            self.assertIn('ct direction reply',draft)
            self.assertIn('th sport @r8125_ports',draft)
            self.assertIn('ct mark 0 ct mark set',draft)
            self.assertIn('ct direction original',draft)
            self.assertIn('ip daddr != @'+('targets' if v==6 else 'r55_destinations'),draft)
            if v==6:
                self.assertIn('r77_ingress position 10',draft)
                self.assertIn('iifname . ip saddr @bound iifname . ip saddr @ready',draft)
            else:self.assertIn('ip saddr @r36_armed ip saddr @r55_sources',draft)
    def test_invalid_anchor_peer_lease(self):
        for bad in (None,0,-1,'3',True):
            with self.assertRaises(ValueError):g.gate(6,'ens4','8.8.4.4',v6_ingress_anchor=bad)
        for bad in ('lo','g-auto-v7','ppp0','x"','abc def'):
            with self.assertRaises(ValueError):g.gate(7,bad,'8.8.4.4')
        for v,ip,dev in ((7,'10.253.247.2','g-auto-v7'),(6,'10.253.247.2','eth0'),(7,'10.253.246.1','g-auto-v7')):
            with self.assertRaises(ValueError):g.lease(v,ip,dev)
        for ttl in (0,901,True):
            with self.assertRaises(ValueError):g.lease(7,'10.253.246.2','g-auto-v7',ttl)
        self.assertIn('10.253.246.2 timeout 60s',g.lease(7,'10.253.246.2','g-auto-v7'))
        self.assertIn('"ppp0" . 10.253.247.2 timeout 60s',g.lease(6,'10.253.247.2','ppp0'))
    def test_rendered_old_guard_and_lab_scripts(self):
        for code in (lab.SERVER,lab.CLIENT,lab.HOLD):compile(code,'lab-child','exec')
        with tempfile.TemporaryDirectory() as d:
            stage=Path(d)/'root'
            lab.base.render.render(lab.HERE/'payload',stage,dict(wan='r81wan',public_ipv4=lab.ENDPOINT,
                local_ipv4='198.18.10.1',wan_gateway='198.18.10.2',
                collector_url='https://cdn.geniusapps.store/collector/history.json',owner='labadmin',coexist=True))
            a,b,c=lab.base.extract_runtime(stage)
            self.assertIn('r36_nat',a);self.assertIn('GENIUS-R55-NEW',b);self.assertIn('R71-NAT',c)
            self.assertIn('0x47333601',a);self.assertIn('0x47373101',c)
