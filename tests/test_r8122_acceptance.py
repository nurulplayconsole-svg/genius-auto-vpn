"""Offline regressions for source-only readback and isolated shared-ingress rehearsal."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
import shared_ingress81 as i
import source_acceptance81 as s
import r8122_lab as lab
import render_payload as r
import panel_config as panel

class SharedIngress(unittest.TestCase):
    def setUp(self):
        self.d=i.endpoint("ens4","10.148.0.3","10.253.248.0/30")
    def test_only_exact_wireguard_l2tp_direct_ip_ports_and_namespace_egress(self):
        x=i.ingress_nft(self.d)
        self.assertIn('iifname "ens4" ip daddr 10.148.0.3 udp dport { 1701, 51826 } dnat to 10.253.248.2',x)
        self.assertIn('iifname "r81host" oifname "ens4" ip saddr 10.253.248.2/32 masquerade',x)
        self.assertIn('iifname "ens4" ip daddr 10.148.0.3 tcp dport 18644 dnat to 10.253.248.2',x)
        self.assertNotIn("18645",x)
        self.assertNotIn("flush",x)
        self.assertNotIn("hook forward",x)
        self.assertNotIn("51824",x)
        self.assertNotIn("443",x)
        self.assertFalse(i.plan(self.d)["production_ready"])
    def test_network_collision_and_template_injection_rejected(self):
        for args in (("ens4","10.148.0.3","10.253.246.0/30"),
                     ("ens4","10.148.0.3","10.253.247.4/30"),
                     ("ens4","10.148.0.3","10.148.0.0/30"),
                     ("ens4","10.148.0.3","8.8.4.4/30"),
                     ("ens4","10.148.0.3","10.253.248.0/24"),
                     ('a";flush','10.148.0.3','10.253.248.0/30')):
            with self.subTest(args=args),self.assertRaises(ValueError):i.endpoint(*args)
    def test_https_uses_exact_domain_map_and_http01_no_rewrite_other_domains(self):
        self.assertEqual(i.tls_map_entry(self.d),"bgp.geniusapps.store 10.253.248.2:443;")
        self.assertIn("proxy_set_header Host bgp.geniusapps.store;",i.acme_location(self.d))
        text=lab.front_text(Path("/run/testlab"),self.d,"/safe/module.so")
        self.assertIn(i.tls_map_entry(self.d),text)
        self.assertIn("default 127.0.0.1:18443;",text)
        self.assertIn("proxy_protocol on;",text)
        self.assertIn("real_ip_header proxy_protocol;",text)
    def test_staged_pure_builders_use_lab_wan_no_host_source(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"root"
            r.render(lab.HERE/"payload",p,dict(wan="r81wan",public_ipv4="8.8.4.4",
                local_ipv4="198.18.10.1",wan_gateway="198.18.10.2",collector_url="https://cdn.geniusapps.store/collector/history.json",
                owner="labadmin",coexist=True))
            v7,batch,v6=lab.extract_runtime(p)
            for text in (v7,batch,v6):
                self.assertIn('oifname "r81wan"',text)
                self.assertNotIn("__R81_",text)
                self.assertNotIn("ens4",text)
                self.assertNotIn("flush ruleset",text)
            self.assertIn("r55_sources",batch)
            self.assertIn("iifname . ip saddr @bound",v6)
    def test_wg_management_both_32_bit_routes_are_installed_and_read_back(self):
        fake=MagicMock()
        fake.ip.side_effect=['','','[{"dev":"g-auto-v7"}]','[{"dev":"g-auto-v7"}]']
        lab.probe.v7_management_routes(fake,"10.253.246.2")
        self.assertEqual(fake.ip.call_args_list[0].args,("router","route","replace","10.253.246.1/32","dev","g-auto-v7"))
        self.assertEqual(fake.ip.call_args_list[1].args,("edge","route","replace","10.253.246.2/32","dev","g-auto-v7"))
        self.assertEqual(fake.ip.call_args_list[2].args,("router","-j","-4","route","get","10.253.246.1","from","10.253.246.2"))
        fake.ip.side_effect=['','','[{"dev":"underlay"}]']
        with self.assertRaisesRegex(lab.q.Review,"V7_MANAGEMENT_ROUTE_READBACK"):
            lab.probe.v7_management_routes(fake,"10.253.246.2")
    def test_v7_management_requires_two_real_replies(self):
        fake=MagicMock()
        fake.ex.return_value="2 packets transmitted, 2 received, 0% packet loss"
        lab.probe.v7_management_ping(fake,"10.253.246.2")
        fake.ex.return_value="2 packets transmitted, 1 received, 50% packet loss"
        with self.assertRaisesRegex(lab.q.Review,"V7_MANAGEMENT_PING_2_OF_2"):
            lab.probe.v7_management_ping(fake,"10.253.246.2")
    def test_lab_probe_can_accept_pure_explicit_builders(self):
        with patch.object(lab.probe,"exact_v7") as v7,patch.object(lab.probe,"exact_v6") as v6:
            lab.probe.qualify("r81wan",v7_guard="A",v7_batch="B",v6_guard="C")
            v7.assert_called_once_with("A","B");v6.assert_called_once_with("C")

class SourceFleet(unittest.TestCase):
    def fixture(self):
        now=1000;digest="a"*64
        p={"prefix_count":90,"policy_sha256":digest}
        base=dict(updated=999,status="SYNCED",review=0,waiting=0,prefixes=90,revision=digest)
        a=dict(base,enrolled_managed=4,ready=4,synced=4,paused=0,retirement_requested=0,unknown_drain=0)
        b=dict(base,enrolled=2,ready=2,synced=2,lease_until=1220)
        rows=[dict(version=ver,ip=f"10.253.{pool}.{n}",vpn="Connected",api="Verified",routing="Synced",
            firewall="Verified at sync",gate="Open",prefixes=90) for ver,pool,ns in (("7",246,range(2,6)),("6",247,range(2,4))) for n in ns]
        t=dict(schema=1,updated=999,errors=[],rows=rows)
        return a,b,t,p,now
    def test_counts_and_exact_live_evidence(self):
        checked=s.check_fleet(*self.fixture())
        self.assertEqual(checked["connected"],6)
        self.assertEqual(checked["synced"],6)
        self.assertEqual(checked["gate_open"],6)
    def test_no_pass_for_missing_stale_unverified_or_wrong_revision(self):
        for field,value in (("vpn","Waiting for VPN"),("api","Stale"),("routing","Gate closed"),("firewall","Unknown"),("gate","Closed"),("prefixes",89)):
            a,b,t,p,now=self.fixture();t["rows"][0][field]=value
            with self.subTest(field=field),self.assertRaises(s.Review):s.check_fleet(a,b,t,p,now)
        for change in ("duplicate","revision","stale","lease","partial"):
            a,b,t,p,now=self.fixture()
            if change=="duplicate":t["rows"][1]=t["rows"][0]
            if change=="revision":b["revision"]="b"*64
            if change=="stale":t["updated"]=900
            if change=="lease":b["lease_until"]=now
            if change=="partial":t["rows"].pop()
            with self.subTest(change=change),self.assertRaises(s.Review):s.check_fleet(a,b,t,p,now)

if __name__=="__main__":unittest.main()
