"""Offline R81.24 auto network contracts and fail-closed orchestration."""
import copy
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock,patch
import auto_network81 as a
import coexist81 as co

HERE=Path(__file__).resolve().parents[1]
PUBLIC="8.8.4.4"
DEFAULTS=[{"dst":"default","dev":"ens4","gateway":"10.148.0.1","prefsrc":"10.148.0.3"}]
ADDR=[{"ifname":"ens4","addr_info":[{"family":"inet","scope":"global","local":"10.148.0.3","prefixlen":24}]}]
ROUTES=[{"dst":"default"},{"dst":"10.148.0.0/24"}]
LINKS=[{"ifname":"lo"},{"ifname":"ens4"}]
RULES=[{"priority":0,"table":"local"},{"priority":32766,"table":"main"},{"priority":32767,"table":"default"}]

def plan(**overrides):
    d=dict(defaults=copy.deepcopy(DEFAULTS),addresses=copy.deepcopy(ADDR),routes=copy.deepcopy(ROUTES),
           links=copy.deepcopy(LINKS),rules=copy.deepcopy(RULES),public=PUBLIC,initial_forward="0")
    d.update(overrides)
    return a.select_network(**d)

class AutoNetwork(unittest.TestCase):
    def test_free_network_never_overlaps_other_subnets(self):
        d=plan()
        self.assertEqual((d["subnet"],d["gateway"],d["target"]),("10.253.248.0/30","10.253.248.1","10.253.248.2"))
        other=plan(routes=ROUTES+[{"dst":"10.253.248.0/30"}])
        self.assertEqual(other["subnet"],"10.253.248.4/30")
        self.assertEqual(plan(routes=ROUTES+[{"dst":"10.253.248.0/24"}])["subnet"],"10.253.249.0/30")

    def test_host_unknown_topology_refuses(self):
        for kwargs,code in (
            ({"routes":ROUTES+[{"dst":"10.253.246.0/24"}]},"VPN_POOL_COLLISION"),
            ({"links":LINKS+[{"ifname":"r81host"}]},"LINK_COLLISION"),
            ({"links":LINKS+[{"ifname":"wg0"}]},"FORWARDING_REQUIRES_SIMPLE_HOST"),
            ({"rules":RULES+[{"priority":100,"table":"77"}]},"POLICY_ROUTE_REVIEW"),
            ({"defaults":DEFAULTS*2},"DEFAULT_ROUTE"),
            ({"public":"192.168.1.1"},"AUTO_IP")):
            with self.subTest(kwargs=kwargs),self.assertRaisesRegex(a.Review,code):plan(**kwargs)
        # A host with forwarding already enabled may have foreign links,
        # provided other checks (including firewall/ports) pass.
        self.assertEqual(plan(links=LINKS+[{"ifname":"otherwg"}],initial_forward="1")["initial_forward"],"1")

    def test_nat_and_filter_are_only_project_veth_and_exact_ports(self):
        d=plan();x=a.nft_text(d)
        self.assertIn('iifname "ens4" ip daddr 10.148.0.3 udp dport { 1701, 51826 } dnat to 10.253.248.2',x)
        self.assertIn('iifname "ens4" ip daddr 10.148.0.3 tcp dport 18644 dnat to 10.253.248.2',x)
        self.assertIn('iifname "r81host" ip saddr 10.253.248.2 ip daddr 8.8.4.4 tcp dport { 80, 443 } dnat to 10.253.248.1',x)
        self.assertIn('iifname "r81host" oifname "r81host" ip saddr 10.253.248.2 ip daddr 10.253.248.2 tcp dport 18644 snat to 10.253.248.1',x)
        self.assertIn('iifname "r81host" oifname "ens4" ip saddr 10.253.248.2/32 masquerade',x)
        self.assertIn('169.254.0.0/16',x)
        self.assertIn('iifname "r81host" drop',x)
        self.assertIn('oifname "r81host" drop',x)
        self.assertNotIn("flush",x)
        self.assertNotIn("51824",x)
        self.assertNotIn("18645",x)
        self.assertNotIn("policy drop",x)
        with self.assertRaises(a.Review):a.nft_text(dict(d,wan="a;bad"))

    def test_frontend_is_exact_sni_no_takeover_and_separate_runtime(self):
        t=a.proxy_text(plan())
        self.assertIn("bgp.geniusapps.store 10.253.248.2:443;",t)
        self.assertIn('default "";',t)
        self.assertIn("proxy_protocol on;",t)
        self.assertIn("proxy_bind 10.253.248.1;",t)
        self.assertIn("listen 10.148.0.3:443;",t)
        self.assertIn("listen 10.253.248.1:443;",t)
        self.assertIn("proxy_pass http://10.253.248.2:80;",t)
        self.assertIn("include /etc/genius-r81-network/sni/*.map;",t)
        self.assertNotIn("listen 0.0.0.0",t)
        self.assertNotIn("/etc/nginx/",t)
        front=a.front_unit_text()
        self.assertIn("Requires=genius-r81-netns.service",front)
        self.assertIn("ExecStartPre=",front)
        self.assertIn(" -t",front)
        self.assertIn("RemainAfterExit=yes",a.unit_text())
        self.assertIn("ExecStop=",a.unit_text())

    def test_ports_firewall_and_apt_safety(self):
        self.assertEqual(a.occupied_ports([("tcp",80),("tcp",22),("udp",51824),("tcp",18644)]),["tcp/18644","tcp/80"])
        self.assertTrue(a.legacy_empty("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"))
        for x in (":FORWARD DROP [0:0]","-A INPUT -j ACCEPT",":CUSTOM - [0:0]"):
            self.assertFalse(a.legacy_empty(x))
        self.assertTrue(a.safe_apt_plan("Inst nginx (1.2 Ubuntu [amd64])\n0 upgraded, 1 newly installed, 0 to remove and 1 not upgraded."))
        for x in ("Inst nginx [1.1] (1.2 Ubuntu)\n0 upgraded, 1 newly installed, 0 to remove and 1 not upgraded.",
                  "Remv nginx\n0 upgraded, 1 newly installed, 0 to remove and 1 not upgraded.",
                  "1 upgraded, 1 newly installed, 0 to remove and 1 not upgraded."):
            self.assertFalse(a.safe_apt_plan(x))

    def test_runtime_start_failure_removes_only_owned_link_and_namespace(self):
        d=plan()
        with ExitStack() as s:
            s.enter_context(patch.object(a,"require_host"))
            s.enter_context(patch.object(a,"read_owned",return_value=json.dumps(d)))
            s.enter_context(patch.object(a,"clean_start_state"))
            s.enter_context(patch.object(a,"host_snapshot",return_value=d))
            s.enter_context(patch.object(a,"obj",side_effect=[ROUTES,ADDR]))
            s.enter_context(patch.object(a,"FORWARD",MagicMock(**{"read_text.return_value":"0\n"})))
            s.enter_context(patch.object(a,"exists",return_value=False))
            def runner(*args,**kw):
                if args[:3]==("nft","-c","-f"):raise a.Review("NAT_TEST_FAILURE")
                return MagicMock()
            calls=s.enter_context(patch.object(a,"run",side_effect=runner))
            with self.assertRaisesRegex(a.Review,"NAT_TEST_FAILURE"):a.start_network()
            commands=[x.args for x in calls.call_args_list]
            self.assertIn(("ip","link","del",a.HOST_IF),commands)
            self.assertIn(("ip","netns","del",a.NAME),commands)
            self.assertFalse(any(c[:3]==("nft","delete","table") for c in commands))
            self.assertFalse(any(c[:2]==("sysctl","-w") for c in commands))

    def test_auto_orchestrates_same_apply_without_second_shell(self):
        initial={"existing_routing_installation":False,"missing_tools":[],"host_routing_port_collisions":[]}
        after={**initial,"host_routing_port_collisions":["tcp/80","tcp/443"]}
        with ExitStack() as s:
            s.enter_context(patch.object(co.sys,"argv",["coexist81.py","--coexist-auto"]))
            s.enter_context(patch.object(co.os,"geteuid",return_value=0))
            s.enter_context(patch.object(co,"identity",return_value=(1,2)))
            s.enter_context(patch.object(co,"host_audit",side_effect=[initial,after]))
            s.enter_context(patch.object(co,"NETNS",MagicMock(**{"exists.side_effect":[False,True]})))
            s.enter_context(patch.object(co,"check_namespace"))
            s.enter_context(patch.object(co,"host_public",return_value=PUBLIC))
            prep=s.enter_context(patch.object(a,"prepare"))
            s.enter_context(patch.object(co,"run",side_effect=["active\n","enabled\n","",json.dumps([{"ifname":"lo"},{"ifname":"r81wan","linkinfo":{"info_kind":"veth"}}])]))
            s.enter_context(patch.object(co.sys.stdin,"isatty",return_value=True))
            s.enter_context(patch.object(co.sys.stderr,"isatty",return_value=True))
            s.enter_context(patch("builtins.input",return_value="ISOLATED TEST"))
            execvp=s.enter_context(patch.object(co.os,"execvp"))
            co.main()
            prep.assert_called_once_with(PUBLIC)
            self.assertIn("--apply",execvp.call_args.args[1])
            self.assertIn("--coexist-public",execvp.call_args.args[1])

    def test_old_installation_refused_before_auto_setup(self):
        with patch.object(co.sys,"argv",["coexist81.py","--coexist-auto"]),patch.object(co.os,"geteuid",return_value=0),patch.object(co,"identity",return_value=(1,2)),patch.object(co,"host_audit",return_value={"existing_routing_installation":True}),patch.object(a,"prepare") as prep:
            with self.assertRaisesRegex(co.Review,"EXISTING_ROUTING_INSTALLATION_REFUSED"):co.main()
            prep.assert_not_called()

    def test_probe_code_is_compilable_and_verifies_proxy_header(self):
        compile(a.PROBE_SERVER,"probe","exec")
        self.assertIn('assert peer[0]==gateway',a.PROBE_SERVER)
        self.assertIn('PROXY TCP4 ',a.PROBE_SERVER)
        self.assertIn('18644',a.PROBE_SERVER)
        subprocess.run(["bash","-n",str(HERE/"bootstrap.sh.in")],check=True)
        self.assertIn("--coexist-auto",(HERE/"bootstrap.sh.in").read_text())

if __name__=="__main__":unittest.main()
