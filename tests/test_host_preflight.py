import copy
import unittest
from host_preflight import host_settings, parse_listeners, os_values, PreflightError


class HostPreflightTest(unittest.TestCase):
    def setUp(self):
        self.data = dict(
            defaults=[{"dst": "default", "dev": "enp1s0", "gateway": "10.9.0.1",
                       "prefsrc": "10.9.0.9"}],
            addresses=[{"ifname": "enp1s0", "addr_info": [
                {"family": "inet", "scope": "global", "local": "10.9.0.9"}]}],
            dns_answers=["8.8.4.4"],
            routes=[{"dst": "default"}, {"dst": "10.9.0.0/24"}],
            listeners=[("tcp", 22)], os_release={"ID": "ubuntu", "VERSION_ID": "24.04"})

    def run_data(self, **changes):
        d = copy.deepcopy(self.data)
        d.update(changes)
        return host_settings(**d)

    def test_nat_is_unverified(self):
        result = self.run_data()
        self.assertEqual(result["endpoint_status"], "NAT_PUBLIC_IP_UNVERIFIED")
        self.assertEqual(result["wan"], "enp1s0")
        self.assertEqual(result["v7"]["pool"], "10.253.246.0/24")
        self.assertEqual(result["v6"]["pool"], "10.253.247.0/24")
        self.assertFalse(result["production_ready"])
        self.assertEqual(result["direct_panel_url"],"https://8.8.4.4:18644/login")
        self.assertIn(18644,result["required_ingress"]["tcp"])

    def test_matching_independent_observation(self):
        self.assertEqual(self.run_data(observed_public="8.8.4.4")["endpoint_status"],
                         "PUBLIC_IP_MATCH")

    def test_wrong_dns(self):
        with self.assertRaisesRegex(PreflightError, "POINTS_ELSEWHERE"):
            self.run_data(observed_public="8.8.8.8")

    def test_dns_multiple(self):
        with self.assertRaisesRegex(PreflightError, "SINGLE_IPV4"):
            self.run_data(dns_answers=["8.8.4.4", "8.8.8.8"])

    def test_dns_private(self):
        with self.assertRaisesRegex(PreflightError, "NOT_PUBLIC"):
            self.run_data(dns_answers=["10.9.0.9"])

    def test_existing_deployment(self):
        with self.assertRaisesRegex(PreflightError, "EXISTING_DEPLOYMENT"):
            self.run_data(occupied_paths=["/opt/example"])

    def test_pool_route_overlap(self):
        for dst in ("10.0.0.0/8", "10.253.246.2/32", "10.253.247.0/24"):
            with self.subTest(dst=dst), self.assertRaisesRegex(PreflightError, "POOL_COLLISION"):
                self.run_data(routes=[{"dst": dst}])

    def test_ambiguous_route(self):
        with self.assertRaisesRegex(PreflightError, "AMBIGUOUS_DEFAULT"):
            self.run_data(defaults=self.data["defaults"] * 2)

    def test_occupied_port(self):
        for proto, port in (("tcp", 443), ("tcp", 80), ("tcp", 18644), ("tcp", 18645), ("udp", 1701), ("udp", 51826)):
            with self.subTest(port=port), self.assertRaisesRegex(PreflightError, "PORT_IN_USE"):
                self.run_data(listeners=[(proto, port)])

    def test_unsupported_os(self):
        with self.assertRaisesRegex(PreflightError, "UNSUPPORTED_OS"):
            self.run_data(os_release={"ID": "debian", "VERSION_ID": "12"})

    def test_public_direct(self):
        addresses = [{"ifname": "enp1s0", "addr_info": [
            {"family":"inet", "scope":"global", "local":"8.8.4.4"}]}]
        defaults = [{"dst":"default", "dev":"enp1s0"}]
        self.assertEqual(self.run_data(defaults=defaults, addresses=addresses)["endpoint_status"],
                         "PUBLIC_IP_MATCH")

    def test_plan_uses_independently_observed_target_not_source_dns(self):
        for answers in ([], ["8.8.4.4"], ["8.8.4.4", "8.8.8.8"]):
            with self.subTest(answers=answers):
                result = self.run_data(dns_answers=answers, observed_public="9.9.9.9", plan_only=True)
                self.assertEqual(result["public_ipv4"], "9.9.9.9")
                self.assertEqual(result["endpoint_status"], "PLAN_DNS_DEFERRED")
                self.assertEqual(result["mode"], "READ_ONLY_RECOVERY_PLAN")
                self.assertFalse(result["production_ready"])

    def test_plan_direct_public_wan(self):
        addresses = [{"ifname": "enp1s0", "addr_info": [
            {"family":"inet", "scope":"global", "local":"9.9.9.9"}]}]
        defaults = [{"dst":"default", "dev":"enp1s0", "gateway":"9.9.9.1"}]
        result = self.run_data(defaults=defaults, addresses=addresses, dns_answers=[], plan_only=True)
        self.assertEqual(result["public_ipv4"], "9.9.9.9")
        self.assertFalse(result["production_ready"])

    def test_plan_nat_without_independent_evidence_rejected(self):
        with self.assertRaisesRegex(PreflightError, "PLAN_PUBLIC_IP_UNVERIFIED"):
            self.run_data(plan_only=True)
        for bad in ("10.9.0.9", "127.0.0.1", "224.0.0.1", "203.0.113.1"):
            with self.subTest(bad=bad), self.assertRaisesRegex(PreflightError, "PLAN_PUBLIC_IP_UNVERIFIED"):
                self.run_data(plan_only=True, observed_public=bad)

    def test_plan_retains_host_safety_checks(self):
        for changes, reason in (({"occupied_paths":["/opt/example"]}, "EXISTING_DEPLOYMENT"),
                                ({"routes":[{"dst":"10.253.246.0/24"}]}, "POOL_COLLISION"),
                                ({"listeners":[("udp",1701)]}, "PORT_IN_USE"),
                                ({"os_release":{"ID":"debian","VERSION_ID":"12"}}, "UNSUPPORTED_OS")):
            with self.subTest(reason=reason), self.assertRaisesRegex(PreflightError, reason):
                self.run_data(plan_only=True, observed_public="9.9.9.9", **changes)

    def test_ss_parser(self):
        self.assertEqual(parse_listeners("udp UNCONN 0 0 0.0.0.0:1701 0.0.0.0:*\ntcp LISTEN 0 128 [::]:443 [::]:*"),
                         [("udp", 1701), ("tcp", 443)])
        with self.assertRaisesRegex(PreflightError, "LISTENER_PARSE"):
            parse_listeners("unknown")

    def test_os_parser(self):
        self.assertEqual(os_values('NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"'),
                         {"ID":"ubuntu", "VERSION_ID":"24.04"})


if __name__ == "__main__":
    unittest.main()
