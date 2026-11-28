"""R81.21: shared host is not a clean host, only its dedicated network is."""
from contextlib import ExitStack
from pathlib import Path
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock
import coexist81 as co
import fresh_install as f
import panel_config as panel
import render_payload as r
import activate81 as a
import namespace_exec as guard

HERE=Path(__file__).resolve().parents[1]
AUDIT={"existing_routing_installation":False,"host_forwarding_enabled":True,
       "host_routing_port_collisions":["tcp/443","tcp/80","tcp/18645"],
       "host_ppp_interfaces":2,"namespace_present":True,"missing_tools":[],
       "host_changes":0,"production_ready":False}

class Coexist(unittest.TestCase):
    def scenario(self, audit, *, namespace=True, plan=True, pids="", links=None):
        with ExitStack() as s:
            s.enter_context(patch.object(co.sys,"argv",["coexist81.py","--coexist-plan" if plan else "--coexist-apply"]))
            s.enter_context(patch.object(co.os,"geteuid",return_value=0))
            s.enter_context(patch.object(co,"identity",return_value=(1,2)))
            s.enter_context(patch.object(co,"host_audit",return_value=audit))
            s.enter_context(patch.object(co,"NETNS",MagicMock(**{"exists.return_value":namespace})))
            s.enter_context(patch.object(co,"check_namespace"))
            s.enter_context(patch.object(co,"host_public",return_value="8.8.4.4"))
            links=links or [{"ifname":"lo"},{"ifname":"r81wan","linkinfo":{"info_kind":"veth"}}]
            s.enter_context(patch.object(co,"run",side_effect=["active\n","enabled\n",pids,json.dumps(links)]))
            e=s.enter_context(patch.object(co.os,"execvp"))
            if audit["existing_routing_installation"] or not namespace or audit["missing_tools"] or set(audit["host_routing_port_collisions"]) & {"udp/1701","udp/51826","tcp/18644"} or pids:
                with self.assertRaises(co.Review):co.main()
                e.assert_not_called()
            else:
                co.main()
                e.assert_called_once_with("ip",["ip","netns","exec","genius-r81","/usr/bin/python3","-B",
                    str(HERE/"target_install.py"),"--plan","--coexist-public","8.8.4.4"])

    def test_existing_other_services_allowed_but_own_routing_not(self):
        self.scenario(AUDIT)
        self.scenario({**AUDIT,"existing_routing_installation":True})
    def test_unprovisioned_namespace_read_only(self):
        self.scenario(AUDIT,namespace=False)
    def test_existing_vpn_port_conflict_refused(self):
        self.scenario({**AUDIT,"host_routing_port_collisions":["udp/1701"]})
        self.scenario({**AUDIT,"host_routing_port_collisions":["tcp/18644"]})
    def test_missing_deps_no_package_install(self):
        self.scenario({**AUDIT,"missing_tools":["nft"]})
    def test_namespace_not_reused(self):
        self.scenario(AUDIT,pids="123\n")
    def test_service_namespace_effective_configuration(self):
        good=MagicMock(return_value=(str(co.NETNS)+"\n").encode())
        co.verify_service_scope("genius-r41-gate@.service",good)
        self.assertIn("genius-r41-gate@r81-scope-check.service",good.call_args.args)
        with self.assertRaisesRegex(co.Review,"NOT_ATTESTED"):
            co.verify_service_scope("x.service",MagicMock(return_value=b""))
    def test_scope_references_persistent_namespace_and_private_resolver(self):
        s=co.unit_suffix()
        self.assertIn("NetworkNamespacePath=/run/netns/genius-r81",s)
        self.assertIn("Requires=genius-r81-netns.service",s)
        self.assertIn("After=genius-r81-netns.service",s)
        self.assertIn("BindReadOnlyPaths=/etc/netns/genius-r81/resolv.conf:/etc/resolv.conf",s)
        self.assertNotIn("PrivateNetwork=false",s)
    def test_host_namespace_cannot_be_used_for_rollback(self):
        with patch.object(co,"check_namespace",side_effect=co.Review("NOT_ISOLATED")),patch.object(f,"cmd") as cmd:
            with self.assertRaises(co.Review):f.rollback("0",coexist=True)
            cmd.assert_not_called()
    def test_rollback_never_unlinks_global_sysctl(self):
        with patch.object(co,"check_namespace"),patch.object(f,"cmd") as cmd,patch.object(f,"STARTED",[]),patch.object(f,"FORWARD") as forward,patch.object(f,"MARK") as mark:
            mark.exists.return_value=False
            f.rollback("0",coexist=True)
            forward.exists.assert_not_called()
            self.assertEqual(cmd.call_args_list[0].args,("sysctl","-w","net.ipv4.ip_forward=0"))
    def test_isolated_apply_does_not_run_apt(self):
        p={"coexist":True,"wan":"r81wan"}
        with ExitStack() as s:
            s.enter_context(patch.object(co,"check_namespace"))
            s.enter_context(patch.object(f,"validate_registry_at"))
            s.enter_context(patch("restore_state.plan"))
            s.enter_context(patch.object(f.Path,"read_text",return_value="0"))
            s.enter_context(patch.object(f,"mkdir"))
            s.enter_context(patch.object(f,"new"))
            apt=s.enter_context(patch.object(f,"apt"))
            s.enter_context(patch.object(f,"cmd",return_value=b'{"nftables":[{"metainfo":{}}]}'))
            copy=s.enter_context(patch.object(f,"copy_runtime",side_effect=f.Review("STOP_AT_COPY")))
            roll=s.enter_context(patch.object(f,"rollback"))
            with self.assertRaisesRegex(f.Review,"STOP_AT_COPY"):
                f.apply(p,Path("/nonexistent"),"owner","secret",restore_files={})
            apt.assert_not_called()
            copy.assert_called_once_with(Path("/nonexistent"),coexist=True)
            roll.assert_called_once_with("0",coexist=True)
    def test_scoped_tls_canary_and_cert_paths(self):
        p={"coexist":True,"public_ipv4":"8.8.4.4","wan_gateway":"10.123.0.1"}
        nonce="a"*64
        with ExitStack() as s:
            s.enter_context(patch.object(f,"mkdir"))
            s.enter_context(patch.object(f.Path,"mkdir"))
            create=s.enter_context(patch.object(f,"new"))
            repl=s.enter_context(patch.object(f,"replace_owned"))
            start=s.enter_context(patch.object(f,"start"))
            s.enter_context(patch.object(co,"verify_service_scope"))
            s.enter_context(patch.object(f.secrets,"token_hex",return_value=nonce))
            cmd=s.enter_context(patch.object(f,"cmd",side_effect=lambda *args,**kw:(b"password" if ":18644/login" in args[-1] else nonce.encode()) if args[0]=="curl" else b""))
            f.configure_tls("b"*64,p)
            self.assertIn("/r81-coexist-probe-"+nonce,repl.call_args_list[0].args[1])
            self.assertIn("listen 443 ssl proxy_protocol default_server",repl.call_args_list[0].args[1])
            self.assertIn("set_real_ip_from 10.123.0.1; real_ip_header proxy_protocol;",repl.call_args_list[0].args[1])
            self.assertNotIn(nonce,repl.call_args_list[-1].args[1])
            self.assertIn("listen 18644 ssl default_server",repl.call_args_list[-1].args[1])
            direct=next(c.args for c in cmd.call_args_list if c.args[0]=="curl" and ":18644/login" in c.args[-1])
            self.assertIn("--cacert",direct)
            self.assertNotIn("--insecure",direct)
            self.assertNotIn("-k",direct)
            self.assertNotIn("--connect-to",direct)
            self.assertEqual(direct[-1],"https://8.8.4.4:18644/login")
            self.assertTrue(all("/etc/letsencrypt/renewal-hooks" not in str(c.args[0]) for c in create.call_args_list))
            self.assertNotIn("certbot.timer",[c.args[-1] for c in cmd.call_args_list])
            self.assertIn(co.CERT_TIMER,[c.args[0] for c in start.call_args_list])
    def test_collector_same_host_exception_is_exact(self):
        # Compile only pure transport gate functions; no route or live calls.
        src=(HERE/"payload/opt/genius-r79-sources/feeds79.py").read_text()
        import ipaddress, socket
        block=src[src.index("def require("):src.index("class HTTPSPinned")]
        env={"ipaddress":ipaddress,"socket":socket,"PROTECTED_HOSTS":{ipaddress.ip_address("8.8.4.4")},"COEXIST":True}
        exec(block,env)
        for addr,ok in [("8.8.4.4",True),("8.8.8.8",True),("10.1.1.1",False),("127.0.0.1",False)]:
            fake=[(None,None,None,None,(addr,443))]
            with patch.object(socket,"getaddrinfo",return_value=fake):
                if ok:self.assertEqual(env["resolve"]("cdn.geniusapps.store",443,colocated=True),[addr])
                else:
                    with self.assertRaises(ValueError):env["resolve"]("cdn.geniusapps.store",443,colocated=True)
                with self.assertRaises(ValueError):env["resolve"]("other.example.com",443,colocated=True)
        with patch.object(socket,"getaddrinfo",return_value=[(None,None,None,None,("8.8.4.4",443))]):
            with self.assertRaises(ValueError):env["resolve"]("cdn.geniusapps.store",443)
            env["COEXIST"]=False
            with self.assertRaises(ValueError):env["resolve"]("cdn.geniusapps.store",443,colocated=True)
        self.assertIn("require(not colocated,'COLOCATED_COLLECTOR_REDIRECT')",src)
    def test_render_scope_is_explicit(self):
        settings=dict(wan="r81wan",public_ipv4="8.8.4.4",local_ipv4="10.123.0.2",
                      wan_gateway="10.123.0.1",collector_url="https://cdn.geniusapps.store/collector/history.json",owner="testadmin")
        for isolated,marker in [(False,"NO"),(True,"YES")]:
            with tempfile.TemporaryDirectory() as d:
                out=Path(d)/"root"
                r.render(HERE/"payload",out,{**settings,"coexist":isolated})
                self.assertIn('COEXIST="'+marker+'"=="YES"',(out/"opt/genius-r79-sources/feeds79.py").read_text())
                self.assertIn("8.8.4.4/32",(out/"opt/genius-r79-sources/base_feed.py").read_text())
    def test_root_mutation_start_and_stop_guard(self):
        for name in co.MUTATING_SERVICES-{f.PERIMETER}:
            text=(HERE/"payload/etc/systemd/system"/name).read_text()
            guarded=co.guard_execs(text)
            for line in guarded.splitlines():
                if line.startswith(("ExecStart=","ExecStop=","ExecStartPre=","ExecStopPost=","ExecReload=")):
                    self.assertTrue(line.split("=",1)[1].startswith("/usr/bin/python3 -B "+co.GUARD_EXEC+" "))
        with patch.object(guard.os,"geteuid",return_value=0),patch.object(guard.sys,"argv",["guard","/usr/sbin/nft","delete","table"]),patch.object(guard,"identity",side_effect=[(1,2),(1,2)]),patch.object(guard.os,"execv") as e:
            with self.assertRaisesRegex(RuntimeError,"NAMESPACE_REVIEW"):guard.main()
            e.assert_not_called()
        with patch.object(guard.os,"geteuid",return_value=0),patch.object(guard.sys,"argv",["guard","/usr/sbin/nft","delete","table"]),patch.object(guard,"identity",side_effect=[(1,2),(1,3),(1,2)]),patch.object(guard.os,"execv") as e:
            guard.main()
            e.assert_called_once_with("/usr/sbin/nft",["/usr/sbin/nft","delete","table"])
    def test_clean_bootstrap_stays_guarded(self):
        subprocess.run(["bash","-n",str(HERE/"bootstrap.sh.in")],check=True)
        text=(HERE/"bootstrap.sh.in").read_text()
        self.assertIn("EXISTING_DEPLOYMENT_REFUSED",text)
        self.assertIn("EXISTING_FORWARDING_REFUSED",text)
        self.assertIn('if [[ $execmode == --coexist-* ]]',text)

if __name__=="__main__":unittest.main()
