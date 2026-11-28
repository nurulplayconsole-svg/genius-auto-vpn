"""R81.18: planning never depends on production DNS or activates services."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import fresh_install as f
import host_preflight as h
import target_install as t

CONFIG = {"collector_url":"https://cdn.geniusapps.store/collector/history.json"}
PLAN = {"public_ipv4":"9.9.9.9", "local_ipv4":"10.9.0.9", "wan":"ens4",
        "wan_gateway":"10.9.0.1", "endpoint_status":"PLAN_DNS_DEFERRED",
        "production_ready":False}


class RecoveryPlan(unittest.TestCase):
    def test_host_probe_does_not_resolve_production_dns(self):
        outputs = [json.dumps([{"dst":"default", "dev":"ens4", "gateway":"10.9.0.1"}]),
                   json.dumps([{"ifname":"ens4", "addr_info":[{"family":"inet", "scope":"global", "local":"10.9.0.9"}]}]),
                   json.dumps([{"dst":"default"}]), ""]
        with patch.object(h, "cmd", side_effect=outputs), \
                patch.object(h.Path, "read_text", return_value='ID=ubuntu\nVERSION_ID="24.04"'), \
                patch.object(h.os.path,"lexists",return_value=False), \
                patch.object(socket,"getaddrinfo",side_effect=AssertionError("unexpected DNS")) as dns:
            result = h.probe(observed_public="9.9.9.9", plan_only=True)
        dns.assert_not_called()
        self.assertEqual(result["endpoint_status"], "PLAN_DNS_DEFERRED")

    def test_recovery_plan_only_validates_feed_url_without_dns(self):
        with patch.object(f.private,"metadata",return_value=b"9.9.9.9"), \
                patch.object(f.h,"probe",return_value=dict(PLAN)) as probe, \
                patch.object(socket,"getaddrinfo",side_effect=AssertionError("unexpected DNS")) as dns:
            result = f.probe(CONFIG,plan_only=True)
        probe.assert_called_once_with(observed_public="9.9.9.9",plan_only=True)
        dns.assert_not_called()
        self.assertEqual(result["collector_url"],CONFIG["collector_url"])

    def test_plan_still_rejects_invalid_feed_config(self):
        with patch.object(f.private,"metadata",return_value=b"9.9.9.9"), \
                patch.object(f.h,"probe",return_value=dict(PLAN)):
            with self.assertRaisesRegex(ValueError,"COLLECTOR_HTTPS_URL_REQUIRED"):
                f.probe({"collector_url":"http://example.com/"},plan_only=True)

    def test_apply_keeps_production_dns_guard(self):
        with patch.object(f.private,"metadata",return_value=b"9.9.9.9"), \
                patch.object(f.h,"probe",return_value=dict(PLAN)) as probe:
            with self.assertRaisesRegex(f.Review,"PUBLIC_IP_UNVERIFIED"):
                f.probe(CONFIG)
        probe.assert_called_once_with(observed_public="9.9.9.9",plan_only=False)

    def test_plan_main_never_installs_publishes_or_activates(self):
        counts = {"v7_managed":4,"v6_active":2}
        gh = MagicMock()
        files = {"test":"fixture"}
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            stack.enter_context(patch.object(t.sys,"argv",["target_install.py","--plan"]))
            stack.enter_context(patch.object(t.os,"geteuid",return_value=0))
            stack.enter_context(patch.object(t.sys.stdin,"isatty",return_value=True))
            stack.enter_context(patch.object(t.sys.stderr,"isatty",return_value=True))
            stack.enter_context(patch.object(t.render,"check_payload",return_value={}))
            stack.enter_context(patch.object(t.f,"check_clean"))
            session = stack.enter_context(patch.object(t.auth,"session"))
            session.return_value.__enter__.return_value = gh
            stack.enter_context(patch.object(t.auth,"recover",return_value=(CONFIG,files,counts,"timestamp",10,None,"commit")))
            stack.enter_context(patch.object(t.private,"validate",return_value=CONFIG))
            probe = stack.enter_context(patch.object(t.f,"probe",return_value=dict(PLAN)))
            tmp = stack.enter_context(patch.object(t.tempfile,"TemporaryDirectory"))
            tmp.return_value.__enter__.return_value = directory
            renderer = stack.enter_context(patch.object(t.render,"render"))
            validator = stack.enter_context(patch.object(t.f,"validate_registry_at",return_value="validator"))
            restore = stack.enter_context(patch.object(t.restore,"plan",return_value={"counts":counts,"entries":[]}))
            say = stack.enter_context(patch.object(t.f,"say"))
            apply = stack.enter_context(patch.object(t.f,"apply"))
            creds = stack.enter_context(patch.object(t.f.panel,"credentials"))
            publish = stack.enter_context(patch.object(t.backup,"provision"))
            activate = stack.enter_context(patch.object(t.activation,"prepare"))
            read = stack.enter_context(patch("builtins.input",side_effect=AssertionError("unexpected apply prompt")))
            t.main()
            probe.assert_called_once_with(CONFIG,plan_only=True)
            renderer.assert_called_once()
            validator.assert_called_once_with(Path(directory)/"root")
            restore.assert_called_once_with(files,"validator")
            for forbidden in (apply,creds,publish,activate,read,gh.head):
                forbidden.assert_not_called()
            say.assert_any_call("R81_TARGET_PLAN_PRODUCTION_READY=NO")
            say.assert_any_call("R81_TARGET_SERVICE_ACTIVATION=NO")
            say.assert_any_call("RESULT=R81_INDEPENDENT_TARGET_PLAN_PASS")
