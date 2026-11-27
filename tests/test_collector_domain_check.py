import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import collector_domain_check as c

class DomainCheck(unittest.TestCase):
    def test_native_result_normalized(self):
        base=SimpleNamespace(collector=lambda doc,now:({ "8.8.4.4/32","1.1.1.1/32" },
             {"ipv6_not_supported":2,"protected_excluded":1}))
        self.assertEqual(c.result({},base),(["1.1.1.1/32","8.8.4.4/32"],3))

    def test_tls_and_user(self):
        with patch.object(c.subprocess,"run",return_value=SimpleNamespace(stdout=b'{}')) as p:
            c.fetch(c.NEW)
            args=p.call_args.args[0]
            self.assertEqual(args[:5],["runuser","-u","nobody","--","curl"])
            self.assertNotIn("--connect-to",args)
            self.assertNotIn("-k",args)
            self.assertEqual(args[-1],c.NEW)
            c.fetch(c.OLD,True)
            self.assertIn("--connect-to",p.call_args.args[0])

    def test_baseline_failure(self):
        with patch.object(c,"FILES",{Path("/nonexistent/test-r81"): "bad"}):
            with self.assertRaisesRegex(ValueError,"BASELINE_CHANGED"):
                c.check_files()
