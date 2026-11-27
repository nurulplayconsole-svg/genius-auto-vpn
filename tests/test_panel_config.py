import unittest
from panel_config import *


class PanelConfigTest(unittest.TestCase):
    def test_prompt(self):
        self.assertEqual(credentials(lambda _: "newadmin", lambda _: "not-a-real-password"),
                         ("newadmin", "not-a-real-password"))

    def test_invalid_username(self):
        for name in ("a", "foo; rm", "foo'\n", "../../foo"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "USERNAME"):
                credentials(lambda _: name, lambda _: "123456")

    def test_password_min(self):
        self.assertEqual(credentials(lambda _: "admin", lambda _: "123456"),
                         ("admin", "123456"))
        for pw in ("12345", "      ", "x"*129):
            with self.subTest(pw=pw), self.assertRaisesRegex(ValueError, "PASSWORD"):
                credentials(lambda _: "admin", lambda _: pw)

    def test_source_adapt(self):
        source = "OWNER='oldadmin'; PORT=18645; ITER=600000\n"
        self.assertIn("OWNER='newadmin'; PORT=18645;", adapt_admin_source(source,"newadmin"))
        for bad in ("OWNER=some_function()", source+source):
            with self.assertRaisesRegex(ValueError, "SOURCE_SHAPE"):
                adapt_admin_source(bad, "newadmin")

    def test_bootstrap_no_panel(self):
        t = nginx_text()
        self.assertIn("listen 80", t)
        self.assertIn("return 503", t)
        self.assertIn("acme-challenge", t)
        self.assertNotIn("proxy_pass", t)
        self.assertNotIn("listen 443", t)
        self.assertNotIn("ssl_certificate", t)

    def test_tls(self):
        token = new_proxy_token()
        t = nginx_text(token, True)
        self.assertIn("listen 443 ssl", t)
        self.assertIn("return 308 https://" + DOMAIN, t)
        self.assertIn("proxy_pass http://127.0.0.1:18645", t)
        self.assertIn("proxy_set_header X-Genius-Proxy " + token, t)
        self.assertIn("ssl_certificate " + CERT + "/fullchain.pem;", t)
        self.assertIn("if ($http_host != " + DOMAIN + ")", t)
        self.assertNotIn("18644", t)

    def test_token_injection_rejected(self):
        for token in (None, "", "0"*63, "0"*64+";"):
            with self.assertRaisesRegex(ValueError, "PROXY_CREDENTIAL"):
                nginx_text(token, True)

    def test_certbot(self):
        a = certbot_args()
        self.assertIn("--register-unsafely-without-email", a)
        self.assertIn("--non-interactive", a)
        self.assertNotIn("--dry-run", a)
        self.assertIn("--dry-run", certbot_args(True))

    def test_renewal_hook(self):
        hook = renewal_hook()
        self.assertIn(CERT, hook)
        self.assertIn("nginx -e stderr", hook)
        self.assertIn("systemctl reload " + UNIT, hook)
        self.assertNotIn("restart", hook)


if __name__ == "__main__":
    unittest.main()
