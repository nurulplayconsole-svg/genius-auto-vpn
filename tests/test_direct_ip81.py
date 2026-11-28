"""R81.23 direct-IP HTTPS: synthetic local TLS/auth, not a live migration."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes
import panel_config as panel
import render_payload as render
import fresh_install as f

HERE=Path(__file__).resolve().parents[1]
IP="8.8.4.4"
HOST=IP+":18644"
SETTINGS=dict(wan="r81wan",public_ipv4=IP,local_ipv4="10.253.248.2",
              wan_gateway="10.253.248.1",collector_url="https://collector.example.org/history.json",
              owner="testadmin",coexist=True)

class DirectIP(unittest.TestCase):
    def test_dual_listener_distinct_tls_and_exact_host(self):
        token="a"*64
        text=panel.nginx_text(token,True,proxy_gateway="10.253.248.1",direct_ip=IP)
        self.assertIn("listen 443 ssl proxy_protocol default_server;",text)
        self.assertIn("if ($http_host != bgp.geniusapps.store)",text)
        direct=text[text.index("listen 18644 ssl default_server;"):]
        self.assertIn("if ($http_host != "+HOST+")",direct)
        self.assertIn("proxy_set_header Host "+HOST+";",direct)
        self.assertIn("ssl_certificate "+panel.DIRECT_CERT+";",direct)
        self.assertIn("ssl_certificate_key "+panel.DIRECT_KEY+";",direct)
        self.assertIn("proxy_set_header X-Genius-Proxy "+token+";",direct)
        self.assertIn("limit_req zone=rate",direct)
        self.assertNotIn("proxy_protocol",direct)
        self.assertNotIn(panel.CERT,direct)
        self.assertNotIn("18644",panel.nginx_text())
        for bad in ("127.0.0.1","10.253.248.2","224.0.0.1","8.8.4.4;return 200","8.8.4.4:18644"):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                panel.nginx_text(token,True,direct_ip=bad)
        with self.assertRaises(ValueError):panel.nginx_text(direct_ip=IP)

    def test_actual_target_certificate_and_panel_login_over_tls(self):
        # No external IP is contacted. TLS identity is the synthetic public IP,
        # but the socket goes only to loopback in this disposable fixture.
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);stage=root/"stage"
            render.render(HERE/"payload",stage,SETTINGS)
            cert,key,fp=panel.direct_certificate(IP)
            c=x509.load_pem_x509_certificate(cert)
            self.assertEqual(fp,c.fingerprint(hashes.SHA256()).hex())
            self.assertEqual(str(c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress)[0]),IP)
            self.assertFalse(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
            (root/"ip.pem").write_bytes(cert)
            (root/"ip.key").write_bytes(key)
            result=subprocess.run([sys.executable,"-B","-c",LOGIN_PROBE,str(root)],cwd=stage/"opt/genius-auto-vpn-r5-admin",
                                  capture_output=True,text=True,timeout=25)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn("DUAL_ORIGIN_AUTH_AND_TLS_PASS",result.stdout)

    def test_setup_stops_if_pinned_public_login_is_wrong(self):
        p={"coexist":False,"public_ipv4":IP,"local_ipv4":"10.253.248.2"}
        with patch.object(f,"mkdir"),patch.object(f,"new"),patch.object(f,"start"),patch.object(f,"replace_owned"),patch.object(f,"cmd",return_value=b"not-the-login") as cmd:
            with self.assertRaisesRegex(f.Review,"DIRECT_IP_PINNED_LOGIN_UNVERIFIED"):
                f.configure_tls("b"*64,p)
            direct=next(c.args for c in cmd.call_args_list if c.args[0]=="curl")
            self.assertIn("--cacert",direct)
            self.assertIn("--connect-to",direct)
            self.assertIn("8.8.4.4:18644:10.253.248.2:18644",direct)
            self.assertNotIn("-k",direct)
            self.assertFalse(any(c.args[:3]==("systemctl","enable","--now") for c in cmd.call_args_list))

LOGIN_PROBE=r'''
import http.client, socket, ssl, sys, threading
from pathlib import Path
from urllib.parse import urlencode
from http.server import HTTPServer
from admin_panel import Store, handler
root=Path(sys.argv[1]);token="a"*64
domain="bgp.geniusapps.store";ip="8.8.4.4";direct=ip+":18644"
store=Store(str(root/"test.sqlite3"));store.init("fixture-password")
srv=HTTPServer(("127.0.0.1",0),handler(store,domain,token,direct))
port=srv.server_address[1]
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(str(root/"ip.pem"),str(root/"ip.key"))
srv.socket=tls.wrap_socket(srv.socket,server_side=True)
threading.Thread(target=srv.serve_forever,daemon=True).start()
verified=ssl.create_default_context(cafile=str(root/"ip.pem"))
def request(host,method="GET",origin=None,body=None,cookie=None,credential=token,duplicate=None):
    c=http.client.HTTPSConnection(ip,port,context=verified,timeout=4)
    c._create_connection=lambda *a,**kw: socket.create_connection(("127.0.0.1",port),timeout=4)
    try:
        c.putrequest(method,"/login",skip_host=True)
        c.putheader("Host",host)
        if duplicate=="Host":c.putheader("Host",host)
        if credential is not None:c.putheader("X-Genius-Proxy",credential)
        if duplicate=="X-Genius-Proxy":c.putheader("X-Genius-Proxy",credential)
        if origin is not None:c.putheader("Origin",origin)
        if duplicate=="Origin":c.putheader("Origin",origin)
        if cookie:c.putheader("Cookie",cookie)
        if body is not None:
            c.putheader("Content-Type","application/x-www-form-urlencoded")
            c.putheader("Content-Length",str(len(body)))
        c.endheaders(body)
        res=c.getresponse()
        return res.status,res.getheader("Set-Cookie",""),res.read()
    finally:c.close()
try:
    # Trust is explicit. No trust-bypass, no mismatched identity accepted.
    for ctx,name in ((ssl.create_default_context(),ip),(verified,"8.8.8.8")):
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=4) as sock:
                with ctx.wrap_socket(sock,server_hostname=name):pass
        except ssl.SSLCertVerificationError:pass
        else:raise AssertionError("untrusted or wrong IP certificate accepted")
    for host,other in ((domain,direct),(direct,domain)):
        status,cookie,page=request(host)
        assert status==200 and b"password" in page
        assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
        cookie=cookie.split(";")[0];nonce=cookie.split("=",1)[1]
        body=urlencode(dict(csrf=nonce,username="testadmin",password="fixture-password")).encode()
        assert request(host,"POST","https://"+other,body,cookie)[0]==403
        assert request(host,"POST","https://"+host,body,cookie,duplicate="Origin")[0]==403
        assert request(host,"POST","https://"+host,body,cookie,credential=None)[0]==403
        status,session,_=request(host,"POST","https://"+host,body,cookie)
        assert status==303 and session.startswith("__Host-genius="),(host,status)
    assert request("unknown.example")[0]==403
    assert request(ip)[0]==403
    assert request(direct,duplicate="Host")[0]==403
    assert request(direct,duplicate="X-Genius-Proxy")[0]==403
    print("DUAL_ORIGIN_AUTH_AND_TLS_PASS")
finally:
    srv.shutdown();srv.server_close()
'''
