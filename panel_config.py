"""Portable R80-compatible panel configuration, for staging only.

Never write an active nginx configuration until the ACME challenge succeeds,
the issued certificate is validated, and nginx -t passes. The orchestrator
must perform those checks; the functions here only render text.
"""
import getpass
import ipaddress
import os
import re
import secrets
from host_preflight import DOMAIN

BACKEND_PORT = 18645
WEBROOT = "/var/lib/genius-r81-acme"
CERT = "/etc/letsencrypt/live/" + DOMAIN
UNIT = "genius-auto-vpn-r5-https.service"
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}\Z")


def credentials(prompt=input, secret_prompt=getpass.getpass):
    """Ask once for a new administrator. No additional owner password."""
    user = prompt("New panel admin username: ")
    if not isinstance(user, str) or NAME.fullmatch(user) is None:
        raise ValueError("INVALID_ADMIN_USERNAME")
    password = secret_prompt("New panel admin password (minimum 6 characters): ")
    if (not isinstance(password, str) or not 6 <= len(password) <= 128
            or len(password.encode()) > 512 or password.isspace()):
        raise ValueError("INVALID_ADMIN_PASSWORD")
    return user, password


def adapt_admin_source(source, username):
    """Render the existing application with its primary user selected at setup.

    Match only the audited R80 assignment, not arbitrary Python expressions.
    The caller must first attest the complete original source and validate the
    patched application with regression tests.
    """
    if not isinstance(username, str) or NAME.fullmatch(username) is None:
        raise ValueError("INVALID_ADMIN_USERNAME")
    m = list(re.finditer(r"(?m)^OWNER='[a-zA-Z0-9_.-]+'; PORT=18645;", source))
    if len(m) != 1:
        raise ValueError("ADMIN_SOURCE_SHAPE")
    updated = source[:m[0].start()] + "OWNER=" + repr(username) + "; PORT=18645;" + source[m[0].end():]
    updated = re.sub(r"(?m)^        print\('Owner username: [a-zA-Z0-9_.-]+\. Minimum 6 characters; 12\+ recommended\.'\)$",
                     "        print('Owner username: '+OWNER+'. Minimum 6 characters; 12+ recommended.')", updated)
    compile(updated, "admin_panel.py", "exec")
    return updated


def new_proxy_token():
    return secrets.token_hex(32)


def nginx_text(token=None, tls=False, *, cert_path=CERT, probe_token=None, proxy_gateway=None):
    if proxy_gateway is not None:
        gateway=ipaddress.IPv4Address(proxy_gateway)
        if not tls or gateway.is_global or gateway.is_loopback or gateway.is_link_local or gateway.is_multicast or gateway.is_unspecified:
            raise ValueError("INVALID_COEXIST_PROXY_GATEWAY")
    if probe_token is not None and (not tls or not re.fullmatch(r"[0-9a-f]{64}",probe_token)):
        raise ValueError("INVALID_COEXIST_PROBE")
    if tls and (not isinstance(token, str) or re.fullmatch(r"[0-9a-f]{64}", token) is None):
        raise ValueError("INVALID_PROXY_CREDENTIAL")
    # A bootstrap listener serves only ACME proof files; never credentials or
    # the application over plaintext HTTP. A separate HTTPS server is emitted
    # only after a trusted certificate has been obtained.
    other = "return 308 https://" + DOMAIN + "$request_uri;" if tls else "return 503;"
    result = """user www-data;
worker_processes 1;
pid /run/genius-auto-vpn-r5-nginx.pid;
error_log stderr warn;
events { worker_connections 128; }
http {
  access_log off;
  server_tokens off;
  client_body_temp_path /run/genius-auto-vpn-r5-nginx/client_body;
  proxy_temp_path /run/genius-auto-vpn-r5-nginx/proxy;
  fastcgi_temp_path /run/genius-auto-vpn-r5-nginx/fastcgi;
  uwsgi_temp_path /run/genius-auto-vpn-r5-nginx/uwsgi;
  scgi_temp_path /run/genius-auto-vpn-r5-nginx/scgi;
  client_max_body_size 4k;
  client_body_timeout 5s;
  client_header_timeout 5s;
  keepalive_timeout 10s;
  limit_conn_zone $binary_remote_addr zone=perip:1m;
  limit_req_zone $binary_remote_addr zone=rate:1m rate=3r/s;
  server {
    listen 80 default_server;
    server_name DOMAIN_VALUE;
    if ($host != DOMAIN_VALUE) { return 444; }
    location ^~ /.well-known/acme-challenge/ {
      root WEBROOT_VALUE;
      default_type text/plain;
      try_files $uri =404;
      limit_except GET { deny all; }
    }
    location / { OTHER_VALUE }
  }
"""
    if tls:
        result += """  server {
    listen 443 ssl PROXY_VALUE default_server;
    REALIP_VALUE
    server_name DOMAIN_VALUE;
    if ($http_host != DOMAIN_VALUE) { return 444; }
    ssl_certificate CERT_VALUE/fullchain.pem;
    ssl_certificate_key CERT_VALUE/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;
    limit_conn perip 5;
    limit_req zone=rate burst=15 nodelay;
    PROBE_VALUE
    location / {
      proxy_pass http://127.0.0.1:18645;
      proxy_set_header Host DOMAIN_VALUE;
      proxy_set_header X-Genius-Proxy TOKEN_VALUE;
      proxy_set_header X-Forwarded-For "";
      proxy_connect_timeout 3s;
      proxy_read_timeout 20s;
    }
  }
"""
    probe='location = /r81-coexist-probe-'+probe_token+' { default_type text/plain; return 200 "'+probe_token+'"; }' if probe_token else ""
    result=result.replace("PROXY_VALUE ", "proxy_protocol " if proxy_gateway else "").replace(
        "REALIP_VALUE",f"set_real_ip_from {gateway}; real_ip_header proxy_protocol;" if proxy_gateway else "")
    return (result.replace("PROBE_VALUE",probe).replace("DOMAIN_VALUE", DOMAIN).replace("WEBROOT_VALUE", WEBROOT)
            .replace("OTHER_VALUE", other).replace("CERT_VALUE", cert_path)
            .replace("TOKEN_VALUE", token or "") + "}\n")


def certbot_args(staging=False):
    args = ["/usr/bin/certbot", "certonly", "--webroot", "-w", WEBROOT,
            "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
            "--cert-name", DOMAIN, "-d", DOMAIN]
    if staging:
        # Staging exercises HTTP validation without storing an untrusted
        # certificate at the production lineage.
        args += ["--dry-run"]
    return args


def renewal_hook(*, cert_path=CERT):
    """Only reload this unit, after validating its own dedicated configuration."""
    return """#!/bin/sh
set -eu
[ "${RENEWED_LINEAGE:-}" = "CERT_VALUE" ] || exit 0
/usr/sbin/nginx -e stderr -p /etc/genius-auto-vpn-r5-admin/ -t -c /etc/genius-auto-vpn-r5-admin/nginx.conf
/usr/bin/systemctl reload UNIT_VALUE
""".replace("CERT_VALUE", cert_path).replace("UNIT_VALUE", UNIT)
