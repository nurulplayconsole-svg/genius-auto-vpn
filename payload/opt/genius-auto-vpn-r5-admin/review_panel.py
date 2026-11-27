#!/usr/bin/env python3
"""Isolated, loopback-only review panel. No router writes, traffic capture or ingestion."""
import argparse, base64, hmac, html, ipaddress, json, re, secrets, socket, subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs
PORT=18644
HOSTS={'127.0.0.1:18644','localhost:18644'}
SERVICES=('genius-vpn-web-v14','genius-vpn-panel-v13','genius-phone-broker','genius-phone-gateway')
APPS=('WhatsApp','WhatsApp Business','IMO','Messenger')
PAGES={'/':'Overview','/routers':'Routers','/vpn':'VPN','/intelligence':'Intelligence','/routing':'Routing','/health':'Health'}
def esc(s): return html.escape(str(s),quote=True)
def plan(name,address,version):
    if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,63}',name): raise ValueError('Invalid router name')
    addr=ipaddress.ip_address(address)
    if addr.version!=4 or not addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved: raise ValueError('Use a private management IPv4 address reachable through your existing authorized tunnel')
    if version not in ('6','7'): raise ValueError('Select verified RouterOS major version')
    return {'name':name,'management':str(addr),'version':version,'transport':'WireGuard (planned)' if version=='7' else 'SSTP/IPsec (compatibility review required)','steps':['Authenticate via existing private management path','Read identity, resources, routes, NAT, mangle and FastTrack','Check tunnel address and port conflicts','Prepare tagged disabled configuration and rollback','Verify handshake and reachability on one authorized test router','Activate only independently verified application policies'], 'writes':0,'routing_enabled':False}
def health():
    result={}
    for service in SERVICES:
        try:
            p=subprocess.run(['systemctl','is-active',service],capture_output=True,text=True,timeout=2)
            result[service]=p.stdout.strip() if p.stdout.strip() in ('active','inactive','failed','activating','deactivating') else 'unverified'
        except (OSError,subprocess.TimeoutExpired): result[service]='unverified'
    return result
def render(path,csrf,proposal=None,err=None):
    nav=''.join(f'<a class="{"active" if path==p else ""}" href="{p}">{n}</a>' for p,n in PAGES.items())
    tiles=lambda vals: '<div class="tiles">'+''.join(f'<article><small>{esc(k)}</small><strong>{esc(v)}</strong></article>' for k,v in vals)+'</div>'
    if path=='/': body=tiles([('Routing','Disabled'),('Mobile feed','Deferred'),('VPN','Not created'),('Routers','0 enrolled')])+ '<section><h2>Deployment gates</h2><p>R3 server acceptance: 27/27 (owner reported). R4 socket preflight: passed (owner reported). Actual app coverage unmeasured.</p><p>Start with Routers to review a proposed enrollment. No configuration is applied by this panel.</p></section>'
    elif path=='/routers':
        body='<section><h2>Router enrollment planner</h2><p>Dry-run only. No API credentials or network requests.</p><form method="post" action="/routers"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><label>Router name<input name="name" required maxlength="64"></label><label>Private management IPv4<input name="address" required maxlength="15"></label><label>RouterOS major version<select name="version"><option value="7">7</option><option value="6">6</option></select></label><button>Review enrollment plan</button></form>'
        if err: body+='<p class="warn">'+esc(err)+'</p>'
        if proposal: body+='<h3>Proposed plan — zero writes</h3><p>'+esc(proposal['name'])+' · '+esc(proposal['management'])+' · '+esc(proposal['transport'])+'</p><ol>'+''.join('<li>'+esc(s)+'</li>' for s in proposal['steps'])+'</ol>'
        body+='</section>'
    elif path=='/vpn': body=tiles([('Panel TCP','18644'),('New WG UDP','51826'),('Existing WG UDP','51824')])+ '<section><h2>Separate tunnel</h2><p>Not provisioned. No keys generated, no interface or firewall changes. RouterOS v6 transport requires separate compatibility acceptance.</p></section>'
    elif path=='/intelligence': body=tiles([(a,'Not measured') for a in APPS])+'<section><h2>Evidence sources</h2><p>nDPI 4.2 offline lab verified; real application detection pending. Mobile app reporting deferred. No live socket connection or data import enabled.</p></section>'
    elif path=='/routing': body='<section><h2>Application policy</h2><table><tr><th>Application</th><th>Target path</th><th>Actual status</th></tr>'+''.join('<tr><td>'+esc(a)+'</td><td>VPN (planned)</td><td>Disabled</td></tr>' for a in APPS)+'<tr><td>Other / unknown</td><td>Direct ISP</td><td>No changes</td></tr></table><p>Shared endpoint and DNS resolver exclusion required. Established connections must not switch ISP mid-flow.</p></section>'
    else: body='<section><h2>Existing services (read-only)</h2><table>'+''.join('<tr><td>'+esc(k)+'</td><td>'+esc(v)+'</td></tr>' for k,v in health().items())+'</table></section>'
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>GENIUS AUTO VPN</title><style>body{margin:0;background:#101827;color:#edf3fc;font:15px system-ui}header{padding:24px 5%;border-bottom:1px solid #344155}h1{margin:0;font-size:24px}p,small{color:#aebdd1}nav{display:flex;gap:8px;flex-wrap:wrap;padding:14px 5%;background:#172235}nav a{color:#c4d4e8;text-decoration:none;padding:10px 14px;border-radius:8px}.active{background:#294967;color:white}main{max-width:1100px;margin:auto;padding:24px}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:20px}article,section{background:#1a273a;border:1px solid #34465d;border-radius:12px;padding:20px}strong{display:block;font-size:24px;margin-top:8px}label{display:block;max-width:400px;margin:12px 0}input,select{display:block;box-sizing:border-box;width:100%;padding:10px;background:#0d1725;color:white;border:1px solid #52627a;border-radius:6px}button{background:#25846e;color:white;padding:12px;border:0;border-radius:6px}table{width:100%;border-collapse:collapse}td,th{padding:12px;text-align:left;border-bottom:1px solid #34465d}.warn{color:#f1c27d}li{margin:8px 0}</style><header><h1>GENIUS AUTO VPN</h1><p class="warn">R4 isolated review · no active routing · SSH access only</p></header><nav>'+nav+'</nav><main><h2>'+PAGES[path]+'</h2>'+body+'</main></html>').encode()
def handler(password):
    expected='Basic '+base64.b64encode(('admin:'+password).encode()).decode(); csrf=secrets.token_urlsafe(32)
    class H(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def reply(self,code,body=b'',kind='text/plain; charset=utf-8'):
            self.send_response(code)
            if code==401:self.send_header('WWW-Authenticate','Basic realm="GENIUS isolated review"')
            self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");self.end_headers();self.wfile.write(body)
        def authorized(self):
            if self.headers.get('Host') not in HOSTS:self.reply(403);return False
            if not hmac.compare_digest(self.headers.get('Authorization','').encode(),expected.encode()):self.reply(401);return False
            return True
        def do_GET(self):
            if not self.authorized():return
            if self.path not in PAGES:return self.reply(404)
            self.reply(200,render(self.path,csrf),'text/html; charset=utf-8')
        def do_POST(self):
            if not self.authorized():return
            if self.path!='/routers':return self.reply(404)
            if self.headers.get('Origin') not in ('http://127.0.0.1:18644','http://localhost:18644'):return self.reply(403)
            if self.headers.get_content_type()!='application/x-www-form-urlencoded':return self.reply(415)
            try:
                n=int(self.headers.get('Content-Length','0')); assert 0<n<=2048
                d=parse_qs(self.rfile.read(n).decode(),strict_parsing=True,max_num_fields=4)
                if set(d)!={'csrf','name','address','version'} or any(len(v)!=1 for v in d.values()) or not hmac.compare_digest(d['csrf'][0],csrf):return self.reply(403)
                result=plan(d['name'][0],d['address'][0],d['version'][0])
                self.reply(200,render('/routers',csrf,result),'text/html; charset=utf-8')
            except (ValueError,AssertionError,UnicodeError):self.reply(400,render('/routers',csrf,err='Invalid router plan input'),'text/html; charset=utf-8')
        def setup(self):
            self.request.settimeout(5);super().setup()
    return H
def main():
    p=argparse.ArgumentParser();p.add_argument('--password-file',required=True);a=p.parse_args();f=Path(a.password_file)
    if f.is_symlink() or not f.is_file() or f.stat().st_mode & 0o077:raise SystemExit('Private password file required')
    password=f.read_text().strip()
    if not re.fullmatch(r'[A-Za-z0-9_-]{32,128}',password):raise SystemExit('Random 32–128 character password required')
    with HTTPServer(('127.0.0.1',PORT),handler(password)) as server:server.serve_forever()
if __name__=='__main__':main()
