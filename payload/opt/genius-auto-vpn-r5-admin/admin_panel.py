#!/usr/bin/env python3
"""Authenticated review UI, behind a dedicated TLS reverse proxy; no router writes."""
from contextlib import contextmanager
import subprocess
import argparse, getpass, hashlib, hmac, html, ipaddress, os, re, secrets, sqlite3, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from pathlib import Path
import review_panel as review
import workflow
import r15_ui
import lifecycle_ui
import app_policy
import monitor_runtime
import r56_ui
import r56_control
import r73_ui
import r79_ui
import port_monitor_ui81
import manual_prefix_ui81
import json

OWNER='__R81_OWNER__'; PORT=18645; ITER=600_000; TTL=3600
NAME=re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}\Z')
PAGES={'/':'Dashboard','/vpn':'MikroTik VPN','/routers':'Add Router','/router-list':'Router List','/routing':'Application Routing','/intelligence':'IP Intelligence','/routing-history':'Routing History','/port-monitoring':'Port Monitoring','/monitor':'Live Monitoring','/health':'Health','/admins':'Administrators','/settings':'Settings'}
def esc(x): return html.escape(str(x),quote=True)
def password_ok(p): return isinstance(p,str) and 6<=len(p)<=128 and len(p.encode())<=512 and not p.isspace()
def digest(p,s): return hashlib.pbkdf2_hmac('sha256',p.encode(),s,ITER)
def tokenhash(t): return hashlib.sha256(t.encode()).hexdigest()
class Store:
    def __init__(self,path):
        self.path=path
        with self.db() as c:
            c.executescript('''CREATE TABLE IF NOT EXISTS admins(name TEXT PRIMARY KEY, salt BLOB NOT NULL, hash BLOB NOT NULL, owner INTEGER NOT NULL CHECK(owner IN(0,1)));
            CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, name TEXT NOT NULL REFERENCES admins(name) ON DELETE CASCADE, csrf TEXT NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS audit(ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL);''')
    @contextmanager
    def db(self):
        c=sqlite3.connect(self.path)
        try:
            c.execute('PRAGMA foreign_keys=ON')
            with c: yield c
        finally: c.close()
    def init(self,p):
        if not password_ok(p): raise ValueError('Password must be 6–128 characters')
        s=secrets.token_bytes(16)
        with self.db() as c:
            if c.execute('SELECT 1 FROM admins LIMIT 1').fetchone(): raise ValueError('Already initialized')
            c.execute('INSERT INTO admins VALUES(?,?,?,1)',(OWNER,s,digest(p,s)))
    def verify(self,name,p):
        with self.db() as c: row=c.execute('SELECT salt,hash FROM admins WHERE name=?',(name,)).fetchone()
        salt,expected=row if row else (b'\0'*16,b'\0'*32)
        actual=digest(p,salt)
        return row is not None and hmac.compare_digest(actual,expected)
    def session(self,name):
        t=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(32);now=int(time.time())
        with self.db() as c:
            c.execute('DELETE FROM sessions WHERE expires<=?',(now,));c.execute('INSERT INTO sessions VALUES(?,?,?,?)',(tokenhash(t),name,csrf,now+TTL))
        return t
    def lookup(self,t):
        if not re.fullmatch(r'[A-Za-z0-9_-]{43}',t): return None
        with self.db() as c: return c.execute('SELECT s.name,s.csrf,a.owner FROM sessions s JOIN admins a ON a.name=s.name WHERE s.token=? AND s.expires>?',(tokenhash(t),int(time.time()))).fetchone()
    def record_action(self,actor,action,target):
        try:
            with self.db() as c:c.execute("INSERT INTO audit VALUES(?,?,?,?)",(int(time.time()),actor,action,target))
        except sqlite3.Error:pass
    def logout(self,t):
        with self.db() as c:c.execute('DELETE FROM sessions WHERE token=?',(tokenhash(t),))
    def admins(self):
        with self.db() as c:return c.execute('SELECT name,owner FROM admins ORDER BY owner DESC,name').fetchall()
    def mutate(self,actor,action,target,new='',password=''):
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if not c.execute('SELECT 1 FROM admins WHERE name=?',(actor,)).fetchone():raise PermissionError('Administrator required')
            if not NAME.fullmatch(target):raise ValueError('Invalid username (3–32 characters)')
            if action=='add':
                if not password_ok(password):raise ValueError('Password must be 6–128 characters')
                s=secrets.token_bytes(16);c.execute('INSERT INTO admins VALUES(?,?,?,0)',(target,s,digest(password,s)))
            elif action=='edit':
                row=c.execute('SELECT owner FROM admins WHERE name=?',(target,)).fetchone()
                if row is None:raise ValueError('Unknown account')
                if row[0] and actor!=target:raise PermissionError('Protected account credentials')
                new=new or target
                if not NAME.fullmatch(new) or (row[0] and new!=target):raise ValueError('Primary username is protected')
                if not password and new==target:raise ValueError('No change requested')
                if password and not password_ok(password):raise ValueError('Password must be 6–128 characters')
                c.execute('DELETE FROM sessions WHERE name=?',(target,))
                if password:
                    s=secrets.token_bytes(16);c.execute('UPDATE admins SET name=?,salt=?,hash=? WHERE name=?',(new,s,digest(password,s),target))
                else:c.execute('UPDATE admins SET name=? WHERE name=?',(new,target))
            elif action=='delete':
                if target==OWNER or target==actor:raise ValueError('Protected or current account cannot be deleted')
                if c.execute('DELETE FROM admins WHERE name=? AND owner=0',(target,)).rowcount!=1:raise ValueError('Unknown account')
            else:raise ValueError('Invalid action')
            c.execute('INSERT INTO audit VALUES(?,?,?,?)',(int(time.time()),actor,action,target))

UI_CSS = '''
*{box-sizing:border-box}body{margin:0;background:#f5f7fb;color:#172033;font:14px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:#2563eb}h1,h2,h3,p{margin:0 0 12px}h1{font-size:17px;line-height:1.25}h2{font-size:27px;letter-spacing:-.6px}h3{font-size:16px}p{color:#526178}small{color:#526178}svg{width:19px;height:19px;flex:none;stroke:currentColor;fill:none;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}.shell{min-height:100vh}.sidebar{position:fixed;inset:0 auto 0 0;width:244px;background:white;border-right:1px solid #e1e7ef;display:flex;flex-direction:column;padding:24px 16px 16px;overflow:auto}.brand{display:flex;gap:12px;align-items:center;padding:0 5px 24px}.brand-mark{width:40px;height:40px;display:grid;place-items:center;background:#2563eb;color:white;border-radius:12px;flex:none}.brand-mark svg{width:25px;height:25px}.brand h1{margin:0}.brand small{font-size:11px}.nav-label{font-size:10px;font-weight:700;letter-spacing:1.5px;color:#64748b;padding:10px 12px 6px}.menu{display:flex;flex-direction:column;gap:4px}.menu a{display:flex;align-items:center;gap:11px;min-height:42px;padding:10px 12px;border-radius:8px;text-decoration:none;color:#475569;font-weight:500}.menu a:hover{background:#f1f5f9;color:#1d4ed8}.menu a[aria-current=page]{background:#eaf1ff;color:#1d4ed8;font-weight:700}.sidebar-bottom{margin-top:auto;padding-top:20px}.sidebar-bottom form{margin:0}.sidebar-bottom button{width:100%;background:#f1f5f9;color:#334155;text-align:left}.workspace{margin-left:244px;min-width:0}.topbar{height:68px;background:#fff;border-bottom:1px solid #e1e7ef;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:0 30px}.crumb{color:#64748b;font-size:13px}.account{display:flex;gap:10px;align-items:center;font-weight:600}.avatar{width:34px;height:34px;background:#eaf1ff;color:#1d4ed8;display:grid;place-items:center;border-radius:50%;text-transform:uppercase}.account small{display:block;font-weight:400;font-size:11px}.content{padding:28px 30px;max-width:1450px;margin:auto}.page-head{margin-bottom:20px}.page-head h2{margin-bottom:5px}.mode{display:inline-flex;align-items:center;gap:7px;color:#475569;font-size:12px}.mode:before{content:"";width:7px;height:7px;background:#94a3b8;border-radius:50%}section,article{background:#fff;border:1px solid #dfe6ef;border-radius:12px;padding:20px;margin:14px 0;box-shadow:0 2px 5px #17203305}input,select{padding:11px 12px;background:#fff;color:#172033;border:1px solid #cbd5e1;border-radius:7px;max-width:100%;font:inherit}input:focus,select:focus{outline:2px solid #93c5fd;outline-offset:1px}label{display:block;margin:12px 0;font-weight:500}button{padding:10px 16px;background:#2563eb;color:white;border:0;border-radius:7px;font:inherit;font-weight:600;cursor:pointer}button:hover{filter:brightness(.94)}button:focus-visible,a:focus-visible{outline:2px solid #2563eb;outline-offset:3px}table{width:100%;border-collapse:collapse}td,th{padding:12px;border-bottom:1px solid #e2e8f0;text-align:left}th{background:#f8fafc;color:#475569;font-size:12px}td{overflow-wrap:anywhere}.warn{color:#9a3412}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:14px}.tiles article{margin:0}strong{display:block;font-size:20px}fieldset{border:0;padding:0;min-width:0}button:disabled,fieldset:disabled button{opacity:.55;cursor:not-allowed}.tablewrap{overflow:auto}label input:not([type=checkbox]),label select{display:block;width:100%;max-width:420px;margin-top:6px}.login-shell{min-height:100vh;display:grid;place-items:center;padding:22px}.login-card{width:100%;max-width:430px}.login-card .brand{justify-content:center;padding-bottom:16px}.login-card h2{text-align:center;font-size:24px}.login-card section{padding:26px}.login-card input{max-width:none!important}.login-card button{width:100%;margin-top:8px}.login-card>p{text-align:center;font-size:12px}.mobile-menu{display:none}@media(max-width:760px){.sidebar{position:static;width:100%;padding:14px;border-right:0;border-bottom:1px solid #e1e7ef}.sidebar .brand{padding-bottom:12px}.menu{gap:2px}.menu a{min-height:36px;padding:7px 10px}.sidebar-bottom{padding-top:12px}.workspace{margin-left:0}.topbar{height:58px;padding:0 16px}.content{padding:20px 14px}.page-head h2{font-size:24px}section,article{padding:15px}.account small{display:none}.tiles{grid-template-columns:repeat(auto-fit,minmax(135px,1fr))}}
'''
ICONS={
 '/':'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
 '/vpn':'<path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z"/><path d="m9 12 2 2 4-4"/>',
 '/routers':'<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 13V5m10 8V5m-8 12h.01M15 17h.01"/>',
 '/router-list':'<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
 '/routing':'<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4H6v4m6-4h6v4"/>',
 '/intelligence':'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 4 16 4 16 0V5M4 12c0 4 16 4 16 0"/>',
 '/routing-history':'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
 '/port-monitoring':'<rect x="3" y="4" width="18" height="16" rx="3"/><path d="M7 8h10M7 12h4m3 0h3M7 16h10"/>',
 '/monitor':'<path d="M3 12h4l3-8 4 16 3-8h4"/>',
 '/health':'<path d="M12 21 4 13C-1 7 7 1 12 7c5-6 13 0 8 6z"/>',
 '/admins':'<circle cx="9" cy="7" r="3"/><path d="M3 20v-3a6 6 0 0 1 12 0v3m3-16a3 3 0 0 1 0 6m0 3a5 5 0 0 1 3 5v2"/>',
 '/settings':'<circle cx="12" cy="12" r="3"/><path d="M12 3v3m0 12v3M3 12h3m12 0h3M5.6 5.6l2 2m8.8 8.8 2 2M5.6 18.4l2-2m8.8-8.8 2-2"/>'}
def icon(path):
    return '<svg viewBox="0 0 24 24" aria-hidden="true">'+ICONS[path]+'</svg>'
def layout(title,body,session=None,refresh=False):
    brand='<div class="brand"><span class="brand-mark">'+icon('/vpn')+'</span><div><h1>GENIUS AUTO VPN</h1><small>Router management</small></div></div>'
    start='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+('<meta http-equiv="refresh" content="10">' if refresh else '')+'<title>GENIUS AUTO VPN · '+esc(title)+'</title><style>'+UI_CSS+r73_ui.CSS+'</style></head><body>'
    if not session:
        return (start+'<main class="login-shell"><div class="login-card">'+brand+'<h2>'+esc(title)+'</h2>'+body+'<p>Secure administrator access</p></div></main></body></html>').encode()
    name,csrf,owner=session
    current={'Admins':'/admins','Routers':'/routers'}.get(title,next((p for p,l in PAGES.items() if l==title),''))
    label=PAGES.get(current,title)
    nav=''
    for heading,paths in [('WORKSPACE',('/', '/vpn','/routers','/router-list')),('NETWORK',('/routing','/intelligence','/routing-history','/port-monitoring','/monitor','/health')),('SYSTEM',('/admins','/settings'))]:
        nav+='<div class="nav-label">'+heading+'</div>'
        for p in paths:
            active=' aria-current="page"' if p==current else ''
            nav+=f'<a href="{p}"{active}>{icon(p)}<span>{esc(PAGES[p])}</span></a>'
    logout=f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(csrf)}"><button>Sign out · {esc(name)}</button></form>'
    role='Administrator'
    return (start+'<div class="shell"><aside class="sidebar">'+brand+'<nav class="menu" aria-label="Main navigation">'+nav+'</nav><div class="sidebar-bottom">'+logout+'</div></aside><div class="workspace"><header class="topbar"><span class="crumb">Workspace / '+esc(label)+'</span><div class="account"><span class="avatar">'+esc(name[:1])+'</span><span>'+esc(name)+'<small>'+role+'</small></span></div></header><main class="content"><div class="page-head"><h2>'+esc(label)+'</h2><span class="mode">'+'Automatic routing · v6 &amp; v7'+'</span></div>'+body+'</main></div></div><script src="/assets/r73.js" defer></script></body></html>').encode()
def login_page(csrf):
    return layout('Sign in',f'<section><form method="post" action="/login"><input type="hidden" name="csrf" value="{esc(csrf)}"><label>Username <input name="username" required autocomplete="username" maxlength="32"></label><label>Password <input type="password" name="password" required autocomplete="current-password" maxlength="128"></label><button>Sign in</button></form></section>')
def admins_page(store,s,error=''):
    hidden=f'<input type="hidden" name="csrf" value="{esc(s[1])}">'
    b='<p>Manage administrator accounts. The primary account cannot be renamed, removed, or reset by another account. Changing credentials signs that account out.</p>'
    if error:b+='<p class="warn">'+esc(error)+'</p>'
    b+=f'<section><h3>Add administrator</h3><form method="post" action="/admins">{hidden}<input type="hidden" name="action" value="add"><label>Username <input name="target" required minlength="3" maxlength="32"></label><label>Password <input type="password" name="password" required minlength="6" maxlength="128" autocomplete="new-password"></label><button>Add administrator</button></form></section><section><h3>Accounts</h3>'
    for name,protected in store.admins():
        n=esc(name);b+=f'<details><summary>{n} · {"Primary account" if protected else "Administrator"}</summary>'
        if not protected or name==s[0]:
            b+=f'<form method="post" action="/admins">{hidden}<input type="hidden" name="action" value="edit"><input type="hidden" name="target" value="{n}">'
            if not protected:b+=f'<label>Username <input name="new" value="{n}" required maxlength="32"></label>'
            b+='<label>New password (leave blank to keep) <input type="password" name="password" minlength="6" maxlength="128" autocomplete="new-password"></label><button>Save changes</button></form>'
        if not protected and name!=s[0]:b+=f'<form method="post" action="/admins">{hidden}<input type="hidden" name="action" value="delete"><input type="hidden" name="target" value="{n}"><label><input type="checkbox" name="confirm" value="yes" required> Confirm permanent deletion</label><button class="danger">Delete admin</button></form>'
        b+='</details>'
    return layout('Administrators',b+'</section>',s)

def handler(store,host,proxy_token,direct_host=None):
    # Accept only the configured domain and independently verified target IP.
    # The request's own exact host determines the allowed POST origin.
    hosts={host}
    if direct_host is not None:
        address=ipaddress.IPv4Address(direct_host.removesuffix(':18644'))
        if not address.is_global or address.is_multicast or direct_host!=str(address)+':18644':
            raise ValueError('INVALID_DIRECT_PANEL_HOST')
        hosts.add(direct_host)
    # Single serialized worker, bounded authentication rate for all clients.
    attempts=[]; privileged_attempts=[]; nonce_key=secrets.token_bytes(32)
    def nonce():
        t=str(int(time.time()));r=secrets.token_urlsafe(18);v=t+'.'+r;return v+'.'+hmac.new(nonce_key,v.encode(),'sha256').hexdigest()
    def nonce_ok(v):
        try:
            t,r,m=v.split('.');age=int(time.time())-int(t);return 0<=age<=300 and hmac.compare_digest(m.encode(),hmac.new(nonce_key,(t+'.'+r).encode(),'sha256').hexdigest().encode())
        except (ValueError,TypeError):return False
    class H(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def setup(self):self.request.settimeout(5);super().setup()
        def send(self,code,body=b'',cookie=None,location=None,content_type='text/html; charset=utf-8'):
            self.send_response(code);self.send_header('Content-Type',content_type);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Accel-Buffering','no');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','same-origin');self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            if cookie:self.send_header('Set-Cookie',cookie)
            if location:self.send_header('Location',location)
            self.end_headers();self.wfile.write(body)
        def allowed(self):
            requested=self.headers.get_all('Host',[])
            credentials=self.headers.get_all('X-Genius-Proxy',[])
            if len(requested)!=1 or requested[0] not in hosts or len(credentials)!=1 or not hmac.compare_digest(credentials[0].encode(),proxy_token.encode()):self.send(403);return False
            return True
        def cookie(self,key):
            from http.cookies import SimpleCookie,CookieError
            try:
                c=SimpleCookie(self.headers.get('Cookie',''));return c[key].value if key in c else ''
            except CookieError:return ''
        def session(self):return store.lookup(self.cookie('__Host-genius'))
        def do_GET(self):
            if not self.allowed():return
            if self.path=='/login':
                n=nonce();return self.send(200,login_page(n),cookie='__Host-genius-login='+n+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300')
            s=self.session()
            if not s:return self.send(303,location='/login')
            if self.path=='/api/ports-speed':
                return self.send(200,json.dumps(port_monitor_ui81.speed_snapshot(port_monitor_ui81.load()),separators=(',',':')).encode(),content_type='application/json; charset=utf-8')
            if self.path=='/assets/port_speed81.js':
                return self.send(200,Path(port_monitor_ui81.__file__).with_name('port_speed81.js').read_bytes(),content_type='application/javascript; charset=utf-8')
            if self.path=='/api/ports':
                return self.send(200,port_monitor_ui81.page(port_monitor_ui81.load()).encode())
            if self.path=='/port-monitoring':
                b=port_monitor_ui81.form(s)+r73_ui.live_note()+'<div id="live-policy" data-endpoint="/api/ports">'+port_monitor_ui81.page(port_monitor_ui81.load())+'</div>'
                return self.send(200,layout(PAGES[self.path],b+'<script src="/assets/port_speed81.js" defer></script>',s))
            if self.path=='/api/live':
                return self.send(200,json.dumps(r73_ui.load(),separators=(',',':')).encode(),content_type='application/json; charset=utf-8')
            if self.path=='/assets/r73.js':
                return self.send(200,r73_ui.ASSET.read_bytes(),content_type='application/javascript; charset=utf-8')
            if self.path=='/admins':return self.send(200,admins_page(store,s))
            if self.path in ('/','/monitor','/vpn-status'):
                return self.send(200,layout(PAGES.get(self.path,'MikroTik VPN'),r73_ui.dashboard(r73_ui.load(),self.path!='/'),s))
            if self.path=='/health':return self.send(200,layout('Health',r73_ui.health(r73_ui.load()),s))
            if self.path=='/settings':return self.send(200,layout('Settings',r73_ui.settings(),s))
            if self.path.startswith('/routing?manual_page='):
                try:page=manual_prefix_ui81.page_number(self.path[len('/routing?manual_page='):])
                except ValueError:return self.send(400)
                b=manual_prefix_ui81.controls(s,page=page)+r73_ui.live_note()+'<div id="live-policy" data-endpoint="/api/policy/routing">'+r56_ui.source_page(r56_ui.load_report())+manual_prefix_ui81.status()+'</div>'+r79_ui.controls(s)
                return self.send(200,layout(PAGES['/routing'],b,s))
            policy_views={'/routing':r56_ui.source_page,'/intelligence':r56_ui.prefix_page,'/routing-history':r56_ui.history_page}
            if self.path=='/api/policy/routing':
                return self.send(200,(r56_ui.source_page(r56_ui.load_report())+manual_prefix_ui81.status()).encode())
            if self.path.startswith('/api/policy') and self.path[11:] in policy_views:
                return self.send(200,policy_views[self.path[11:]](r56_ui.load_report()).encode())
            if self.path in policy_views:
                b=r73_ui.live_note()+'<div id="live-policy" data-endpoint="/api/policy'+self.path+'">'+policy_views[self.path](r56_ui.load_report())+'</div>'
                if self.path=='/routing':b=manual_prefix_ui81.controls(s)+b.removesuffix('</div>')+manual_prefix_ui81.status()+'</div>'+r79_ui.controls(s)
                return self.send(200,layout(PAGES[self.path],b,s))
            if self.path in ('/vpn','/routers','/router-list'):
                b=r15_ui.render(self.path,store,s) if r15_ui.enabled() else '<section>Enrollment service unavailable.</section>'
                return self.send(200,layout(PAGES[self.path],b,s))
            return self.send(404)
        def do_POST(self):
            if not self.allowed():return
            if self.headers.get_all('Origin',[])!=['https://'+self.headers['Host']]:return self.send(403)
            if self.headers.get_content_type()!='application/x-www-form-urlencoded' or self.headers.get('Transfer-Encoding'):return self.send(415)
            try:
                n=int(self.headers.get('Content-Length','0'));assert 0<n<=4096
                raw=parse_qs(self.rfile.read(n).decode(),keep_blank_values=True,strict_parsing=True,max_num_fields=10);assert all(len(v)==1 for v in raw.values());d={k:v[0] for k,v in raw.items()}
            except (ValueError,UnicodeError,AssertionError):return self.send(400)
            if self.path=='/login':
                if set(d)!={'csrf','username','password'} or not nonce_ok(d['csrf']) or not hmac.compare_digest(d['csrf'].encode(),self.cookie('__Host-genius-login').encode()):return self.send(403)
                now=time.monotonic();attempts[:]=[x for x in attempts if now-x<300]
                if len(attempts)>=10:return self.send(429,b'Try again later')
                attempts.append(now)
                if not NAME.fullmatch(d['username']) or not password_ok(d['password']) or not store.verify(d['username'],d['password']):return self.send(401,b'Invalid credentials')
                t=store.session(d['username']);return self.send(303,cookie='__Host-genius='+t+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600',location='/')
            s=self.session()
            if not s or not hmac.compare_digest(d.get('csrf','').encode(),s[1].encode()):return self.send(403)
            if self.path=='/port-add':
                if not s[2]:return self.send(403)
                if set(d)!={'csrf','ports','confirm'} or d['confirm']!='yes':return self.send(400)
                try:
                    added,skipped=port_monitor_ui81.append(d['ports'])
                    notice=('Added '+', '.join(map(str,added))+'; automatic routing sync pending.' if added else 'No new ports. All submitted ports already exist.')
                    if added and skipped:notice+=' Existing ports skipped: '+', '.join(map(str,skipped))+'.'
                    code=200
                except (OSError,ValueError,KeyError):
                    notice='No change: invalid/protected ports, capacity reached, or configuration requires review.';code=400
                b=port_monitor_ui81.form(s,notice)+r73_ui.live_note()+'<div id="live-policy" data-endpoint="/api/ports">'+port_monitor_ui81.page(port_monitor_ui81.load())+'</div>'
                return self.send(code,layout(PAGES['/port-monitoring'],b+'<script src="/assets/port_speed81.js" defer></script>',s))
            if self.path=='/logout' and set(d)=={'csrf'}:
                store.logout(self.cookie('__Host-genius'));return self.send(303,cookie='__Host-genius=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0',location='/login')
            if self.path=='/admins':
                a=d.get('action');expected={'add':{'csrf','action','target','password'},'edit':{'csrf','action','target','password','new'},'delete':{'csrf','action','target','confirm'}}
                if a not in expected or not set(d)<=expected[a] or not {'csrf','action','target'}<=set(d) or (a=='delete' and d.get('confirm')!='yes'):return self.send(400)
                try:store.mutate(s[0],a,d['target'],d.get('new',''),d.get('password',''))
                except (ValueError,sqlite3.IntegrityError,PermissionError) as e:return self.send(400,admins_page(store,s,'Account change rejected. Check username, password or duplicate account.'))
                return self.send(303,location='/admins')
            if self.path=='/manual-prefix':
                if not s[2]:return self.send(403)
                page=1
                try:page=manual_prefix_ui81.page_number(d.get('page','1'));notice=manual_prefix_ui81.change(s,d);code=200
                except (OSError,ValueError,TypeError,KeyError):
                    notice='No change: invalid/protected IP, capacity exceeded, stale feed report or configuration requires review.';code=400
                b=manual_prefix_ui81.controls(s,notice,page=page)+r73_ui.live_note()+'<div id="live-policy" data-endpoint="/api/policy/routing">'+r56_ui.source_page(r56_ui.load_report())+manual_prefix_ui81.status()+'</div>'+r79_ui.controls(s)
                return self.send(code,layout(PAGES['/routing'],b,s))
            if self.path=='/api-source':
                now=time.monotonic();privileged_attempts[:]=[x for x in privileged_attempts if now-x<300]
                if len(privileged_attempts)>=60:return self.send(429,b'Try again later')
                privileged_attempts.append(now)
                try:r79_ui.change(store,s,d)
                except (ValueError,PermissionError,OSError,sqlite3.Error,KeyError,TypeError):return self.send(400,layout('Application Routing','<section><p class="warn">Source change rejected. Check URL, name, JSON path, duplicates or refresh the page.</p><p><a href="/routing">Back to routing</a></p></section>',s))
                return self.send(303,location='/routing')
            if self.path=='/app-policy':return self.send(410,b'Manual application policy has been superseded by the API union.')
            if r15_ui.enabled() and self.path=='/routing-control':
                if set(d)!={'csrf','binding','action','confirm'}:return self.send(400)
                now=time.monotonic();privileged_attempts[:]=[x for x in privileged_attempts if now-x<300]
                if len(privileged_attempts)>=60:return self.send(429,b'Try again later')
                privileged_attempts.append(now)
                try:r56_control.change(store,s,d)
                except (ValueError,PermissionError,OSError,sqlite3.Error,KeyError):return self.send(400,b'Routing control rejected or busy; retry after current cycle')
                return self.send(303,location='/router-list')
            if r15_ui.enabled() and self.path=='/v6-routing-control':
                if set(d)!={'csrf','name','action','confirm'} or d['confirm']!='yes' or d['action']!='cancel-vpn':return self.send(400)
                now=time.monotonic();privileged_attempts[:]=[x for x in privileged_attempts if now-x<300]
                if len(privileged_attempts)>=60:return self.send(429,b'Try again later')
                privileged_attempts.append(now)
                try:
                    r15_ui.r61_ui.control(d['name'],d['action'])
                    store.record_action(s[0],'v6_'+d['action'],d['name'])
                except (ValueError,PermissionError,OSError,KeyError):return self.send(400,b'V6 control rejected or busy; retry after current sync')
                return self.send(303,location='/router-list')
            if r15_ui.enabled() and self.path=='/router-lifecycle':
                a=d.get('action');base={'csrf','name','action','revision'}
                extra={'rename':{'new'},'vpn_delete':{'confirm'},'router_delete':{'confirm'},'cancel':set()}
                if a not in extra or set(d)!=base|extra[a]:return self.send(400)
                now=time.monotonic();privileged_attempts[:]=[x for x in privileged_attempts if now-x<300]
                if len(privileged_attempts)>=60:return self.send(429,b'Try again later')
                privileged_attempts.append(now)
                try:
                    if a=='rename' and r15_ui.r61_ui.name_reserved(d['new']):raise ValueError('Name reserved')
                    lifecycle_ui.change(store,s[0],r15_ui.status(),d)
                except (ValueError,PermissionError,OSError,sqlite3.Error,KeyError):return self.send(400,b'Lifecycle request rejected; check revision, name and router binding')
                return self.send(303,location='/router-list')
            if r15_ui.enabled() and self.path=='/vpn-enroll':return self.send(410)
            if r15_ui.enabled() and self.path in ('/vpn-one','/router-probe','/router-save','/router-forget'):
                if self.path in ('/router-save','/router-forget') and not monitor_runtime.enabled():return self.send(404)
                required={'csrf','name'}|({'version'} if self.path=='/vpn-one' else {'username','password'})
                if self.path in ('/router-probe','/router-save') and 'port' in d:required=required|{'port'}
                if self.path=='/router-save':required=required|{'confirm'}
                if self.path=='/router-forget':required={'csrf','name','confirm'}
                if set(d)!=required:return self.send(400)
                now=time.monotonic();privileged_attempts[:]=[x for x in privileged_attempts if now-x<300]
                if len(privileged_attempts)>=60:return self.send(429,b'Try again later')
                privileged_attempts.append(now)
                try:
                    if self.path=='/vpn-one':
                        cmd=r15_ui.one_enroll(store,s[0],d)
                        store.record_action(s[0],'vpn_issue',d['name'])
                        if d['version'] in ('6','6-pilot'):return self.send(200,layout('MikroTik VPN',r15_ui.r61_ui.commands(cmd),s))
                        b='<section><h3>Copy the complete VPN command once</h3><p>Secret configuration. Do not share or screenshot. Paste once on the authorized router after checking LAN/route conflicts. Keep the page until connection is confirmed. The command cannot be redisplayed. No default route. '+('Automatic routing starts after saved API enrollment.' if d['version']=='6' else 'Customer routing starts separately after saved API enrollment.')+'</p><textarea readonly rows="19" style="width:100%">'+esc(cmd)+'</textarea><p><a href="/vpn-status">Watch live VPN status</a></p></section>'
                        return self.send(200,layout('MikroTik VPN',b,s))
                    if self.path=='/router-save':
                        r15_ui.save_router(d)
                        store.record_action(s[0],'router_save',d['name'])
                        return self.send(303,location='/monitor')
                    if self.path=='/router-forget':
                        r15_ui.forget_router(d)
                        store.record_action(s[0],'router_forget',d['name'])
                        return self.send(303,location='/monitor')
                    p=r15_ui.probe(d)
                    b='<section><h3>API identity test passed</h3><p>'+esc(p['identity'])+' · '+esc(p['version'])+' · '+esc(p['board'])+'</p><p>Read-only test. No credentials stored. No configuration writes.</p></section>'
                    return self.send(200,layout('Add Router',b,s))
                except (ValueError,OSError,KeyError,sqlite3.Error,PermissionError,subprocess.SubprocessError) as ex:
                    if self.path=='/vpn-one' and d['version']=='6':
                        messages={'V6_FIRST_SEAT_ALREADY_ISSUED':b'First v6 command has already been issued. Check VPN Status; do not generate again.', 'ROUTER_NAME_ALREADY_USED':b'Router name already in use. Choose a unique name.', 'INVALID_ROUTER_NAME':b'Enter a name using letters, numbers, spaces, hyphens, underscores or dots.'}
                        if isinstance(ex,ValueError) and str(ex) in messages:return self.send(400,messages[str(ex)])
                    return self.send(400,b'Router operation rejected or unavailable; verify tunnel and credentials')
            if self.path in ('/vpn','/router-list'):
                a=d.get('action'); expected={'add':{'csrf','action','name','version'},'edit':{'csrf','action','name','new','version'},'delete':{'csrf','action','name','confirm'}}
                if a not in expected or set(d)!=expected[a] or (self.path=='/vpn')!=(a=='add') or (a=='delete' and d.get('confirm')!='yes'):return self.send(400)
                try:
                    if r15_ui.enabled() and a in ('edit','delete') and r15_ui.getrow(r15_ui.status(),d['name']):raise ValueError('Enrolled peer protected')
                    if r15_ui.enabled() and r15_ui.r61_ui.name_reserved(d['name'],d.get('new','')):raise ValueError('Reserved v6 name protected')
                    if a in ('add','edit'):lifecycle_ui.guard_name(store,d['new'] if a=='edit' else d['name'])
                    workflow.change(store,s[0],a,d['name'],d.get('version',''),d.get('new',''))
                except (ValueError,sqlite3.IntegrityError,PermissionError,OSError,KeyError):return self.send(400,b'Invalid or duplicate draft')
                return self.send(303,location=self.path)
            if self.path=='/routers' and not r15_ui.enabled():
                if set(d)!={'csrf','name','address','version'}:return self.send(400)
                try:p=review.plan(d['name'],d['address'],d['version']);b=review.render('/routers',s[1],p).decode().split('</h2>',1)[1].split('</main>',1)[0];return self.send(200,layout('Routers',b,s))
                except ValueError:return self.send(400,b'Invalid router plan')
            return self.send(404)
    return H

def main():
    os.umask(0o077);p=argparse.ArgumentParser();p.add_argument('mode',choices=['init','serve']);p.add_argument('--db',required=True);p.add_argument('--host');p.add_argument('--direct-host');p.add_argument('--proxy-file');a=p.parse_args();store=Store(a.db)
    if a.mode=='init':
        print('Owner username: __R81_OWNER__. Minimum 6 characters; 12+ recommended.')
        one=getpass.getpass('New owner password: ');two=getpass.getpass('Repeat password: ')
        if one!=two:raise SystemExit('Passwords do not match')
        store.init(one);print('OWNER_CREATED');return
    if not a.host or not a.proxy_file:raise SystemExit('Host and proxy credential required')
    token=Path(a.proxy_file).read_text().strip()
    if not re.fullmatch(r'[a-f0-9]{64}',token):raise SystemExit('Invalid proxy credential')
    with HTTPServer(('127.0.0.1',PORT),handler(store,a.host,token,a.direct_host)) as server:server.serve_forever()
if __name__=='__main__':main()
