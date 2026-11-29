#!/usr/bin/env python3
"""Isolated discovery catalog and owner-selected protection preparation.

This module has no forwarding-plane authority. Candidate hostnames are not
an IP routing policy: shared CDN addresses, arbitrary STUN/TURN use, and
unknown domains must not be silently redirected. No client data is collected.
"""
import html, ipaddress, json, os, re, sqlite3, stat, sys, tempfile, time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler

REPORT = Path('/var/lib/genius-r81-ddos-discovery/catalog.json')
MAX_BYTES = 1024 * 1024
MAX_ROWS = 2048
SOURCES = {
    'librespeed': 'https://raw.githubusercontent.com/librespeed/speedtest/master/server-list.json',
    'mlab': 'https://locate.measurementlab.net/v2/nearest/ndt/ndt7',
}
SEEDS = (
    ('ip-check', 'api.ipify.org', 'ipify'),
    ('ip-check', 'api64.ipify.org', 'ipify'),
    ('ip-check', 'www.cloudflare.com', 'Cloudflare trace (shared hostname)'),
    ('ip-check', 'ifconfig.me', 'ifconfig.me'),
    ('ip-check', 'ipv4.ifconfig.me', 'ifconfig.me'),
    ('ip-check', 'ipv6.ifconfig.me', 'ifconfig.me'),
    ('ip-check', 'browserleaks.com', 'BrowserLeaks'),
    ('webrtc-test', 'browserleaks.com', 'BrowserLeaks'),
    ('stun-turn', 'stun.cloudflare.com', 'Cloudflare Realtime'),
    ('stun-turn', 'turn.cloudflare.com', 'Cloudflare Realtime'),
    ('speed-test', 'librespeed.org', 'LibreSpeed'),
    ('speed-test', 'fast.com', 'Netflix FAST (frontend only)'),
    ('speed-test', 'locate.measurementlab.net', 'M-Lab Locate'),
)
CATEGORIES = {'ip-check', 'webrtc-test', 'stun-turn', 'speed-test'}
class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('REDIRECT_REFUSED')

def host_name(raw):
    if not isinstance(raw, str) or not raw or len(raw) > 253 or raw.endswith('.'):
        raise ValueError('HOST')
    raw = raw.lower()
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', raw):
        raise ValueError('HOST')
    parts = raw.split('.')
    if len(parts) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in parts):
        raise ValueError('HOST')
    if parts[-1] in ('local','localhost','internal','test','invalid','example','onion') or not parts[-1].isalpha():
        raise ValueError('HOST')
    return raw

def url_host(raw, schemes):
    if not isinstance(raw, str) or len(raw) > 8192 or any(ord(c) < 32 for c in raw):
        raise ValueError('URL')
    u = urlsplit('https:'+raw if raw.startswith('//') else raw)
    if u.scheme not in schemes or u.username is not None or u.password is not None or not u.hostname or u.fragment:
        raise ValueError('URL')
    if u.port is not None and not 1 <= u.port <= 65535:
        raise ValueError('PORT')
    return host_name(u.hostname)

def libre_rows(doc):
    if not isinstance(doc, list) or not 1 <= len(doc) <= MAX_ROWS:
        raise ValueError('LIBRE_SCHEMA')
    out = set()
    for row in doc:
        if not isinstance(row, dict) or 'server' not in row:
            raise ValueError('LIBRE_SCHEMA')
        try: out.add(url_host(row['server'], {'https','http'}))
        except ValueError: continue
    if not out: raise ValueError('LIBRE_EMPTY')
    return out

def mlab_rows(doc):
    if not isinstance(doc, dict) or not isinstance(doc.get('results'), list) or not 1 <= len(doc['results']) <= 100:
        raise ValueError('MLAB_SCHEMA')
    out = set()
    for row in doc['results']:
        if not isinstance(row, dict) or not isinstance(row.get('urls'), dict) or len(row['urls']) > 20:
            raise ValueError('MLAB_SCHEMA')
        for url in row['urls'].values():
            try: h = url_host(url, {'wss','https'})
            except ValueError: continue
            if h.endswith('.measurement-lab.org'):
                out.add(h)
    if not out: raise ValueError('MLAB_EMPTY')
    return out

def fetch(source):
    # Only fixed official catalog URLs. Never connect to returned destinations,
    # follow redirects or transmit router information. Do not persist API tokens.
    opener = build_opener(ProxyHandler({}), HTTPSHandler(), RejectRedirect())
    with opener.open(SOURCES[source], timeout=10) as response:
        if response.status != 200: raise ValueError('HTTP_STATUS')
        raw = response.read(MAX_BYTES+1)
    if len(raw) > MAX_BYTES: raise ValueError('SIZE')
    return json.loads(raw)

def collect(fetcher=fetch, now=None):
    rows = {(c,h): {s} for c,h,s in SEEDS}
    sources = {}
    for src, parser in [('librespeed',libre_rows), ('mlab',mlab_rows)]:
        try:
            hosts = parser(fetcher(src))
            for h in hosts: rows.setdefault(('speed-test',h),set()).add(src)
            sources[src] = {'status':'OK','count':len(hosts)}
        except Exception as ex:
            sources[src] = {'status':'REVIEW','reason':type(ex).__name__,'count':0}
    return {'schema':1,'updated':int(time.time() if now is None else now),
            'sources':sources,'rows':[{'category':c,'host':h,'sources':sorted(s),'state':'CANDIDATE'} for (c,h),s in sorted(rows.items())],
            'activation':'NOT_ACTIVE','route_writes':0}

def write_report(data):
    fd, name = tempfile.mkstemp(dir=REPORT.parent, prefix='.catalog-')
    try:
        with os.fdopen(fd, 'w') as f:
            os.fchmod(f.fileno(), 0o644)
            json.dump(data, f, sort_keys=True); f.flush(); os.fsync(f.fileno())
        os.replace(name, REPORT)
    finally:
        Path(name).unlink(missing_ok=True)

def read_report():
    try:
        with os.fdopen(os.open(REPORT, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'r') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_size>MAX_BYTES:
                raise ValueError('REPORT')
            d=json.load(f)
        if d['schema']!=1 or not 0<=time.time()-d['updated']<=3600 or d['activation']!='NOT_ACTIVE' or d['route_writes']!=0 or not isinstance(d['rows'],list) or len(d['rows'])>MAX_ROWS+100:
            raise ValueError('REPORT')
        for row in d['rows']:
            if row['category'] not in CATEGORIES or host_name(row['host'])!=row['host'] or row['state']!='CANDIDATE':
                raise ValueError('ROW')
        return d
    except (OSError,ValueError,TypeError,KeyError): return None

def inventory(telemetry):
    # The selection is a request only, not a durable routing authorization.
    # A later controller MUST rebind to actual peer identity, not address reuse.
    out={}
    if not telemetry.get('updated'): return out
    for r in telemetry.get('rows',[]):
        try:
            v=str(r['version']); i=ipaddress.IPv4Address(r['ip'])
            if v not in ('6','7'): continue
            n=ipaddress.IPv4Network('10.253.'+('246' if v=='7' else '247')+'.0/24')
            if i not in n or i in (n.network_address,n.broadcast_address,n.network_address+1): continue
            if r['api']!='Verified' or r['vpn']!='Connected': continue
            name=r['name']
            if not isinstance(name,str) or not 1<=len(name)<=128: continue
            if str(i) in out: raise ValueError('AMBIGUOUS_PEER')
            out[str(i)]={'name':name,'version':v}
        except (KeyError,TypeError):continue
    return out

def schema(c):
    c.execute('CREATE TABLE IF NOT EXISTS ddos81_requests (ip TEXT PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL CHECK(version IN ("6","7")), updated INTEGER NOT NULL)')

def requests(store):
    with store.db() as c:
        schema(c)
        return c.execute('SELECT ip,name,version,updated FROM ddos81_requests ORDER BY name,ip').fetchall()

def change(store, session, fields, live):
    if not session[2]: raise PermissionError('OWNER_REQUIRED')
    if set(fields)!={'csrf','action','ip','confirm'} or fields['confirm']!='yes':
        raise ValueError('FIELDS')
    ip=str(ipaddress.IPv4Address(fields['ip']))
    action=fields['action']
    if action not in ('add','remove'): raise ValueError('ACTION')
    with store.db() as c:
        schema(c)
        c.execute('BEGIN IMMEDIATE')
        if action=='add':
            row=inventory(live).get(ip)
            if not row: raise ValueError('ROUTER_NOT_VERIFIED')
            existing=c.execute('SELECT name,version FROM ddos81_requests WHERE ip=?',(ip,)).fetchone()
            if existing:
                if tuple(existing)!=(row['name'],row['version']):raise ValueError('OLD_REQUEST_REVIEW')
                return
            if c.execute('SELECT COUNT(*) FROM ddos81_requests').fetchone()[0]>=150: raise ValueError('CAPACITY')
            c.execute('INSERT INTO ddos81_requests VALUES(?,?,?,?)',(ip,row['name'],row['version'],int(time.time())))
        else:
            c.execute('DELETE FROM ddos81_requests WHERE ip=?',(ip,))
        c.execute('INSERT INTO audit VALUES(?,?,?,?)',(int(time.time()),session[0],'ddos81-request-'+action,ip))

def e(s):return html.escape(str(s),quote=True)
def page(store,session,live,report,notice=''):
    saved=requests(store)
    current=inventory(live)
    verified={x[0] for x in saved if current.get(x[0])=={'name':x[1],'version':x[2]}}
    b='<section><h3>DDoS Protection · WARP preparation</h3><p class="warn">Not active. Requests and discovery only; WARP egress and packet-path tests are required before activation. No live routing changes.</p>'
    if notice:b+='<p role="status">'+e(notice)+'</p>'
    b+='<p>Selected routers: '+str(len(saved))+' · Verified candidates now: '+str(len(current))+' · Protected: 0</p>'
    if session[2]:
        hidden='<input type="hidden" name="csrf" value="'+e(session[1])+'">'
        candidates=[(ip,r) for ip,r in sorted(current.items()) if ip not in {x[0] for x in saved}]
        if candidates:
            b+='<form method="post" action="/ddos-protection">'+hidden+'<input type="hidden" name="action" value="add"><label>Select verified MikroTik <select name="ip" required>'
            for ip,r in candidates:b+='<option value="'+e(ip)+'">'+e(r['name'])+' · v'+e(r['version'])+' · '+e(ip)+'</option>'
            b+='</select></label><label><input type="checkbox" name="confirm" value="yes" required> Save preparation request (not active)</label><button>Add Protection</button></form>'
    b+='<div class="tablewrap"><table><thead><tr><th>Selected router</th><th>State</th><th>Action</th></tr></thead><tbody>'
    for ip,name,v,_ in saved:
        b+='<tr><td>'+e(name)+' · v'+e(v)+' · '+e(ip)+'</td><td>'+('Awaiting WARP qualification' if ip in verified else 'Offline / identity review')+'</td><td>'
        if session[2]:
            b+='<form method="post" action="/ddos-protection">'+hidden+'<input type="hidden" name="action" value="remove"><input type="hidden" name="ip" value="'+e(ip)+'"><label><input type="checkbox" name="confirm" value="yes" required> Confirm</label><button class="danger">Remove request</button></form>'
        b+='</td></tr>'
    if not saved:b+='<tr><td colspan="3">No routers selected.</td></tr>'
    b+='</tbody></table></div></section><section><h3>Automatic discovery catalog</h3><p>Candidate hostnames only. Shared IPs, other apps using STUN/TURN, IPv6 and unknown services need separate checks. This is not upstream DDoS mitigation.</p>'
    if not report:return b+'<p>Catalog pending or stale.</p></section>'
    rows=report['rows'];counts={c:sum(r['category']==c for r in rows) for c in sorted(CATEGORIES)}
    b+='<p>'+e(' · '.join(c+': '+str(n) for c,n in counts.items()))+'</p>'
    b+='<p>'+e(' · '.join(k+': '+v['status'] for k,v in report['sources'].items()))+'</p>'
    b+='<details><summary>Show discovered candidates ('+str(len(rows))+')</summary><div class="tablewrap"><table><thead><tr><th>Category</th><th>Hostname</th><th>Source</th></tr></thead><tbody>'
    for r in rows:b+='<tr><td>'+e(r['category'])+'</td><td>'+e(r['host'])+'</td><td>'+e(', '.join(r['sources']))+'</td></tr>'
    return b+'</tbody></table></div></details></section>'

if __name__=='__main__':
    if sys.argv[1:]!=['--discover']:raise SystemExit('MODE')
    d=collect(); write_report(d)
    print('R81_DDOS_CATALOG='+json.dumps({'sources':d['sources'],'counts':{c:sum(r['category']==c for r in d['rows']) for c in sorted(CATEGORIES)},'activation':d['activation']},sort_keys=True))
