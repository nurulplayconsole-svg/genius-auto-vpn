"""Owner-maintained application policy and candidate registry. No remote writer."""
import html,ipaddress,time,sqlite3,json,hashlib
WECHAT='WeChat (calls only)'
APPS=('WhatsApp','WhatsApp Business','IMO','Messenger',WECHAT)

def scope(app):
    return 'CALL_ONLY' if app==WECHAT else 'ALL_IDENTIFIED_TRAFFIC'
MAX_ROWS=512
TTL=3600

def init(c):
    c.execute('CREATE TABLE IF NOT EXISTS app_r31_policy(app TEXT PRIMARY KEY, desired INTEGER NOT NULL CHECK(desired IN(0,1)))')
    c.execute('CREATE TABLE IF NOT EXISTS app_r31_endpoint(app TEXT NOT NULL, ip TEXT NOT NULL, proto TEXT NOT NULL, port INTEGER NOT NULL, verdict TEXT NOT NULL, seen INTEGER NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(app,ip,proto,port))')

def endpoint(ip,proto,port):
    if not isinstance(ip,str) or len(ip)>15:raise ValueError('IPv4 only')
    a=ipaddress.IPv4Address(ip)
    if not a.is_global or a.is_multicast or a.is_reserved or a.is_loopback or a.is_link_local or a.is_unspecified:raise ValueError('public unicast only')
    if proto not in ('tcp','udp') or not isinstance(port,str) or not port.isascii() or not port.isdecimal() or len(port)>5 or not 1<=int(port)<=65535:raise ValueError('exact port')
    return str(a),proto,int(port)

def read(store,now=None):
    now=int(time.time()) if now is None else now
    with store.db() as c:
        init(c)
        desired={a:True for a in APPS};desired.update({a:bool(v) for a,v in c.execute('SELECT app,desired FROM app_r31_policy') if a in APPS})
        rows=c.execute('SELECT app,ip,proto,port,verdict,seen,expires FROM app_r31_endpoint WHERE expires>? ORDER BY app,ip,proto,port',(now,)).fetchall()
    return desired,rows

def compile_candidates(desired,rows,now):
    # These are owner-reported metadata only: never grant production routing.
    grouped={}
    for app,ip,proto,port,v,seen,expires in rows:
        if app not in APPS or not seen<=now<expires<=seen+TTL:continue
        k=endpoint(ip,proto,str(port));grouped.setdefault(k,[]).append((app,v))
    result=[]
    for k,items in sorted(grouped.items()):
        if len(items)==1 and items[0][1]==('call_candidate' if items[0][0]==WECHAT else 'candidate') and desired.get(items[0][0],False):
            result.append({'app':items[0][0],'ip':k[0],'protocol':k[1],'port':k[2],'scope':scope(items[0][0]),'state':'REVIEW_ONLY'})
    return {'version':1,'candidates':result,'active_rules':[],'activation':False,'unknown':'DIRECT'}

def change(store,actor,d,now=None):
    now=int(time.time()) if now is None else now
    app=d['app'];act=d['action']
    if app not in APPS:raise ValueError('app')
    with store.db() as c:
        c.execute('BEGIN IMMEDIATE');init(c)
        if not c.execute('SELECT 1 FROM admins WHERE name=? AND owner=1',(actor,)).fetchone():raise PermissionError('owner')
        if act=='policy':
            if d['desired'] not in ('0','1'):raise ValueError('policy')
            c.execute('INSERT INTO app_r31_policy VALUES(?,?) ON CONFLICT(app) DO UPDATE SET desired=excluded.desired',(app,int(d['desired'])))
        elif act in ('record','remove'):
            ip,proto,port=endpoint(d['ip'],d['protocol'],d['port'])
            c.execute('DELETE FROM app_r31_endpoint WHERE expires<=?',(now,))
            if act=='remove':
                if c.execute('DELETE FROM app_r31_endpoint WHERE app=? AND ip=? AND proto=? AND port=?',(app,ip,proto,port)).rowcount!=1:raise ValueError('not found')
            else:
                if d.get('confirm')!='yes' or d['verdict'] not in ('candidate','shared','negative'):raise ValueError('authorized aggregate evidence required')
                verdict=d['verdict']
                if app==WECHAT:
                    if verdict=='candidate':
                        if d.get('activity')!='call-only':raise ValueError('call-specific evidence required')
                        verdict='call_candidate'
                    elif d.get('activity') not in ('call-only','non-call','unknown'):raise ValueError('activity required')
                elif d.get('activity','general')!='general':raise ValueError('general activity required')
                old=c.execute('SELECT verdict FROM app_r31_endpoint WHERE app=? AND ip=? AND proto=? AND port=?',(app,ip,proto,port)).fetchone()
                if old and old[0] in ('shared','negative') and verdict in ('candidate','call_candidate'):raise ValueError('conflicting evidence cannot be overwritten')
                if not old and c.execute('SELECT count(*) FROM app_r31_endpoint').fetchone()[0]>=MAX_ROWS:raise ValueError('capacity')
                c.execute('INSERT INTO app_r31_endpoint VALUES(?,?,?,?,?,?,?) ON CONFLICT(app,ip,proto,port) DO UPDATE SET verdict=excluded.verdict,seen=excluded.seen,expires=excluded.expires',(app,ip,proto,port,verdict,now,now+TTL))
        else:raise ValueError('action')
        c.execute('INSERT INTO audit VALUES(?,?,?,?)',(now,actor,'app_r31_'+act,app))

def render(path,store,s):
    e=lambda v:html.escape(str(v),quote=True)
    if not s[2]:return '<section><p>Owner-only application policy and endpoint review.</p></section>'
    now=int(time.time());desired,rows=read(store,now);p=compile_candidates(desired,rows,now)
    hidden='<input type="hidden" name="csrf" value="'+e(s[1])+'">'
    pw='<label>Confirm owner password<input name="owner_password" type="password" required minlength="6" maxlength="128" autocomplete="current-password"></label>'
    form='<form method="post" action="/app-policy">'+hidden
    b='<section><h3>Routing status: NOT ACTIVE</h3><p>Management VPN only. No production app rules. Unknown and non-selected traffic remain on existing routes. Candidate entries never enable forwarding.</p><p>Desired apps: '+str(sum(desired.values()))+' · Review-only endpoint candidates: '+str(len(p['candidates']))+' · Active rules: 0</p></section>'
    if path=='/routing':
        for app in APPS:
            b+='<section><h3>'+e(app)+'</h3><p>Desired policy: '+(('VPN — calls only' if app==WECHAT else 'VPN') if desired[app] else 'Direct')+' · Effective policy: unchanged</p>'+form+'<input type="hidden" name="action" value="policy"><input type="hidden" name="app" value="'+e(app)+'">'+pw+'<button name="desired" value="'+('0' if desired[app] else '1')+'">'+('Set desired Direct' if desired[app] else 'Set desired VPN')+'</button></form></section>'
        return b+'<section><p><a href="/intelligence">Review endpoint candidates</a>. Real app validation and a scoped forwarding pilot are required before activation.</p></section>'
    opts=''.join('<option>'+e(a)+'</option>' for a in APPS)
    b+='<section><h3>Record an authorized test summary</h3><p>WeChat: only call-specific evidence may be a candidate. Chat, Moments, Mini Programs and non-call traffic stay on existing routes; shared or unknown observations cannot authorize routing.</p><p>Only destination IPv4, transport and port from your own or explicitly consenting test device. No user IP, payload, account identifiers, or customer traffic collection. Owner reports are not independently verified. Entries expire after one hour.</p>'+form+'<input type="hidden" name="action" value="record"><label>App<select name="app">'+opts+'</select></label><label>Destination IPv4<input name="ip" maxlength="15" required></label><label>Protocol<select name="protocol"><option>udp</option><option>tcp</option></select></label><label>Port<input name="port" type="number" min="1" max="65535" required></label><label>Activity<select name="activity"><option value="general">General (four original apps)</option><option value="call-only">WeChat: voice/video call-specific observation</option><option value="non-call">WeChat: non-call traffic (negative/shared)</option><option value="unknown">WeChat: unknown (negative/shared)</option></select></label><label>Observation<select name="verdict"><option value="candidate">Candidate only</option><option value="shared">Shared endpoint</option><option value="negative">Non-target traffic observed</option></select></label><label><input type="checkbox" name="confirm" value="yes" required> Authorized test summary only</label>'+pw+'<button>Record candidate evidence</button></form></section>'
    b+='<section><h3>Unexpired observations</h3>'
    if not rows:b+='<p>No observations yet. No live application rules are generated.</p>'
    for app,ip,proto,port,v,seen,expires in rows:
        b+='<p>'+e(app)+' · '+e(ip)+':'+e(port)+' / '+e(proto)+' · '+e(v)+' · expires in '+str(max(0,expires-now))+' seconds</p>'+form+'<input type="hidden" name="action" value="remove">'+''.join('<input type="hidden" name="'+k+'" value="'+e(val)+'">' for k,val in [('app',app),('ip',ip),('protocol',proto),('port',port)])+pw+'<button>Remove observation</button></form>'
    return b+'</section>'
