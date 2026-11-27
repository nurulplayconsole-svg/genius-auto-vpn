"""Owner-only enrollment drafts. No credentials, connections or route writes."""
import re, time, html
PAGES={'/vpn':'MikroTik VPN','/routers':'Add Router','/router-list':'Router List','/monitor':'Live Monitoring','/settings':'Settings'}
def e(v):return html.escape(str(v),quote=True)
def init(c):
    c.execute('''CREATE TABLE IF NOT EXISTS enrollment_drafts(name TEXT PRIMARY KEY COLLATE NOCASE,version TEXT NOT NULL CHECK(version IN ('6','7')),created INTEGER NOT NULL,updated INTEGER NOT NULL)''')
def change(store,actor,action,name,version='',new=''):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,63}',name):raise ValueError('Invalid router name')
    with store.db() as c:
        c.execute('BEGIN IMMEDIATE');init(c)
        if not c.execute('SELECT 1 FROM admins WHERE name=?',(actor,)).fetchone():raise PermissionError('Administrator required')
        now=int(time.time())
        if action=='add':
            if version not in ('6','7'):raise ValueError('Select version')
            if c.execute('SELECT count(*) FROM enrollment_drafts').fetchone()[0]>=150:raise ValueError('Draft limit')
            c.execute('INSERT INTO enrollment_drafts VALUES(?,?,?,?)',(name,version,now,now))
        elif action=='edit':
            if version not in ('6','7') or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,63}',new):raise ValueError('Invalid draft')
            if c.execute('UPDATE enrollment_drafts SET name=?,version=?,updated=? WHERE name=?',(new,version,now,name)).rowcount!=1:raise ValueError('Unknown draft')
        elif action=='delete':
            if c.execute('DELETE FROM enrollment_drafts WHERE name=?',(name,)).rowcount!=1:raise ValueError('Unknown draft')
        else:raise ValueError('Invalid action')
        c.execute('INSERT INTO audit VALUES(?,?,?,?)',(now,actor,'draft_'+action,name))
def rows(store):
    with store.db() as c:
        init(c);return c.execute('SELECT name,version FROM enrollment_drafts ORDER BY name').fetchall()
def select(v='7'):
    return '<select name="version"><option value="7"'+(' selected' if v=='7' else '')+'>RouterOS v7</option><option value="6"'+(' selected' if v=='6' else '')+'>RouterOS v6</option></select>'
def render(path,store,s):
    records=rows(store); owner=True;hidden='<input type="hidden" name="csrf" value="'+e(s[1])+'">'
    table='<div class="tablewrap"><table><thead><tr><th>Router name</th><th>Version</th><th>VPN status</th><th>VPN IP</th><th>API</th></tr></thead><tbody>'
    for n,v in records:table+=f'<tr><td>{e(n)}</td><td>v{e(v)}</td><td>Not provisioned</td><td>Not assigned</td><td>Not connected</td></tr>'
    table+='</tbody></table></div>' if records else '<tr><td colspan="5">No router drafts yet.</td></tr></tbody></table></div>'
    if path=='/vpn':
        b='<section><h3>Step 1 — MikroTik VPN</h3><p>Choose a name and version. This build saves an enrollment draft only. No server peer or IP is allocated until tunnel preflight and provisioning are implemented.</p>'
        if owner:b+=f'<form method="post" action="/vpn">{hidden}<input type="hidden" name="action" value="add"><label>MikroTik name<input name="name" required maxlength="64"></label><label>RouterOS version{select()}</label><button>Save VPN draft</button></form>'
        b+='</section><section><h3>VPN inventory</h3>'+table+'<p>Configuration command: not available until a real server VPN is provisioned. Waiting / Connected will require verified tunnel telemetry.</p></section>'
        return b
    if path=='/routers':
        return '<section><h3>Step 2 — Add Router</h3><p>Connect using the verified VPN IP from MikroTik VPN. API connection is not enabled in this review; credentials are not accepted or stored.</p><fieldset disabled><label>VPN IP<input placeholder="Assigned after VPN setup"></label><label>API port<input value="8729"></label><label>Username<input autocomplete="off"></label><label>Password<input type="password" autocomplete="off"></label><button>Connect Router</button></fieldset></section><section><h3>VPN inventory</h3>'+table+'</section>'
    if path=='/router-list':
        b='<section><h3>Router drafts</h3>'+table+'</section>'
        if owner:
            for n,v in records:
                n=e(n);b+=f'<section><h3>{n}</h3><form method="post" action="/router-list">{hidden}<input type="hidden" name="action" value="edit"><input type="hidden" name="name" value="{n}"><label>Router name<input name="new" value="{n}" maxlength="64" required></label><label>Version{select(v)}</label><button>Save draft</button></form><form method="post" action="/router-list">{hidden}<input type="hidden" name="name" value="{n}"><input type="hidden" name="action" value="delete"><label><input type="checkbox" name="confirm" value="yes" required> Confirm delete draft</label><button>Delete draft</button></form></section>'
        return b
    if path=='/monitor':return '<section><h3>Router monitoring</h3><p>24-hour tunnel and API monitoring not enabled. No live router is enrolled.</p>'+table+'</section>'
    return '<section><h3>Settings</h3><p>Panel HTTPS: 18644. New WireGuard target: UDP 51826 (not provisioned). RouterOS v6: separate transport and compatibility review required. Mobile feed deferred. Automatic routing disabled.</p></section>'
