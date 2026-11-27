"""Owner-only UI integration; no stored Router API passwords."""
import os,html
import broker_client,bootstrap,router_api
import workflow
import one_import
import monitor_runtime
import lifecycle_ui
import r61_ui
import time,sqlite3
from enrollment import name,public_key

def enabled():return os.environ.get('GENIUS_R15_ENABLED')=='1'
def e(s):return html.escape(str(s),quote=True)
def status():return broker_client.call({'op':'status'})
def getrow(snapshot,n):return next((x for x in snapshot['rows'] if x['name'].casefold()==n.casefold()),None)
def render(path,store,s):
    import r73_ui,r56_ui,r56_control
    h='<input type="hidden" name="csrf" value="'+e(s[1])+'">'
    def hidden(**kw):return h+''.join('<input type="hidden" name="'+k+'" value="'+e(v)+'">' for k,v in kw.items())
    try:snap=status();meta=lifecycle_ui.read(store,snap)
    except (OSError,ValueError,KeyError,sqlite3.Error):return '<section><h3>Enrollment service unavailable</h3><p class="warn">Retry shortly. No configuration change has been made.</p></section>'
    v6=r61_ui.view();six=(v6 or {}).get('rows',[])
    def label(n):return meta.get(n,{}).get('label',n)
    def generate(n=None):
        fields=('<label>Router name<input name="name" required maxlength="64" placeholder="e.g. Office Router"></label><label>RouterOS version'+workflow.select()+'</label>') if n is None else hidden(name=n,version='7').replace(h,'',1)
        return '<form method="post" action="/vpn-one">'+h+fields+'<button>Generate VPN command</button></form>'
    if path=='/vpn':
        return '<div class="overview-grid"><section><h3>1. Create VPN connection</h3><p>Enter a unique name, choose RouterOS version, then copy and paste the generated command once.</p>'+generate()+'</section><section><h3>2. Connect API</h3><p>v7: WireGuard. v6: L2TP. After VPN is connected, open Add Router and enter your existing router API account.</p><a class="button" href="/routers">Add Router</a> <a class="button secondary" href="/vpn-status">VPN status</a><p class="footnote">One-time command; keep it private. No default route or new API account.</p></section></div>'
    if path=='/routers':
        groups=[('7',[x for x in snap['rows'] if x['state']=='Recent handshake']),('6',[x for x in six if x['state']=='Recent handshake' and x.get('control')=='active'])]
        b='<section><h3>Connect router API</h3><p>Select a connected VPN router (v6 or v7). Default API port 8728; custom ports supported.</p>'
        if v6 is None:b+='<p class="warn">v6 broker temporarily unavailable.</p>'
        b+=r73_ui.live_note()+'<p id="live-options-note">Live connected VPN list. Your entered credentials are not refreshed.</p>'
        options='<option value="" disabled selected>Select router</option>'
        for ver,rows in groups:
            if rows:
                options+='<optgroup label="RouterOS v'+ver+'">'+''.join('<option value="'+e(x['name'])+'">'+e(label(x['name']))+' · '+e(x['ip'])+'</option>' for x in rows)+'</optgroup>'
        return b+'<form method="post" action="/router-probe">'+h+'<label>Select router<select id="live-router-select" name="name" required>'+options+'</select></label><label>API username<input name="username" required maxlength="128" autocomplete="off"></label><label>API password<input type="password" name="password" required maxlength="128" autocomplete="off"></label><label>API port<input name="port" type="number" required min="1" max="65535" value="8728"></label><button class="secondary">Test API</button>'+('<button formaction="/router-save" name="confirm" value="yes">Add Router</button>' if monitor_runtime.enabled() else '')+'</form><p class="footnote">Automatic selected-destination routing begins after API enrollment. Plain L2TP is unencrypted; restrict API to the VPN gateway.</p></section>'
    if path!='/router-list':return '<section>Use Dashboard for live monitoring.</section>'
    d=r73_ui.load();live={x['ip']:x for x in d['rows']}
    try:reports=r56_ui.load_report();requested=r56_control.load()
    except (OSError,ValueError,KeyError):reports=None;requested={}
    rm={x['binding']:x for x in (reports or {}).get('peers',[])}
    try:saved={x['name']:x for x in monitor_runtime.summaries()} if monitor_runtime.enabled() else {}
    except (OSError,ValueError,KeyError,sqlite3.Error):saved={}
    b=r73_ui.live_note()+'<section><div class="section-head"><div><h3>Router inventory</h3><p>Open a router below to manage its settings.</p></div><a class="button" href="/routers">+ Add Router</a></div><input class="search" data-filter="inventory" placeholder="Search routers" aria-label="Search routers"><div class="tablewrap"><table><thead><tr><th>Name</th><th>VPN IP</th><th>Type</th><th>VPN</th><th>API</th><th>Routing</th><th>Firewall</th><th>↓ Download</th><th>↑ Upload</th></tr></thead><tbody id="inventory">'
    active6=[x for x in six if x.get('control')=='active']
    for x,ver in [(x,'7') for x in snap['rows']]+[(x,'6') for x in active6]:
        r=live.get(x['ip'],{})
        b+='<tr data-router-ip="'+e(x['ip'])+'" data-router-name="'+e(x['name'])+'"><td><b>'+e(label(x['name']))+'</b></td><td>'+e(x['ip'])+'</td><td>v'+ver+'</td>'+''.join('<td>'+r73_ui.badge(r.get(k,'Unknown'))+'</td>' for k in ('vpn','api','routing','firewall'))+'<td class="num">'+e(r73_ui.fps(r.get('traffic',{}).get('tx_bps')))+'</td><td class="num">'+e(r73_ui.fps(r.get('traffic',{}).get('rx_bps')))+'</td></tr>'
    b+='</tbody></table></div>'
    if v6 is None:b+='<p class="warn">v6 inventory temporarily unavailable.</p>'
    b+='</section><section><h3>Router actions</h3><p class="footnote">Live status is above. Reload this page for newly enrolled router action forms or updated lifecycle controls.</p>'
    def confirm(text):return '<label><input type="checkbox" name="confirm" value="yes" required> '+e(text)+'</label>'
    def control(bid,action,title,desc):
        return '<form method="post" action="/routing-control">'+hidden(binding=bid,action=action)+confirm(desc)+'<button '+('class="danger"' if action in ('retire','finalize') else '')+'>'+e(title)+'</button></form>'
    def forget(n):
        return '<form method="post" action="/router-forget">'+hidden(name=n)+confirm('Remove saved API credentials (blocked while owned routing exists)')+'<button class="danger">Forget API credentials</button></form>'
    for x in snap['rows']:
        n=x['name'];m=meta.get(n,{});bid=r56_control.binding(x);r=rm.get(bid,{})
        base='<form method="post" action="/router-lifecycle">'+hidden(name=n,revision=m.get('rev',0))
        b+='<details><summary>'+e(label(n))+' · WireGuard · '+e(x['ip'])+'</summary><div class="actions-grid"><div><h3>Settings</h3>'
        if m.get('pending'):
            b+='<p>Legacy cleanup request pending (review only).</p>'+base+'<button name="action" value="cancel">Cancel request</button></form>'
        else:
            b+=base+'<input type="hidden" name="action" value="rename"><label>Display name<input name="new" value="'+e(label(n))+'" maxlength="64" required></label><button>Rename</button></form>'
        if n in saved and (r56_control.FLEET/bid).exists():b+='<p>Saved credentials protected while owned routing exists.</p>'
        else:
            b+='<a href="/routers">Update API credentials</a>'
            if n in saved:b+=forget(n)
        b+='</div><div><h3>Routing control</h3>'
        if n in saved and r:
            intent=requested.get(bid,False)
            if intent=='retire':
                b+='<p>Removal requested. Waiting for drain and cleanup.</p>'
                if r56_ui.fresh(reports) and r.get('status')=='RETIRE_READY':b+=control(bid,'finalize','Remove router & VPN','Permanently revoke VPN and remove API credentials; quarantine identity.')
            else:
                action='resume' if intent else 'pause'
                b+=control(bid,action,action.capitalize()+' routing','Confirm '+action+' of customer routing')+control(bid,'retire','Prepare removal','Confirm irreversible retirement; drain and verified cleanup before final removal.')
        else:
            b+='<p>Routing controls require a saved API and an existing routing report.</p>'
            if not m.get('pending'):b+=base+confirm('Request cleanup review only; does not remove router')+'<button name="action" value="vpn_delete">Request cleanup review</button></form>'
        b+='</div></div></details>'
    for x in active6:
        n=x['name'];b+='<details><summary>'+e(n)+' · L2TP · '+e(x['ip'])+'</summary><a href="/routers">Update API credentials</a>'
        if x.get('saved'):b+=forget(n)
        elif x['state']=='Waiting for VPN':
            b+='<form method="post" action="/v6-routing-control">'+hidden(name=n,action='cancel-vpn')+confirm('Cancel unused disconnected reservation')+'<button class="danger">Revoke reservation</button></form>'
        b+='</details>'
    b+='</section>'
    existing={x['name'].casefold() for x in snap['rows']+snap.get('retired',[])+six}
    drafts=[(n,v) for n,v in workflow.rows(store) if n.casefold() not in existing]
    if drafts:
        b+='<section><h3>Unfinished VPN drafts</h3>'
        for n,v in drafts:
            b+='<details><summary>'+e(n)+' · v'+e(v)+'</summary><form method="post" action="/router-list">'+hidden(action='edit',name=n)+'<label>Router name<input name="new" value="'+e(n)+'" required maxlength="64"></label><label>Version'+workflow.select(v)+'</label><button>Save draft</button></form><form method="post" action="/router-list">'+hidden(action='delete',name=n)+confirm('Delete draft')+'<button class="danger">Delete draft</button></form>'+ (generate(n) if v=='7' else '<a href="/vpn">Generate v6 command</a>')+'</details>'
        b+='</section>'
    return b

def enroll(store,d):
    n=name(d['name']);k=public_key(d['public_key'])
    if (n,'7') not in workflow.rows(store):raise ValueError('v7 draft required')
    return broker_client.call({'op':'enroll','name':n,'public_key':k})
def api_selection(d):
    # Decide from the enrolled peer, not a user-supplied version/address.
    d=dict(d);n=name(d['name']);x=getrow(status(),n)
    if x is not None:
        if x['state']!='Recent handshake':raise ValueError('VPN handshake required')
        d.update(name=x['name'],port=d.get('port') or '8728')
        return '7',x,d
    x=r61_ui.getrow(r61_ui.snapshot(),n)
    if x is None or x.get('control')!='active' or x.get('state')!='Recent handshake':raise ValueError('VPN handshake required')
    d.update(name=x['name'],port=d.get('port') or '8728')
    return '6',x,d
def probe(d):
    ver,x,d=api_selection(d)
    if ver=='6':return r61_ui.api('probe',d)
    return router_api.probe(x,d['username'],d['password'],router_api.api_port(d['port']))

def save_router(d):
    if d.get('confirm')!='yes':raise PermissionError('Explicit confirmation required')
    ver,x,d=api_selection(d)
    if ver=='6':return r61_ui.api('save',d)
    return monitor_runtime.save(d)
def forget_router(d):
    if d.get('confirm')!='yes':raise PermissionError('Explicit confirmation required')
    if getrow(status(),d['name']) is None and r61_ui.name_reserved(d['name']):return r61_ui.forget(d['name'])
    return monitor_runtime.forget(d)

def one_enroll(store,actor,d):
    n=name(d['name'].strip())
    if d['version']=='6-pilot':raise ValueError('RETIRED_PILOT')
    lifecycle_ui.guard_name(store,n)
    snap=status();v6=r61_ui.snapshot()['rows']
    if getrow(snap,n) or any(x['name'].casefold()==n.casefold() for x in snap.get('retired',[])+v6):raise ValueError('ROUTER_NAME_ALREADY_USED')
    if len(snap['rows'])+sum(x.get('control')!='revoked' for x in v6)>=150:raise ValueError('Rollout capacity reached')
    if d['version']=='6':
        matches=[(a,v) for a,v in workflow.rows(store) if a.casefold()==n.casefold()]
        if matches and matches!=[(n,'6')]:raise ValueError('Draft mismatch')
        return r61_ui.issue(n)
    if d['version']!='7':raise ValueError('Invalid version')
    drafts=workflow.rows(store)
    matches=[(a,v) for a,v in drafts if a.casefold()==n.casefold()]
    if matches and matches!=[(n,'7')]:raise ValueError('Draft mismatch')
    private,k=one_import.keypair()
    # Validate the renderer before committing a reservation, then use real allocated IP.
    one_import.command({'name':n,'ip':'10.253.246.2','public_key':k},snap['server_key'],private)
    if not matches:workflow.change(store,actor,'add',n,'7')
    r=broker_client.call({'op':'enroll','name':n,'public_key':k})
    if r['row']['public_key']!=k or r['row']['name']!=n or r['server_key']!=snap['server_key']:raise ValueError('Peer readback mismatch')
    return one_import.command(r['row'],r['server_key'],private)
