"""Authenticated source management; POST writes only the data registry."""
import html,time
from datetime import datetime,timezone
import source_config as cfg
def e(v):return html.escape(str(v),quote=True)
def stamp(v):
    try:return datetime.fromtimestamp(v,timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (TypeError,ValueError,OverflowError,OSError):return '—'
def registry():
    try:return cfg.load()
    except (OSError,ValueError,TypeError,KeyError):return None
def hidden(csrf,rev,action,ident=None):
    d={'csrf':csrf,'revision':rev,'action':action}
    if ident:d['id']=ident
    return ''.join(f'<input type="hidden" name="{k}" value="{e(v)}">' for k,v in d.items())
def fields(r):
    return '<label>Source name<input name="name" required maxlength="64" value="'+e(r.get('name',''))+'"></label><label>API URL<input name="url" type="url" required maxlength="1500" placeholder="https://example.com/api/ips" value="'+e(r.get('url',''))+'"></label><details'+(' open' if r.get('selector') else '')+'><summary>Advanced settings (optional)</summary><p>Auto-detect by default. Use a JSON path only to select a specific IP field; leave blank for original Collector and RIPE URLs.</p><label>JSON path<input name="selector" maxlength="160" placeholder="data.items[*].ip" value="'+e(r.get('selector',''))+'"></label></details>'
def controls(s):
    d=registry()
    if d is None:return '<section><p class="warn">API source registry unavailable.</p></section>'
    b='<section><div class="section-head"><div><h3>Manage API sources</h3><p>Add, edit, enable, disable or delete any source. Up to 15 public IPv4 feeds in total. Changes apply on the next successful refresh and routing cycle.</p></div></div>'
    b+='<p>Use complete JSON, XML, CSV or text lists with IPv4 addresses or CIDRs. Auto-detection extracts exact values. Advanced settings are optional. Only trust sources authorized to determine routing. HTTPS recommended; HTTP has no integrity protection.</p><p>Safety limits: 128 merged prefixes, 65,536 IPv4 addresses. Invalid, oversized or incomplete data is not applied. Last valid results are retained for up to 35 minutes on failures. Disabling/deleting a source withdraws destinations unique to it. Editing the URL or JSON path replaces its previous source identity; an invalid replacement does not keep the old IP list.</p>'
    if len(d['rows'])<cfg.MAX_SOURCES:
        b+='<details open><summary>+ Add API source</summary><form method="post" action="/api-source">'+hidden(s[1],d['revision'],'add')+fields({})+'<button>Add &amp; enable</button></form></details>'
    for r in d['rows']:
        b+='<details><summary>'+e(r['name'])+' · '+('Enabled' if r['enabled'] else 'Disabled')+'</summary><form method="post" action="/api-source">'+hidden(s[1],d['revision'],'edit',r['id'])+fields(r)+'<button>Save source</button></form>'
        for action,label in [(('disable' if r['enabled'] else 'enable'),('Disable' if r['enabled'] else 'Enable')),('delete','Delete source')]:
            b+='<form method="post" action="/api-source">'+hidden(s[1],d['revision'],action,r['id'])
            if action in ('delete','disable'):
                b+='<label><input type="checkbox" name="confirm" value="yes" required> Withdraw destinations unique to this source</label>'
            b+='<button class="'+('danger' if action=='delete' else 'secondary')+'">'+label+'</button></form>'
        b+='</details>'
    return b+'</section>'
def status_section():
    d=registry()
    if d is None:return '<section><p class="warn">API source registry unavailable.</p></section>'
    try:
        report=cfg.read(cfg.REPORT,2*1024*1024)
        fresh=0<=time.time()-report['updated']<=240 and report['revision']==d['revision']
        rows={x['id']:x for x in report['rows']} if fresh else {}
    except (OSError,ValueError,KeyError,TypeError):rows={};fresh=False
    b='<section><h3>API source status</h3><p>Source snapshots, not proof of live router writes. Check Router List for routing readback.</p>'
    if not d['rows']:return b+'<p>No sources configured. Routing targets will be empty after a successful refresh.</p></section>'
    b+='<p>'+('Last refresh: '+e(stamp(report['updated'])) if fresh else 'Waiting for a fresh report for this configuration.')+'</p><div class="tablewrap"><table><thead><tr><th>Source</th><th>State</th><th>Eligible prefixes</th><th>Excluded</th><th>Last success</th><th>Reason</th></tr></thead><tbody>'
    for r in d['rows']:
        row=rows.get(r['id'],{})
        if row.get('fingerprint')!=cfg.fingerprint(r):row={}
        status=row.get('status','Pending refresh') if r['enabled'] else 'Disabled'
        b+='<tr><td>'+e(r['name'])+'</td><td><span class="badge '+('good' if status=='OK' else 'neutral')+'">'+e(status)+'</span></td><td>'+e(row.get('count','—'))+'</td><td>'+e(row.get('excluded','—'))+'</td><td>'+e(stamp(row.get('last_success')))+'</td><td>'+e(row.get('reason',''))+'</td></tr>'
        if row.get('prefixes'):
            b+='<tr><td colspan="6"><small>'+e(', '.join(row['prefixes']))+'</small></td></tr>'
    return b+'</tbody></table></div></section>'
def change(store,s,d):
    action=d.get('action')
    required={'csrf','action','revision'}|({'id'} if action!='add' else set())
    if action in ('add','edit'):required|={'name','url','selector'}
    elif action in ('delete','disable'):required|={'confirm'}
    elif action!='enable':raise ValueError('INVALID_ACTION')
    if set(d)!=required or (action in ('delete','disable') and d.get('confirm')!='yes'):raise ValueError('INVALID_FIELDS')
    with store.db() as c:
        if not c.execute('SELECT 1 FROM admins WHERE name=?',(s[0],)).fetchone():raise PermissionError('Administrator required')
    with cfg.locked(create=True):
        old=cfg.load();new=cfg.mutate(old,action,d);cfg.atomic(cfg.CONFIG,new)
    store.record_action(s[0],'api_source_'+action,d.get('id',d.get('name','')))
