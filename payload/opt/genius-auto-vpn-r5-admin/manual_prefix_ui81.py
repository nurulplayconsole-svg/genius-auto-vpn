"""Owner-only manual destination changes through the same API feed union."""
import html,os,re
import manual_prefix81 as manual
import source_config as cfg
import r56_ui
ENDPOINT='__R81_PUBLIC_IPV4__'
def e(x):return html.escape(str(x),quote=True)
def config():
    try:return manual.read()
    except (OSError,ValueError,TypeError,KeyError):return None
def report():
    try:return manual.read_report(cfg.REPORT,cfg.load()['revision'])
    except (OSError,ValueError,TypeError,KeyError):return None
def status():
    d=config();r=report()
    if d is None:return '<section><h3>Manual IP / Subnet</h3><p class="warn">Manual configuration needs review.</p></section>'
    rows=d['prefixes'];state='Waiting for feed refresh'
    if r:
        m=r['manual']
        if m['revision']==manual.revision(rows):
            if m['status']=='REVIEW':state='Review: '+m['reason']+' — automatic API policy unchanged'
            elif m['status']=='INCLUDED':
                live=r56_ui.load_report()
                synced=r56_ui.fresh(live) and live['summary'].get('revision')==r['policy_revision'] and live['summary'].get('status')=='SYNCED' and type(live['summary'].get('ready')) is int and live['summary']['ready']>0 and live['summary'].get('ready')==live['summary'].get('synced') and live['summary'].get('review')==0
                state='Included in policy · v7 routing readback current; check Router List for v6' if synced else 'Included in policy · awaiting router readback'
            elif m['status']=='EMPTY':state='No manual destinations configured'
    return '<section><h3>Manual IP / Subnet status</h3><p><b>'+e(state)+'</b></p><p>Saved prefixes: '+str(len(rows))+' · Automatic + manual prefix budget: 128 merged prefixes / 65,536 IPv4 addresses.</p><p>IPv4 IP-prefix policy routes TCP/UDP traffic to selected destinations, irrespective of port. Existing port policy is unchanged.</p></section>'
PAGE_SIZE=5
def page_number(raw):
    if not isinstance(raw,str) or not re.fullmatch(r'[1-9][0-9]{0,2}',raw):
        raise ValueError('INVALID_PAGE')
    return min(int(raw), (manual.MAX_PREFIXES+PAGE_SIZE-1)//PAGE_SIZE)
def page_link(n):
    return '/routing?manual_page='+str(n)+'#manual-destinations'
def controls(s,notice='',page=1):
    d=config()
    b='<section><h3>Manual IP / Subnet Routing</h3><p>Save public IPv4 addresses or CIDR networks for all eligible managed routers. An IP without a mask is /32. Overlapping and duplicate entries are merged exactly; no extra addresses are inferred.</p>'
    if notice:b+='<p role="status">'+e(notice)+'</p>'
    if d is None:return b+'<p class="warn">Configuration unavailable.</p></section>'
    if s[2]:
        hidden='<input type="hidden" name="csrf" value="'+e(s[1])+'">'
        b+='<form method="post" action="/manual-prefix">'+hidden+'<input type="hidden" name="action" value="add"><label>IP addresses and CIDR subnets<textarea name="prefixes" rows="3" maxlength="2048" required placeholder="8.8.8.8, 9.9.9.0/24"></textarea></label><label><input type="checkbox" name="confirm" value="yes" required> Route the entire specified public IPv4 destinations via VPN</label><button>Add IP / Subnet</button></form>'
    all_rows=d['prefixes']
    pages=max(1,(len(all_rows)+PAGE_SIZE-1)//PAGE_SIZE)
    page=max(1,min(page,pages));first=(page-1)*PAGE_SIZE
    # Scope compact styling to this table; retain the existing panel theme.
    b+='<style>#manual-destinations td,#manual-destinations th{padding:6px 10px;vertical-align:middle}#manual-destinations .manual-remove{display:flex;align-items:center;gap:10px;flex-wrap:nowrap;margin:0;min-width:230px}#manual-destinations .manual-remove label{display:inline-flex;align-items:center;gap:6px;white-space:nowrap;margin:0;padding:0;font-size:13px}#manual-destinations .manual-remove input{margin:0;flex:none}#manual-destinations .manual-remove button{margin:0;padding:5px 10px;min-height:28px;white-space:nowrap;font-size:13px}#manual-destinations .manual-pages{display:flex;align-items:center;gap:12px;justify-content:space-between;margin-top:8px;font-size:13px}#manual-destinations .manual-pages a{display:inline-block;border:1px solid #cbd5e1;border-radius:6px;padding:4px 10px;text-decoration:none;white-space:nowrap}#manual-destinations .manual-pages .disabled{color:#94a3b8}</style>'
    b+='<div id="manual-destinations"><div class="tablewrap"><table><thead><tr><th>Saved manual destination</th><th>Action</th></tr></thead><tbody>'
    for n in all_rows[first:first+PAGE_SIZE]:
        b+='<tr><td>'+e(n)+'</td><td>'
        if s[2]:b+='<form class="manual-remove" method="post" action="/manual-prefix">'+hidden+'<input type="hidden" name="page" value="'+str(page)+'"><input type="hidden" name="action" value="remove"><input type="hidden" name="prefixes" value="'+e(n)+'"><label><input type="checkbox" name="confirm" value="yes" required> Confirm removal</label><button class="danger">Remove</button></form>'
        b+='</td></tr>'
    if not all_rows:b+='<tr><td colspan="2">No manual destinations saved.</td></tr>'
    b+='</tbody></table></div><nav class="manual-pages" aria-label="Manual destination pages">'
    b+=('<a href="'+page_link(page-1)+'">Previous</a>' if page>1 else '<span class="disabled">Previous</span>')
    b+='<span>Page '+str(page)+' / '+str(pages)+' · '+str(first+1 if all_rows else 0)+'–'+str(min(first+PAGE_SIZE,len(all_rows)))+' of '+str(len(all_rows))+'</span>'
    b+=('<a href="'+page_link(page+1)+'">Next</a>' if page<pages else '<span class="disabled">Next</span>')
    return b+'</nav></div><p class="footnote">Removing a manual entry does not remove coverage supplied by an automatic API or the port policy. Private, protected, server and broader-than-/16 networks are refused. The feed refreshes automatically.</p></section>'
def change(s,fields):
    if not s[2]:raise PermissionError('OWNER_REQUIRED')
    base={'csrf','action','prefixes','confirm'}
    if set(fields) not in (base,base|{'page'}) or fields['confirm']!='yes':raise ValueError('INVALID_FIELDS')
    if 'page' in fields:
        if fields['action']!='remove':raise ValueError('INVALID_FIELDS')
        page_number(fields['page'])
    with cfg.locked(create=True):
        old=manual.read()
        # A duplicate-only submission is a no-op even if telemetry is stale.
        r=report()
        auto=r['manual']['automatic_destinations'] if r else None
        new=manual.change(old,fields['action'],fields['prefixes'],ENDPOINT,auto)
        if new==old:return 'No new address coverage; duplicates skipped.'
        cfg.atomic(manual.PATH,new)
    return 'Saved. Automatic feed and router synchronization pending.'
