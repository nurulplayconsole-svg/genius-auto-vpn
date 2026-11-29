"""Owner-only manual destination changes through the same API feed union."""
import html,os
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
def controls(s,notice=''):
    d=config()
    b='<section><h3>Manual IP / Subnet Routing</h3><p>Save public IPv4 addresses or CIDR networks for all eligible managed routers. An IP without a mask is /32. Overlapping and duplicate entries are merged exactly; no extra addresses are inferred.</p>'
    if notice:b+='<p role="status">'+e(notice)+'</p>'
    if d is None:return b+'<p class="warn">Configuration unavailable.</p></section>'
    if s[2]:
        hidden='<input type="hidden" name="csrf" value="'+e(s[1])+'">'
        b+='<form method="post" action="/manual-prefix">'+hidden+'<input type="hidden" name="action" value="add"><label>IP addresses and CIDR subnets<textarea name="prefixes" rows="3" maxlength="2048" required placeholder="8.8.8.8, 9.9.9.0/24"></textarea></label><label><input type="checkbox" name="confirm" value="yes" required> Route the entire specified public IPv4 destinations via VPN</label><button>Add IP / Subnet</button></form>'
    b+='<div class="tablewrap"><table><thead><tr><th>Saved manual destination</th><th>Action</th></tr></thead><tbody>'
    for n in d['prefixes']:
        b+='<tr><td>'+e(n)+'</td><td>'
        if s[2]:b+='<form method="post" action="/manual-prefix">'+hidden+'<input type="hidden" name="action" value="remove"><input type="hidden" name="prefixes" value="'+e(n)+'"><label><input type="checkbox" name="confirm" value="yes" required> Confirm removal</label><button class="danger">Remove</button></form>'
        b+='</td></tr>'
    return b+'</tbody></table></div><p class="footnote">Removing a manual entry does not remove coverage supplied by an automatic API or the port policy. Private, protected, server and broader-than-/16 networks are refused. The feed refreshes automatically.</p></section>'
def change(s,fields):
    if not s[2]:raise PermissionError('OWNER_REQUIRED')
    if set(fields)!={'csrf','action','prefixes','confirm'} or fields['confirm']!='yes':raise ValueError('INVALID_FIELDS')
    with cfg.locked(create=True):
        old=manual.read()
        # A duplicate-only submission is a no-op even if telemetry is stale.
        r=report()
        auto=r['manual']['automatic_destinations'] if r else None
        new=manual.change(old,fields['action'],fields['prefixes'],ENDPOINT,auto)
        if new==old:return 'No new address coverage; duplicates skipped.'
        cfg.atomic(manual.PATH,new)
    return 'Saved. Automatic feed and router synchronization pending.'
