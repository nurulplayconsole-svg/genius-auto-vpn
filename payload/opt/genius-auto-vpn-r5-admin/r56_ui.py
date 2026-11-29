"""Authenticated read-only reporting and fixed owner pause/resume UI."""
import os,stat,json,html,time
from pathlib import Path
from datetime import datetime,timezone
from r56_control import binding,load
import r79_ui
import r73_ui
REPORT=Path('/var/lib/genius-auto-vpn-r56/status.json')
def e(x):return html.escape(str(x),quote=True)
def stamp(v):
    try:return datetime.fromtimestamp(v,timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (ValueError,TypeError,OverflowError):return 'Unknown'
def load_report(path=None):
    path=REPORT if path is None else path
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd) as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o027 or st.st_size>2*1024*1024:raise ValueError('Unsafe report')
            d=json.load(f)
        if d['schema']!=1 or not isinstance(d['summary'],dict):raise ValueError('Schema')
        return d
    except (OSError,ValueError,KeyError,TypeError):return None
def fresh(d,now=None):
    try:return d is not None and 0<=(time.time() if now is None else now)-d['summary']['updated']<=180 and d['summary']['status'] not in ('REVIEW',)
    except (KeyError,TypeError):return False
def headline():
    d=load_report()
    if not fresh(d):return 'Automatic routing · status stale or needs review'
    return 'Automatic routing · '+str(d['summary']['status'])
def unknown():return '<section><p class="warn">Routing report unavailable or stale. Last reported values are not proof of current routing. Check source status below.</p></section>'
def tile(k,v):return '<article><small>'+e(k)+'</small><strong>'+e(v if v is not None else 'Unknown')+'</strong></article>'
def count_value(v):
    return v if type(v) is int and v>=0 else None

def overview_versions(d,live,now=None):
    # Use the same identity-bound, live gate evidence as the Dashboard.
    # Never read the private v6 registry/journals from the panel process.
    now=time.time() if now is None else now
    tele_ok=isinstance(live,dict) and type(live.get('updated')) is int and 0<=now-live['updated']<=7 and isinstance(live.get('rows'),list)
    results={}
    for ver,ttl in (('7',180),('6',900)):
        s=(d or {}).get('summary',{}) if ver=='7' else (live.get('routing',{}).get('v6',{}) if tele_ok else {})
        if not isinstance(s,dict):s={}
        updated=s.get('updated')
        present=type(updated) is int and 0<=now-updated<=ttl
        rows=[r for r in live['rows'] if isinstance(r,dict) and str(r.get('version'))==ver] if tele_ok else []
        unavailable=not tele_ok or not present or bool(live.get('errors')) and not rows
        synced=None if unavailable else sum(r.get('routing')=='Synced' and r.get('vpn')=='Connected' and r.get('gate')=='Open' for r in rows)
        # A recent report can still be unusable (expired v6 lease, unknown
        # host gate or changing feed revision). Don't publish a false zero.
        if synced==0 and any(r.get('routing') in ('Report stale','Gate unknown','Unknown') for r in rows):
            synced=None
        results[ver]={'updated':updated,'status':s.get('status','Unknown') if present else 'Stale' if updated is not None else 'Unknown',
                      'synced':synced,'review':count_value(s.get('review')) if present else None,
                      'waiting':count_value(s.get('waiting')) if present else None}
    return results

def overview(d):
    live=r73_ui.load();versions=overview_versions(d,live)
    s=(d or {}).get('summary',{})
    def total(k):
        a=[v[k] for v in versions.values()]
        return sum(a) if all(type(x) is int for x in a) and not live.get('errors') else None
    b=(unknown() if not fresh(d) else '')+'<section><h3>Automatic routing policy</h3><div class="tiles">'
    b+=tile('Union prefixes',s.get('prefixes') if fresh(d) else None)
    b+=tile('IPv4 addresses',(d or {}).get('ipv4_addresses') if fresh(d) else None)
    b+=tile('Total live synced',total('synced'))+tile('Total review',total('review'))+tile('v7 unknown drain',s.get('unknown_drain') if fresh(d) else None)
    b+='</div><div class="tablewrap"><table><thead><tr><th>RouterOS</th><th>Last readback</th><th>Report status</th><th>Live synced</th><th>Review</th><th>Waiting</th></tr></thead><tbody>'
    def val(v):return e(v if v is not None else 'Unknown')
    for ver,x in versions.items():
        b+='<tr><td><b>v'+ver+'</b></td><td>'+e(stamp(x['updated']))+'</td><td>'+r73_ui.badge(x['status'])+'</td><td class="num">'+val(x['synced'])+'</td><td>'+val(x['review'])+'</td><td>'+val(x['waiting'])+'</td></tr>'
    if live.get('errors') or not live.get('updated'):
        note='<p class="warn">Live router telemetry is partial or unavailable. Totals may be unknown.</p>'
    else:note=''
    return b+'</tbody></table></div>'+note+'<p class="footnote">Shared automatic + manual IPv4 destination policy. Live synced = connected router with verified routing readback and open host gate; review/waiting = last worker report. Port-only traffic has its own Port Monitoring page.</p></section>'
def source_page(d):
    return overview(d)+r79_ui.status_section()
def prefix_page(d):
    b="" if d else unknown()
    if d:
        b+='<section><h3>Current merged destination prefixes</h3><p>Exact IP/CIDR union; not a list of IPs exclusively used by any particular app.</p><input class="search" data-filter="prefixes" placeholder="Search IP or prefix" aria-label="Search IP or prefix"><div class="tablewrap"><table><thead><tr><th>Destination IPv4 prefix</th></tr></thead><tbody id="prefixes">'
        b+=''.join('<tr><td>'+e(x)+'</td></tr>' for x in d.get('destinations',[]))+'</tbody></table></div></section>'
    return b
def history_page(d):
    b='<section><h3>Routing policy history</h3><p>Last 100 observed complete policy revisions since R56. A CIDR split or merge may change prefix rows without changing address coverage. These are feed revisions, not proof of every individual router write; see Router List for last readback.</p>'
    if not d:return b+'</section>'+unknown()
    if not fresh(d):b+='<p class="warn">Current report needs review or is stale.</p>'
    for h in d.get('history',[]):
        b+='<article><h3>'+e(stamp(h['updated']))+' · '+('Starting snapshot' if h.get('initial') else 'Policy change')+'</h3><p>Prefixes: '+e(h['count'])+' · Added rows: '+e(len(h['added']))+' · Removed rows: '+e(len(h['removed']))+'</p>'
        if h['added']:b+='<p>Added: '+e(', '.join(h['added']))+'</p>'
        if h['removed']:b+='<p>Removed: '+e(', '.join(h['removed']))+'</p>'
        b+='</article>'
    return b+'</section>'
