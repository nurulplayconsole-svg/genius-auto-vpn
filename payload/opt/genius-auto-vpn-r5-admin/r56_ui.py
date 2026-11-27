"""Authenticated read-only reporting and fixed owner pause/resume UI."""
import os,stat,json,html,time
from pathlib import Path
from datetime import datetime,timezone
from r56_control import binding,load
import r79_ui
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
def overview(d):
    if not d:return unknown()
    s=d['summary'];b=(unknown() if not fresh(d) else '')+'<section><h3>Automatic routing policy</h3><p>Last v7 readback: '+e(stamp(s.get('updated')))+' · '+e(s.get('status','Unknown'))+'</p><div class="tiles">'
    for k,label in [('prefixes','Union prefixes'),('synced','v7 synced'),('review','v7 review'),('unknown_drain','Unknown drain')]:b+=tile(label,s.get(k))
    return b+tile('IPv4 addresses',d.get('ipv4_addresses'))+'</div><p>Shared API union, IPv4 TCP/UDP. See Dashboard for both versions.</p></section>'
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
