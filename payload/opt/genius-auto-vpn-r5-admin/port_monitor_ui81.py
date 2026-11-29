"""Read-only authenticated port-policy monitoring page."""
import json,os,stat,time,html
from pathlib import Path
import r73_ui as ui
REPORT=Path('/var/lib/genius-r73-telemetry/ports81.json')
from port_config81 import PORTS,current_ports,append,BLOCKED,MAX_EXTRA
ACTIONS=('NEW','OUT','BACK','NAT')
def integer(x):return type(x) is int and 0<=x<=2**64-1
def load():
    try:
        with os.fdopen(os.open(REPORT,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'r') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o027 or st.st_size>65536:raise ValueError('FILE')
            d=json.load(f)
        if d['schema']!=1 or not integer(d['updated']) or not 0<=time.time()-d['updated']<=40 or not isinstance(d['ports'],list) or not set(PORTS)<=set(d['ports'])<=set(current_ports()) or d['ports']!=sorted(set(d['ports'])):raise ValueError('SCHEMA')
        if d['enabled'] is not None and type(d['enabled']) is not bool:raise ValueError('MARKER')
        if set(d['versions'])!={'6','7'}:raise ValueError('VERSIONS')
        for v in d['versions'].values():
            for k in ('ready','out_bps','back_bps','counter_updated'):
                if v.get(k) is not None and not integer(v[k]):raise ValueError('COUNT')
            if v['ready'] is not None and v['ready']>150:raise ValueError('READY')
            f=v['flows']
            if f is not None:
                if set(f)!={str(p) for p in d['ports']}:raise ValueError('PORTS')
                if any(set(x)!={'tcp','udp'} or not all(integer(q) for q in x.values()) for x in f.values()):raise ValueError('FLOWS')
            c=v['counters']
            if c is not None:
                if set(c)!=set(ACTIONS):raise ValueError('COUNTERS')
                if any(set(x)!={'packets','bytes'} or not all(integer(q) for q in x.values()) for x in c.values()):raise ValueError('COUNTERS')
        return d
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return {'updated':None,'enabled':None,'versions':{}}

def fmt(n):
    return '—' if n is None else f'{n:,}'
def total(*items):
    return sum(items) if all(integer(x) for x in items) else None
def traffic(n):
    if n is None:return '—'
    for scale,unit in ((10**12,'TB'),(10**9,'GB'),(10**6,'MB'),(1000,'KB'),(1,'B')):
        if n>=scale or scale==1:return f'{n/scale:,.2f} {unit}'
def count(v,p,proto):return (v.get('flows') or {}).get(str(p),{}).get(proto)
def sumflows(v):return sum(sum(x.values()) for x in v['flows'].values()) if v.get('flows') is not None else None
def cell(text):return '<td class="num">'+html.escape(str(text))+'</td>'
def badge(text,style='neutral'):
    return '<span class="badge '+style+'">'+html.escape(text)+'</span>'
def speed_snapshot(d):
    """Never describe an old counter or a reset as a current rate."""
    versions=[d.get('versions',{}).get(v,{}) for v in ('6','7')]
    now=time.time()
    stamps=[v.get('counter_updated') for v in versions]
    fresh=all(integer(t) and 0<=now-t<=4 for t in stamps)
    up=total(*[v.get('out_bps') for v in versions]) if fresh else None
    down=total(*[v.get('back_bps') for v in versions]) if fresh else None
    def volume(key):
        return traffic(total(*[(v.get('counters') or {}).get(key,{}).get('bytes') for v in versions])) if fresh else '—'
    live=up is not None and down is not None
    status=('Live · '+time.strftime('%H:%M:%S',time.gmtime(min(stamps)))+' UTC') if live else 'Waiting for live speed sample'
    return {'up':ui.fps(up),'down':ui.fps(down),'outbytes':volume('OUT'),'backbytes':volume('BACK'),'status':status,'live':live}

def form(s,notice=''):
    if not s[2]:return ''
    msg='<p role="status">'+html.escape(notice)+'</p>' if notice else ''
    return '<section><h3>Add VPN destination ports</h3><p>TCP + UDP · all eligible managed routers, including future routers. Existing ports are skipped automatically. New ports sync on the routing cycle. A router may briefly reconverge its port policy.</p>'+msg+'<form method="post" action="/port-add"><input type="hidden" name="csrf" value="'+html.escape(s[1],quote=True)+'"><label>Port numbers (comma separated)<input name="ports" maxlength="2048" required placeholder="12345, 23456"></label><label><input type="checkbox" name="confirm" value="yes" required> Route all matching destination-port traffic, regardless of app</label><button type="submit">Add ports</button></form><p class="footnote">Protected infrastructure ports are not accepted. Up to '+str(MAX_EXTRA)+' additional unique ports.</p></section>'
def page(d):
    try:configured=current_ports()
    except (OSError,ValueError,KeyError):return '<section class="warn">Port configuration requires review.</section>'
    v6=d['versions'].get('6',{});v7=d['versions'].get('7',{})
    flows6=sumflows(v6);flows7=sumflows(v7)
    ready=total(v6.get('ready'),v7.get('ready'))
    full=d.get('updated') is not None and all(v.get('flows') is not None and v.get('counters') is not None for v in (v6,v7))
    state='Enabled' if d.get('enabled') is True else 'Disabled' if d.get('enabled') is False else 'Unknown'
    b='<div class="tiles metrics">'+ui.metric('CONFIGURED PORTS','port-count',str(len(configured)),'IPv4 · TCP + UDP')+ui.metric('READY ROUTER LEASES','port-ready',fmt(ready),'v6 + v7 · host gate')+ui.metric('TRACKED CONNECTIONS','port-flows',fmt(total(flows6,flows7)),'Port-policy marks only')+ui.metric('PORT POLICY','port-enabled',state,'Automatic routing sync')+'</div>'
    sp=speed_snapshot(d)
    b+='<section><div class="section-head"><div><h3>Port-policy traffic</h3><p>Live samples of the existing forwarding counters. Upload = router to internet; download = replies to router.</p></div><span id="port-speed-live" class="badge '+('good' if sp['live'] else 'neutral')+'">'+html.escape(sp['status'])+'</span></div><div class="tiles metrics">' 
    b+=ui.metric('UPLOAD SPEED','port-up',sp['up'],'1-second sampling','upload')
    b+=ui.metric('DOWNLOAD SPEED','port-down',sp['down'],'1-second sampling','download')
    for key,label,ident in (('OUT','UPLOAD BYTES','port-outbytes'),('BACK','DOWNLOAD BYTES','port-backbytes')):
        b+=ui.metric(label,ident,sp['outbytes' if key=='OUT' else 'backbytes'],'Current kernel counter')
    b+='</div><div class="tablewrap"><table><thead><tr><th scope="col">RouterOS</th><th>Ready leases</th><th>Tracked flows</th><th>Upload packets</th><th>Reply packets</th><th>New admissions (packets)</th></tr></thead><tbody>'
    for ver,v,flows in ((6,v6,flows6),(7,v7,flows7)):
        c=v.get('counters') or {}
        b+='<tr><td><b>v'+str(ver)+'</b></td>'+''.join(cell(fmt(x)) for x in (v.get('ready'),flows,c.get('OUT',{}).get('packets'),c.get('BACK',{}).get('packets'),c.get('NEW',{}).get('packets')))+'</tr>'
    b+='</tbody></table></div><p class="footnote">Totals reset if the owned kernel rules are recreated. A dash means unavailable, not zero.</p></section>'
    if not full:b+='<p class="warn">Port telemetry incomplete or stale. Missing values are not zero.</p>'
    if d.get('updated') is not None:b+='<p><small>Sample UTC: '+time.strftime('%H:%M:%S',time.gmtime(d['updated']))+' · refreshes automatically</small></p>'
    b+='<section><div class="section-head"><div><h3>Destination port activity</h3><p>All '+str(len(configured))+' configured ports · tracked TCP/UDP connections · 10-second sampling</p></div><input class="search" data-filter="ports-live" placeholder="Search ports…" aria-label="Search ports"></div><div class="tablewrap"><table><thead><tr><th>Port</th><th>Policy</th><th>v6 TCP</th><th>v6 UDP</th><th>v7 TCP</th><th>v7 UDP</th><th>Total TCP</th><th>Total UDP</th><th>Activity</th></tr></thead><tbody id="ports-live">'
    for p in configured:
        a,b1,c,e=(count(v6,p,'tcp'),count(v6,p,'udp'),count(v7,p,'tcp'),count(v7,p,'udp'))
        tcp,udp=total(a,c),total(b1,e);n=total(tcp,udp)
        if p not in PORTS and not all(p in v.get('effective_ports',[]) for v in (v6,v7)):
            status=badge('Awaiting host sync')
        elif p not in PORTS and not all(v.get('router_sync') is True and d.get('ports')==list(configured) for v in (v6,v7)):
            status=badge('Awaiting router sync')
        else:status=badge('Synced · no recent sample') if p not in PORTS and n is None else badge('Unknown') if n is None else badge('Tracked','good') if n else badge('Idle · synced','good') if p not in PORTS else badge('Idle')
        b+='<tr><td><b>'+str(p)+'</b></td><td>'+badge('TCP + UDP')+'</td>'+''.join(cell(fmt(x)) for x in (a,b1,c,e,tcp,udp))+'<td>'+status+'</td></tr>'
    return b+'</tbody></table></div><p class="footnote">Tracked entries may remain during connection expiry or lease withdrawal. These are not concurrent calls, not per-port lifetime byte totals, and do not prove app identity. Traffic admitted by the original IP-prefix policy is not included here. No destination IPs are saved or displayed.</p></section>'
