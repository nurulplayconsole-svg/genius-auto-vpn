"""Owner-only v6 fleet via fixed, credential-safe broker calls."""
import html,json,socket,re
SOCK='/run/genius-r70-v6.sock'
def call(d):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(60);s.connect(SOCK)
        s.sendall(json.dumps(d,separators=(',',':')).encode()+b'\n')
        b=bytearray()
        while b'\n' not in b:
            x=s.recv(4096)
            if not x or len(b)+len(x)>131072:raise ValueError('Invalid v6 broker response')
            b.extend(x)
        r=json.loads(b)
        if r.get('ok') is not True:raise ValueError('v6 operation rejected')
        return r['data']
def issue(n,op='issue'):
    if not isinstance(n,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,63}',n) or n!=n.strip():raise ValueError('INVALID_ROUTER_NAME')
    if op != 'issue':raise ValueError('Invalid operation')
    out=call({'op':op,'name':n})
    return single_block(out['commands'])
def single_block(cmd):
    # Preserve the exact three verified broker bodies within a single scope.
    # A failed precheck now prevents all subsequent configuration statements.
    if not isinstance(cmd,list) or len(cmd)!=3 or any(not isinstance(x,str) or not x.startswith('{\n') or not x.endswith('\n}') or len(x)>2500 or not x[2:-2].rstrip().endswith(';') for x in cmd):
        raise ValueError('Invalid command')
    merged='{\n'+'\n'.join(x[2:-2] for x in cmd)+'\n}'
    if len(merged)>2500:raise ValueError('Invalid command length')
    return [merged]
def snapshot():
    r=call({'op':'status'})
    if not isinstance(r,dict) or not isinstance(r.get('rows'),list) or len(r['rows'])>150:raise ValueError('Invalid v6 status')
    ns=set()
    for x in r['rows']:
        if not isinstance(x.get('name'),str) or x['name'].casefold() in ns or x.get('version')!='6':raise ValueError('Invalid v6 row')
        ns.add(x['name'].casefold())
    return r
def name_reserved(*names):
    return any(x['name'].casefold() in {n.casefold() for n in names} for x in snapshot()['rows'])
def view():
    try:return snapshot()
    except (OSError,ValueError,KeyError,TypeError):return None
def getrow(s,n):return next((r for r in s['rows'] if r['name'].casefold()==n.casefold()),None)
def api(op,d):
    if op not in ('probe','save'):raise ValueError('operation')
    return call({'op':op,'name':d['name'],'username':d['username'],'password':d['password'],'port':d.get('port') or '8728'})
def forget(n):return call({'op':'forget','name':n})
def summaries():return call({'op':'summaries'})
def render(s=None):
    if s is None:return '<section><h3>RouterOS v6</h3><p>Management broker unavailable. Routing remains separate.</p></section>'
    e=lambda x:html.escape(str(x),quote=True)
    b='<section><h3>RouterOS v6 · L2TP-only VPN status</h3><p>VPN connection does not authenticate the API. Select a connected v6 router on Add Router and enter your existing API account. Keep the API restricted to the VPN gateway, 10.253.247.1. Plain L2TP does not encrypt API traffic; use a dedicated restricted API account. Selected-destination routing starts automatically after VPN and saved API are verified. Review means no new host admission.</p><div class="tablewrap"><table><thead><tr><th>Router</th><th>VPN IP</th><th>VPN status</th><th>API</th><th>Routing</th></tr></thead><tbody>'
    for r in s['rows']:
        b+='<tr>'+''.join('<td>'+e(('Connected' if r.get(k)=='Recent handshake' else r.get(k,'Unknown')))+'</td>' for k in ('name','ip','state','api','routing'))+'</tr>'
    return b+'</tbody></table></div></section>'
def commands(cmd):
    if not isinstance(cmd,list) or len(cmd)!=1 or not isinstance(cmd[0],str) or not cmd[0].startswith('{\n') or not cmd[0].endswith('\n}') or len(cmd[0])>2500:
        raise ValueError('Invalid command')
    e=lambda x:html.escape(str(x),quote=True)
    return '<section><h3>Copy and paste once — L2TP VPN</h3><p>Copy the entire box, including the first and last braces, and paste it once into MikroTik Terminal. Wait for execution; stop on any error. Do not share this command or terminal echo. No API account, default route, or customer routing is configured by this command.</p><textarea readonly rows="16" style="width:100%">'+e(cmd[0])+'</textarea><p><a href="/vpn-status">Check VPN connectivity</a> · <a href="/routers">Add Router after connected</a></p></section>'

def control(n,action):
    if action not in ('pause','resume','retire','finalize','cancel-vpn'):raise ValueError('Invalid control')
    return call({'op':'control','name':n,'action':action})

