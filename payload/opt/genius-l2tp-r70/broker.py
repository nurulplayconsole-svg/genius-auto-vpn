"""Owner-panel private socket. No shell, arbitrary IP, API command or credential read."""
import json,os,pwd,re,socket,struct,sys,time
from pathlib import Path
import fleet as f
def handle(d):
    # Only idempotent read operations may wait/retry a busy fleet lock.
    if d not in ({'op':'status'},{'op':'summaries'}):
        return handle_once(d)
    end=time.monotonic()+8
    while True:
        try:return handle_once(d)
        except BlockingIOError:
            if time.monotonic()>=end:raise
            time.sleep(.12)
def handle_once(d):
    if not isinstance(d,dict):raise ValueError('REQUEST')
    op=d.get('op')
    with f.lock():
        state=f.load();f.ready_secrets(state)
        if d=={'op':'status'}:return f.status(state)
        if d=={'op':'summaries'}:return f.summaries(state)
        if set(d)=={'op','name'} and op=='issue':
            f.attest();return f.issue(state,d['name'])
        if set(d)=={'op','name'} and op=='forget':
            r=f.find(state,d['name']);f.need(r and 'api' in r,'NOT_SAVED')
            f.need(not (f.STATE/('route71-'+str(r['slot'])+'.json')).exists(),'OWNED_ROUTING_REVIEW_REQUIRED')
            r.pop('api');f.dump(state);return {'forgotten':True}
        if set(d)=={'op','name','username','password','port'} and op in ('probe','save'):
            r=f.find(state,d['name']);f.need(r is not None,'ROUTER_UNKNOWN')
            links=f.refresh(state)
            args=(r,d['username'],d['password'],d['port'],links)
            return f.probe(*args) if op=='probe' else f.save(state,*args)
        if set(d)=={'op','name','action'} and op=='control' and d['action']=='cancel-vpn':
            r=f.find(state,d['name']);f.need(r and r['control']=='active' and not r.get('api') and f.peer(r['slot']) not in f.live_links(state),'VPN_IN_USE')
            r['control']='revoked';f.dump(state);f.sync_secrets(state);f.refresh(state)
            return {'control':'revoked'}
    raise ValueError('REQUEST')
def recv(c):
    raw=bytearray()
    while b'\n' not in raw:
        x=c.recv(4096)
        if not x or len(raw)+len(x)>8192:raise ValueError('request')
        raw.extend(x)
    head,tail=raw.split(b'\n',1)
    if tail:raise ValueError('request')
    return json.loads(head)
def send(c,d):
    raw=json.dumps(d,separators=(',',':')).encode()+b'\n'
    if len(raw)>131072:raise ValueError('response')
    c.sendall(raw)
def main():
    if os.geteuid()!=0 or os.environ.get('LISTEN_PID')!=str(os.getpid()) or os.environ.get('LISTEN_FDS')!='1':raise ValueError('socket activation')
    uid=pwd.getpwnam('geniusautovpn5').pw_uid
    with socket.socket(fileno=3) as s:
        while True:
            c,_=s.accept()
            with c:
                c.settimeout(5)
                d=None
                try:
                    _,peer,_=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if peer!=uid:raise PermissionError('peer')
                    d=recv(c)
                    send(c,{'ok':True,'data':handle(d)})
                except Exception as e:
                    if d in ({'op':'status'},{'op':'summaries'}):
                        reason=str(e)
                        reason=reason if re.fullmatch('[A-Z][A-Z0-9_]{0,80}',reason) else type(e).__name__
                        print('R71_BROKER_READ_REJECT='+reason,flush=True)
                    try:send(c,{'ok':False})
                    except OSError:pass
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except Exception:sys.exit(1)
