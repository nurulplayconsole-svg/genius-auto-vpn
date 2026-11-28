"""Private per-peer API transport, using existing R25 vault and WG binding.
Only fixed read queries exposed by the live audit. No network listener.
"""
import os, sys, time, json, socket, hashlib, re
from contextlib import contextmanager
from enrollment import GATEWAY
from reconcile import binding, inventory, ReviewRequired
import router_api as api
import ownership_read as rd
from write_probe import exchange
PANEL='/opt/genius-auto-vpn-r5-admin'
EXTRA={'ROUTE':',immediate-gw,scope,target-scope,inactive','MANGLE':',dst-address-list,src-address-list,routing-mark,new-packet-mark,dst-address-type','NAT':',dst-address-list,src-address-list','FILTER':',dst-address-list,src-address-list,routing-mark','RAW':',src-address-list,dst-address-list,comment,action'}
rd.QUERIES=tuple((k,c,p+EXTRA.get(k,'')) for k,c,p in rd.QUERIES)

def select(snap, rows, bid, now):
    candidates=[r for r in inventory(snap,rows,now) if r['binding']==bid]
    if len(candidates)!=1 or candidates[0]['status']!='CANDIDATE':raise ReviewRequired('PEER_NOT_READY')
    c=candidates[0]; p=[x for x in snap['rows'] if binding(x)[0]==bid]; r=[x for x in rows if x['name']==c['name']]
    if len(p)!=1 or len(r)!=1 or r[0]['peer']!=p[0]['public_key'] or r[0]['ip']!=p[0]['ip']:raise ReviewRequired('VAULT_BINDING')
    return p[0],r[0]

def libraries():
    if PANEL not in sys.path:sys.path.append(PANEL)
    import management as m, monitor_runtime as rt
    return m,rt

@contextmanager
def _bound(bid, staging=False, drain=False, review_store=None, production=None):
    if not re.fullmatch('[0-9a-f]{64}',bid):raise ReviewRequired('BINDING')
    m,rt=libraries()
    with rt.lock():
        v=rt.vault(); snap=rt.snapshot()
        with v.db() as c:rows=[dict(r) for r in c.execute('SELECT * FROM managed LIMIT 151')]
        p,r=select(snap,rows,bid,time.time())
        if m.binding(p)!=(r['name'],r['ip'],r['peer']):raise ReviewRequired('VAULT_BINDING')
        u,pw=json.loads(v.cipher.decrypt(r['nonce'],r['cipher'],m.aad(r['name'],r['ip'],r['peer'],r['port'],r['generation'])))
        m.validate_credentials(u,pw);port=api.api_port(r['port'])
        @contextmanager
        def session():
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
                s.settimeout(3);s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'g-auto-v7\0');s.bind((GATEWAY,0));s.connect((r['ip'],port))
                d=time.monotonic()+45
                api.exchange(s,['/login','=name='+u,'=password='+pw],d)
                i=api.exchange(s,['/system/identity/print','=.proplist=name'],d);a=api.exchange(s,['/system/resource/print','=.proplist=version,board-name'],d)
                if len(i)!=1 or len(a)!=1 or (i[0].get('name'),a[0].get('version'),a[0].get('board-name'))!=(r['identity'],r['version'],r['board']):raise ReviewRequired('IDENTITY_MISMATCH')
                yield s,d
        generation=hashlib.sha256(json.dumps([r[k] for k in ('name','ip','peer','port','generation','identity','version','board')],separators=(',',':')).encode()).hexdigest()
        if production is not None:
            from stage_transport import read_named_list
            from withdrawal_drain import read_managed_connections
            tag='g47-'+bid[:16]
            with session() as (s,_):
                def deadline():return time.monotonic()+45
                def read(keys):
                    keys=tuple(keys)
                    if not keys or len(set(keys))!=len(keys) or set(keys)-{k for k,_,_ in rd.QUERIES}:raise ReviewRequired('QUERY_NOT_ALLOWED')
                    return {k:rd.read_config(s,k,deadline()) for k in keys}
                def lists(name):
                    if name!=tag+'-dst':raise ReviewRequired('LIST_QUERY_NOT_ALLOWED')
                    return read_named_list(s,name,deadline())
                def connections():return read_managed_connections(s,tag,deadline())
                def call(w):
                    production(w,generation)
                    return exchange(s,w,deadline())
                yield p,snap['server_key'],read,call,lists,connections,generation
            return
        if review_store is not None:
            from router_plan import resources
            from active_review_transport import permit
            from stage_transport import read_named_list
            from withdrawal_drain import read_managed_connections
            from gate_attest import assert_closed
            tag=resources(bid,p['ip'],())['tag']
            with session() as (s,_):
                def deadline():return time.monotonic()+45
                def read(keys):
                    keys=tuple(keys)
                    if not keys or len(set(keys))!=len(keys) or set(keys)-{k for k,_,_ in rd.QUERIES}:raise ReviewRequired('QUERY_NOT_ALLOWED')
                    return {k:rd.read_config(s,k,deadline()) for k in keys}
                def read_list(name):
                    if name not in (tag+'-dst',tag+'-dst-b'):raise ReviewRequired('LIST_QUERY_NOT_ALLOWED')
                    return read_named_list(s,name,deadline())
                def connections():return read_managed_connections(s,tag,deadline())
                def call(w):
                    assert_closed()
                    permit(w,review_store.load(),bid,generation,tag)
                    return exchange(s,w,deadline())
                yield p,snap['server_key'],read,call,read_list,connections,generation
            return
        def read(keys):
            keys=tuple(keys)
            if not keys or len(set(keys))!=len(keys) or set(keys)-{k for k,_,_ in rd.QUERIES}:raise ReviewRequired('QUERY_NOT_ALLOWED')
            with session() as (s,d):return {k:rd.read_config(s,k,d) for k in keys}
        if drain:
            from withdrawal_drain import read_managed_connections
            from router_plan import resources
            tag=resources(bid,p['ip'],())['tag']
            def read_connections():
                with session() as (s,d):return read_managed_connections(s,tag,d)
            yield p,read_connections
            return
        if not staging:
            yield p,snap['server_key'],read
            return
        # Only the disabled staging driver uses these fixed commands. The
        # journal driver independently checks identity and object ownership.
        from router_plan import resources
        from stage_transport import allowed_command, read_named_list
        tag=resources(bid,p['ip'],())['tag']
        def call(words):
            allowed_command(words,tag)
            with session() as (s,d):return exchange(s,words,d)
        def read_list(name):
            if name not in (tag+'-dst',tag+'-dst-b'):raise ReviewRequired('LIST_QUERY_NOT_ALLOWED')
            with session() as (s,d):return read_named_list(s,name,d)
        generation=hashlib.sha256(json.dumps([r[k] for k in ('name','ip','peer','port','generation','identity','version','board')],separators=(',',':')).encode()).hexdigest()
        yield p,snap['server_key'],read,call,read_list,generation

def bound_reader(bid):return _bound(bid)
def bound_stager(bid):return _bound(bid,True)

def bound_drain_reader(bid):return _bound(bid,drain=True)

def bound_active_review(bid,store):return _bound(bid,review_store=store)

def bound_production(bid,permit):return _bound(bid,production=permit)

def prepare_saved(snap,rows,v,p):
    """Called under the short global monitor lock; no network access here."""
    m,_=libraries()
    peer,row=select(snap,rows,p['binding'],time.time())
    if m.binding(peer)!=(row['name'],row['ip'],row['peer']) or peer['ip']!=p['ip']:raise ReviewRequired('VAULT_BINDING')
    u,pw=json.loads(v.cipher.decrypt(row['nonce'],row['cipher'],m.aad(row['name'],row['ip'],row['peer'],row['port'],row['generation'])))
    m.validate_credentials(u,pw);port=api.api_port(row['port'])
    gen=hashlib.sha256(json.dumps([row[k] for k in ('name','ip','peer','port','generation','identity','version','board')],separators=(',',':')).encode()).hexdigest()
    # Keep credentials in process memory only, and only while needed.
    return peer,snap['server_key'],u,pw,port,(row['identity'],row['version'],row['board']),gen

@contextmanager
def bound_saved(bid,saved,permit):
    """Independent API session; per-router Store lock is held by the worker.
    No global lock during slow router I/O. Fixed identity/projection and journal
    authorization remain identical to the earlier production adapter.
    """
    from stage_transport import read_named_list
    from withdrawal_drain import read_managed_connections
    peer,server,u,pw,port,identity,gen=saved
    if binding(peer)[0]!=bid:raise ReviewRequired('SAVED_BINDING')
    tag='g47-'+bid[:16]
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(3);s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'g-auto-v7\0');s.bind((GATEWAY,0));s.connect((peer['ip'],port))
        d=time.monotonic()+15
        api.exchange(s,['/login','=name='+u,'=password='+pw],d)
        i=api.exchange(s,['/system/identity/print','=.proplist=name'],d);a=api.exchange(s,['/system/resource/print','=.proplist=version,board-name'],d)
        if len(i)!=1 or len(a)!=1 or (i[0].get('name'),a[0].get('version'),a[0].get('board-name'))!=identity:raise ReviewRequired('IDENTITY_MISMATCH')
        def read(keys):
            keys=tuple(keys)
            if keys==('NAT_FULL',):
                rows=exchange(s,['/ip/firewall/nat/print','?comment=GENIUS-R64-WG-MASQUERADE'],time.monotonic()+15)
                return {'NAT_FULL':[{k:v for k,v in r.items() if k not in ('bytes','packets')} for r in rows]}
            if not keys or len(set(keys))!=len(keys) or set(keys)-{k for k,_,_ in rd.QUERIES}:raise ReviewRequired('QUERY_NOT_ALLOWED')
            deadline=time.monotonic()+30
            return {k:rd.read_config(s,k,deadline) for k in keys}
        def lists(name):
            port='g8125-'+hashlib.sha256(('7:'+bid).encode()).hexdigest()[:12]+'-admit'
            if name not in (tag+'-dst',port):raise ReviewRequired('LIST_QUERY_NOT_ALLOWED')
            return read_named_list(s,name,time.monotonic()+30)
        def connections():return read_managed_connections(s,tag,time.monotonic()+20)
        def call(w):
            permit(w,gen)
            return exchange(s,w,time.monotonic()+15)
        yield peer,server,read,call,lists,connections,gen
