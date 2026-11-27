"""R47 durable per-router policy reconciliation core. No live adapter bundled.
A driver must independently implement exact ownership and idempotent readback.
The coordinator never assumes a successful write from a timeout or exception.
"""
import hashlib, ipaddress, json, sqlite3, re
from contextlib import closing
from functools import lru_cache
import feed_policy
from enrollment import address, public_key
from feed_policy import net4

GATEWAY='10.253.246.1/32'
LIMIT=150 # software capacity; real fleet qualification required
MAX_PREFIXES=128

class ReviewRequired(ValueError): pass

def canonical(items):
    # Pure calculation only: do not cache live readback or authorization.
    # Use exact immutable string inputs and current protected network policy.
    values=tuple(items)
    if len(values)<=256 and all(type(x) is str and len(x)<=64 for x in values):
        protected=feed_policy.PROTECTED
        if type(protected) is tuple:
            return _canonical_cached(values,protected,net4)
    return _canonical_compute(values,net4)

@lru_cache(maxsize=64)
def _canonical_cached(values,protected,validator):
    return _canonical_compute(values,validator)

def _canonical_compute(items,validator):
    nets=[validator(x) for x in items]
    # Preserve individual route objects during drain, including overlapping
    # old/new prefixes; the desired snapshot itself is canonical/collapsed.
    out=tuple(str(n) for n in sorted(set(nets),key=lambda n:(int(n.network_address),n.prefixlen)))
    if len(out)>MAX_PREFIXES or len(','.join((GATEWAY,*out)).encode())>3500:
        raise ReviewRequired('ROUTE_OR_API_WORD_LIMIT')
    if sum(n.num_addresses for n in ipaddress.collapse_addresses(nets))>65536:
        raise ReviewRequired('ADDRESS_LIMIT')
    return out

def binding(row):
    ip=address(row['ip']); key=public_key(row['public_key'])
    return hashlib.sha256((ip+'\n'+key).encode()).hexdigest(),ip

def inventory(snapshot,managed,now):
    """Match actual R25 status and R18 safe metadata; no secrets required.
    No API access to unregistered or waiting peers. A real driver must also
    check the vault's public-key/generation binding and actual RouterOS identity.
    """
    rows=snapshot['rows']; managed=list(managed)
    if len(rows)>LIMIT or len(managed)>LIMIT:raise ReviewRequired('R25_ROLLOUT_LIMIT')
    ids=set(); names=set(); ips=set(); keys=set(); result=[]
    indexed={}
    for r in managed:
        n=r['name'].casefold()
        if n in indexed:raise ReviewRequired('DUPLICATE_MANAGED_NAME')
        indexed[n]=r
    for r in rows:
        bid,ip=binding(r); n=r['name'].casefold()
        if bid in ids or n in names or ip in ips or r['public_key'] in keys:raise ReviewRequired('DUPLICATE_PEER')
        ids.add(bid);names.add(n);ips.add(ip);keys.add(r['public_key'])
        m=indexed.get(n);status='WAITING'
        if m and m['ip']!=ip:status='BINDING_REVIEW'
        elif m and not str(m['version']).startswith('7.'):status='VERSION_UNSUPPORTED'
        elif m and r['state']=='Recent handshake' and m['state']=='API verified' and 0<=now-m['checked']<=180:status='CANDIDATE'
        result.append(dict(binding=bid,ip=ip,name=r['name'],status=status))
    return result

def plan(old_admit,old_routes,desired,*,drained=False):
    old_admit=canonical(old_admit);old_routes=canonical(old_routes);desired=canonical(desired)
    if not set(old_admit)<=set(old_routes):raise ReviewRequired('INCONSISTENT_OLD_STATE')
    # Exact-prefix equality is intentional: split/merge changes may remove
    # admission temporarily, but never cause an existing marked flow to switch.
    retained=canonical(set(old_admit)&set(desired))
    union=canonical(set(old_routes)|set(desired))
    final_routes=desired if drained else union
    steps=[]
    if old_admit!=retained:steps += [('router_admit',retained),('host_admit',retained)]
    if union!=old_routes or not old_routes:
        steps += [('stage_routes',union),('verify_routes',union)]
    if desired!=retained or not old_routes:
        steps += [('host_admit',desired),('router_admit',desired)]
    if final_routes!=union:
        # Adapter must independently prove zero existing marked connections
        # immediately before pruning, while new admission is fenced. This flag
        # alone is NOT proof. Driver must refuse or defer if not drained.
        steps += [('prune_if_drained',final_routes)]
    # Renewal is a separate exact readback operation; do not rebuild unchanged policy.
    steps += [('renew_and_verify',desired)]
    return steps,final_routes

class Journal:
    """One per-router in-flight revision. SQLite commits before external side effects.
    Intent ambiguity always blocks further updates; recovery is conservative and
    requires a driver with separately verified close/readback capabilities.
    Single process writer required (service lock to be supplied by real integration).
    """
    def __init__(self,path):
        self.path=path
        with self.db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS peer(id TEXT PRIMARY KEY,ip TEXT UNIQUE NOT NULL,rev TEXT NOT NULL,admit TEXT NOT NULL,routes TEXT NOT NULL,status TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS tx(id TEXT PRIMARY KEY,rev TEXT NOT NULL,desired TEXT NOT NULL,routes TEXT NOT NULL,steps TEXT NOT NULL,cursor INTEGER NOT NULL,intent INTEGER NOT NULL,status TEXT NOT NULL)')
    def db(self):
        class Context:
            def __init__(self,p):self.p=p
            def __enter__(self):
                self.c=sqlite3.connect(self.p,timeout=5,isolation_level=None)
                self.c.execute('PRAGMA synchronous=FULL');self.c.execute('BEGIN IMMEDIATE');return self.c
            def __exit__(self,t,v,tb):
                try:self.c.execute('ROLLBACK' if t else 'COMMIT')
                finally:self.c.close()
        return Context(self.path)
    def state(self,bid):
        with self.db() as d:
            r=d.execute('SELECT ip,rev,admit,routes,status FROM peer WHERE id=?',(bid,)).fetchone()
        if r is None:return None
        return dict(ip=r[0],revision=r[1],admit=tuple(json.loads(r[2])),routes=tuple(json.loads(r[3])),status=r[4])
    def prepare(self,bid,ip,desired,*,drained=False):
        if not re.fullmatch('[0-9a-f]{64}',bid):raise ReviewRequired('BINDING')
        ip=address(ip); desired=canonical(desired)
        rev=hashlib.sha256(json.dumps(desired,separators=(',',':')).encode()).hexdigest()
        with self.db() as d:
            if d.execute('SELECT 1 FROM tx WHERE id=?',(bid,)).fetchone():raise ReviewRequired('PENDING_TRANSACTION')
            p=d.execute('SELECT ip,admit,routes,status FROM peer WHERE id=?',(bid,)).fetchone()
            if p and (p[0]!=ip or p[3]!='READY'):raise ReviewRequired('BINDING_OR_REVIEW')
            if not p:
                if not desired:raise ReviewRequired('EMPTY_NEW_PEER_POLICY')
                if d.execute('SELECT count(*) FROM peer').fetchone()[0]>=LIMIT:raise ReviewRequired('R25_ROLLOUT_LIMIT')
                if d.execute('SELECT 1 FROM peer WHERE ip=?',(ip,)).fetchone():raise ReviewRequired('IP_REUSE_REVIEW')
                d.execute('INSERT INTO peer VALUES(?,?,?,?,?,?)',(bid,ip,'','[]','[]','READY'))
            steps,final=plan(json.loads(p[1]) if p else (),json.loads(p[2]) if p else (),desired,drained=drained)
            d.execute('INSERT INTO tx VALUES(?,?,?,?,?,?,?,?)',(bid,rev,json.dumps(desired),json.dumps(final),json.dumps(steps),0,0,'PENDING'))
        return rev
    def run(self,bid,driver):
        while True:
            with self.db() as d:
                r=d.execute('SELECT rev,desired,routes,steps,cursor,intent,status FROM tx WHERE id=?',(bid,)).fetchone()
                if not r:raise ReviewRequired('NO_TRANSACTION')
                rev,desired,routes,raw,cursor,intent,status=r;steps=json.loads(raw)
                if intent or status!='PENDING':raise ReviewRequired('AMBIGUOUS_OR_REVIEW')
                if cursor==len(steps):
                    d.execute('UPDATE peer SET rev=?,admit=?,routes=?,status=? WHERE id=?',(rev,desired,routes,'READY',bid));d.execute('DELETE FROM tx WHERE id=?',(bid,));return rev
                op,values=steps[cursor]
                d.execute('UPDATE tx SET intent=1 WHERE id=?',(bid,))
            # No live driver in this package. Must bind operation to the exact
            # managed peer, record resource ownership, and return verified True.
            try:
                if driver.apply_and_verify(bid,op,tuple(values)) is not True:raise ReviewRequired('READBACK_FAILED')
            except Exception:
                with self.db() as d:
                    d.execute("UPDATE tx SET status='REVIEW' WHERE id=?",(bid,));d.execute("UPDATE peer SET status='REVIEW' WHERE id=?",(bid,))
                raise ReviewRequired('STEP_UNVERIFIED') from None
            with self.db() as d:
                updated=d.execute('UPDATE tx SET intent=0,cursor=cursor+1 WHERE id=? AND intent=1 AND cursor=?',(bid,cursor)).rowcount
                if updated!=1:raise ReviewRequired('JOURNAL_DRIFT')
    def fence(self,bid,driver):
        """On restart or uncertainty, close *new* admission, never move old flows.
        No automatic resume/reopen or deletion on uncertain resource ownership.
        A real driver must retain established routes and verify actual closure.
        """
        with self.db() as d:
            if not d.execute('SELECT 1 FROM peer WHERE id=?',(bid,)).fetchone():raise ReviewRequired('UNKNOWN_PEER')
            d.execute("UPDATE peer SET status='REVIEW' WHERE id=?",(bid,))
            d.execute("UPDATE tx SET status='REVIEW' WHERE id=?",(bid,))
        # Try both sides even if one fails. Driver must not flush another peer.
        ok=[]
        for op in ('router_admit','host_admit'):
            try:ok.append(driver.apply_and_verify(bid,op,()) is True)
            except Exception:ok.append(False)
        if not all(ok):raise ReviewRequired('FENCE_UNVERIFIED')
        return 'FENCED_REVIEW'
