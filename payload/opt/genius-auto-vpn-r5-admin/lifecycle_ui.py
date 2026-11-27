"""Owner-only metadata edits and cleanup requests. Never performs router or peer writes.
The enrolled name remains the immutable legacy binding (including credential AAD).
"""
import time
from enrollment import name, address, public_key

def init(c):
    c.execute('''CREATE TABLE IF NOT EXISTS lifecycle_meta(peer TEXT PRIMARY KEY, bound_name TEXT NOT NULL, ip TEXT NOT NULL, label TEXT NOT NULL COLLATE NOCASE UNIQUE, pending TEXT NOT NULL CHECK(pending IN ('','vpn_delete','router_delete')), rev INTEGER NOT NULL)''')

def binding(r):return (public_key(r['public_key']),name(r['name']),address(r['ip']))

def read(store,snap):
    if store is None:return {}
    with store.db() as c:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='lifecycle_meta'").fetchone():return {}
        rows=c.execute('SELECT peer,bound_name,ip,label,pending,rev FROM lifecycle_meta').fetchall()
    matched={binding(r) for r in snap['rows']}
    return {n:dict(label=l,pending=p,rev=v) for k,n,ip,l,p,v in rows if (k,n,ip) in matched}

def guard_name(store,n,except_peer=None):
    if store is None:return
    n=name(n)
    with store.db() as c:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='lifecycle_meta'").fetchone():return
        if c.execute('SELECT 1 FROM lifecycle_meta WHERE label=? COLLATE NOCASE AND (? IS NULL OR peer<>?)',(n,except_peer,except_peer)).fetchone():raise ValueError('Name reserved')

def change(store,actor,snap,d):
    n=name(d['name']); action=d['action']; label=name(d['new']) if action=='rename' else None
    if action not in ('rename','vpn_delete','router_delete','cancel'):raise ValueError('Invalid action')
    rev=d['revision']
    if not isinstance(rev,str) or not rev.isascii() or not rev.isdecimal() or len(rev)>9:raise ValueError('Invalid revision')
    hits=[r for r in snap['rows'] if r['name']==n]
    if len(hits)!=1:raise ValueError('Unknown binding')
    k,n,ip=binding(hits[0])
    with store.db() as c:
        c.execute('BEGIN IMMEDIATE');init(c)
        if not c.execute('SELECT 1 FROM admins WHERE name=?',(actor,)).fetchone():raise PermissionError('Administrator required')
        old=c.execute('SELECT bound_name,ip,label,pending,rev FROM lifecycle_meta WHERE peer=?',(k,)).fetchone()
        if old and old[:2]!=(n,ip):raise ValueError('Binding drift')
        old_label,pending,v=(old[2:] if old else (n,'',0))
        if v!=int(rev):raise ValueError('Stale revision')
        if action=='rename':
            if pending:raise ValueError('Cleanup pending')
            names={r['name'].casefold() for r in snap['rows'] if r['name']!=n}
            if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='enrollment_drafts'").fetchone():
                names.update(x[0].casefold() for x in c.execute('SELECT name FROM enrollment_drafts') if x[0]!=n)
            if label.casefold() in names or c.execute('SELECT 1 FROM lifecycle_meta WHERE label=? COLLATE NOCASE AND peer<>?',(label,k)).fetchone():raise ValueError('Duplicate label')
            old_label=label
        elif action=='cancel':
            if not pending:raise ValueError('No request')
            pending=''
        else:
            if pending or d.get('confirm')!='yes':raise ValueError('Explicit confirmation required')
            pending=action
        c.execute('INSERT INTO lifecycle_meta VALUES(?,?,?,?,?,?) ON CONFLICT(peer) DO UPDATE SET label=excluded.label,pending=excluded.pending,rev=excluded.rev',(k,n,ip,old_label,pending,v+1))
        c.execute('INSERT INTO audit VALUES(?,?,?,?)',(int(time.time()),actor,'lifecycle_'+action,n))
