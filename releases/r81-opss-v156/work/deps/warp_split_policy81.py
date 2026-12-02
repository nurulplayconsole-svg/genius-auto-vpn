"""Persistent explicit IPv4 split-egress policy; no discovery-based authorization."""
from dataclasses import dataclass
import ipaddress
import json
import re
import time

MAX_ROUTERS = 150
MAX_SELECTORS = 256
MAX_AGE = 120
MAX_LEASE = 600
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,128}")

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def integer(v, lo, hi, reason):
    need(type(v) is int and lo <= v <= hi, reason)
    return v

def ident(v):
    need(isinstance(v, str) and IDENT.fullmatch(v), "IDENTITY")
    return v

def public4(v):
    need(isinstance(v, str), "IP_TYPE")
    a = ipaddress.IPv4Address(v)
    need(str(a) == v and a.is_global and not a.is_multicast
         and not a.is_reserved and not a.is_unspecified, "IP_NOT_PUBLIC")
    return v

@dataclass(frozen=True, order=True)
class Selector:
    address: str
    protocol: str
    port: int
    @classmethod
    def parse(cls, d):
        need(isinstance(d, dict) and set(d) == {"address","protocol","port"}, "SELECTOR")
        need(isinstance(d["protocol"], str) and d["protocol"] in ("tcp","udp"), "PROTOCOL")
        return cls(public4(d["address"]), d["protocol"], integer(d["port"],1,65535,"PORT"))
    def doc(self):
        return dict(address=self.address,protocol=self.protocol,port=self.port)

@dataclass(frozen=True)
class Router:
    router: str
    binding: str
    enabled: bool
    selectors: tuple

@dataclass(frozen=True)
class Policy:
    revision: int
    routers: tuple
    def doc(self):
        return {"schema":1,"revision":self.revision,"routers":[
            {"router":r.router,"binding":r.binding,"enabled":r.enabled,
             "approved_destinations":[s.doc() for s in r.selectors]} for r in self.routers]}

def parse_policy(d):
    need(isinstance(d,dict) and set(d)=={"schema","revision","routers"}
         and type(d["schema"]) is int and d["schema"]==1,"POLICY_SCHEMA")
    rev=integer(d["revision"],1,2**63-1,"REVISION")
    need(isinstance(d["routers"],list) and len(d["routers"])<=MAX_ROUTERS,"ROUTER_CAPACITY")
    result=[]; seen=set()
    for r in d["routers"]:
        need(isinstance(r,dict) and set(r)=={"router","binding","enabled","approved_destinations"},"ROUTER_SCHEMA")
        key=ident(r["router"]); binding=ident(r["binding"])
        need(key not in seen and type(r["enabled"]) is bool,"ROUTER_DUPLICATE_OR_STATE")
        seen.add(key)
        ss=r["approved_destinations"]
        need(isinstance(ss,list) and len(ss)<=MAX_SELECTORS,"SELECTOR_CAPACITY")
        result.append(Router(key,binding,r["enabled"],tuple(sorted({Selector.parse(s) for s in ss}))))
    return Policy(rev,tuple(sorted(result,key=lambda r:r.router)))

@dataclass(frozen=True)
class Protected:
    observed_at: int
    prefixes: tuple
    ports: frozenset
    outer: frozenset
    @classmethod
    def parse(cls, d):
        need(isinstance(d,dict) and set(d)=={"observed_at","genius_prefixes","genius_ports","outer_endpoints"},"PROTECTED_SCHEMA")
        at=integer(d["observed_at"],0,2**63-1,"STAMP")
        for k,n in (("genius_prefixes",4096),("genius_ports",65535),("outer_endpoints",512)):
            need(isinstance(d[k],list) and 0<len(d[k])<=n,"PROTECTED_CAPACITY")
        prefixes=tuple(ipaddress.IPv4Network(n,strict=True) for n in d["genius_prefixes"])
        need(all(n.prefixlen>0 for n in prefixes),"DEFAULT_PREFIX")
        return cls(at,tuple(ipaddress.collapse_addresses(prefixes)),
                   frozenset(integer(p,1,65535,"PORT") for p in d["genius_ports"]),
                   frozenset(public4(a) for a in d["outer_endpoints"]))
    def conflict(self,s):
        if s.address in self.outer:return "TUNNEL_ENDPOINT"
        if s.port in self.ports:return "GENIUS_PORT"
        if any(ipaddress.IPv4Address(s.address) in n for n in self.prefixes):return "GENIUS_PREFIX"
        return None

@dataclass(frozen=True)
class Desired:
    router: str
    binding: str
    revision: int
    state: str
    valid_from: int
    valid_until: int
    eligible: tuple
    rejected: tuple

def compile_desired(policy,protected,*,router,binding,now=None):
    now=int(time.time()) if now is None else integer(now,0,2**63-1,"NOW")
    ident(router);ident(binding)
    r=next((r for r in policy.routers if r.router==router),None)
    state="UNCONFIGURED"; eligible=[]; rejected=[]
    if r:
        if r.binding!=binding:state="BINDING_REVIEW"
        elif not r.enabled:state="DISABLED"
        elif not 0<=now-protected.observed_at<=MAX_AGE:state="PROTECTED_POLICY_STALE"
        else:
            state="DESIRED_ONLY"
            for s in r.selectors:
                why=protected.conflict(s)
                if why:rejected.append((s,why))
                else:eligible.append(s)
    return Desired(router,binding,policy.revision,state,protected.observed_at,
                   protected.observed_at+MAX_AGE,tuple(eligible),tuple(rejected))

def canonical(policy):
    return (json.dumps(policy.doc(),sort_keys=True,separators=(",",":"))+"\n").encode()

def init_store(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS warp81_split_policy(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        revision INTEGER NOT NULL CHECK(revision>0), document BLOB NOT NULL)""")

def read_store(conn):
    init_store(conn)
    row=conn.execute("SELECT revision,document FROM warp81_split_policy WHERE singleton=1").fetchone()
    if not row:return None
    need(isinstance(row[1],bytes) and 0<len(row[1])<=8*1024*1024,"STORED_SIZE")
    policy=parse_policy(json.loads(row[1]))
    need(policy.revision==row[0] and canonical(policy)==row[1],"STORED_DRIFT")
    return policy

def replace_store(conn,document,*,expected_revision,owner):
    # Caller must authenticate owner and CSRF. Intent storage is not router authority.
    need(owner is True,"OWNER_REQUIRED")
    integer(expected_revision,0,2**63-2,"REVISION")
    new=parse_policy(document)
    need(new.revision==expected_revision+1 and not conn.in_transaction,"REVISION_OR_TRANSACTION")
    conn.execute("BEGIN IMMEDIATE")
    try:
        old=read_store(conn)
        need((old.revision if old else 0)==expected_revision,"REVISION_CONFLICT")
        conn.execute("""INSERT INTO warp81_split_policy VALUES(1,?,?)
            ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,document=excluded.document""",
            (new.revision,canonical(new)))
        need(read_store(conn)==new,"STORE_READBACK")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return new
