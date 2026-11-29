"""Compile R81 production intent from identity-bound, active routing journals.

This is a pure compiler, not an installer. An activation reconciler must prove
exact selector coverage, ordering, no preexisting accelerated bypass, a local
tunnel witness, and the complete new journal before enabling any rule.
"""
import hashlib
import ipaddress
import json
import re
from failover_lease_guard81 import rule_plan, need

MATCH = ("in-interface", "in-interface-list", "src-address",
         "dst-address-type", "protocol", "dst-port")

def canonical(prefixes):
    xs = list(ipaddress.collapse_addresses(ipaddress.IPv4Network(p) for p in prefixes))
    need(xs and all(x.prefixlen > 0 for x in xs), "FAILOVER_PREFIX_BOUNDS")
    return [str(x) for x in xs]

def port_set(value):
    result = set()
    for item in value.split(","):
        need(re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", item), "FAILOVER_PORT")
        a, *b = map(int, item.split("-"))
        z = b[0] if b else a
        need(1 <= a <= z <= 65535 and z-a < 100, "FAILOVER_PORT")
        result.update(range(a,z+1))
    return result

def owned_journal(j, version, identity, peer, targets, configured_ports):
    need(version in (6,7) and not j.get("pending"), "FAILOVER_BASE_PENDING")
    if version == 7:
        need(j.get("state") == "OWNED" and identity == j["binding"]+":"+j["generation"]
             and j["ip"] == peer, "FAILOVER_IDENTITY")
        base = [(x["kind"], x["fields"]) for x in j["objects"]]
    else:
        need(identity == hashlib.sha256(json.dumps(j["binding"],sort_keys=True).encode()).hexdigest()
             and peer == "10.253.247."+str(j["binding"][0]), "FAILOVER_IDENTITY")
        base = [(x["path"],x["row"]) for x in j["objects"].values()]
    p = j.get("port81") or {}
    need(p.get("phase") == "ACTIVE" and not p.get("pending")
         and p.get("version") == version, "FAILOVER_PORT_PENDING")
    prefix_routes = [f["dst-address"] for k,f in base if k in ("ROUTE","/ip/route/")]
    need(prefix_routes and set(targets) <= set(prefix_routes), "FAILOVER_PREFIX_ROUTE_GAP")
    prefix = []
    for k,f in base:
        if k not in ("MANGLE","/ip/firewall/mangle/"):
            continue
        if f.get("action") != ("mark-connection" if version==7 else "mark-routing"):
            continue
        prefix.append({a:f[a] for a in MATCH if a in f})
    ports = []
    for a in p["objects"]:
        f = a["fields"]
        if a["kind"] != "MANGLE" or f.get("action") != "mark-connection":
            continue
        need(a.get("row",{}).get("disabled","false") == "false", "FAILOVER_PORT_NOT_ACTIVE")
        need(f.get("dst-address-list") == p["tag"]+"-admit", "FAILOVER_PORT_LIST")
        ports.append({k:f[k] for k in MATCH if k in f})
    need(prefix and ports, "FAILOVER_EMPTY_SELECTORS")
    scopes = {}
    for s in ports:
        scope = (s["in-interface"],s["src-address"])
        scopes.setdefault(scope,{"tcp":set(),"udp":set()})[s["protocol"]].update(port_set(s["dst-port"]))
    required = set(configured_ports)
    need(required and all(all(x == required for x in protos.values()) for protos in scopes.values()),
         "FAILOVER_PORT_REVISION_MISMATCH")
    # A legacy interface-list is intentionally NOT guessed to be equivalent
    # to a previously proven LAN/source map. Preserve its original guard
    # selector, but require an independent exact topology proof at activation.
    legacy = any("in-interface-list" in s or "src-address" not in s for s in prefix)
    source_nets = canonical(src for _,src in scopes)
    need(not any(set(s)-set(MATCH) for s in prefix+ports), "FAILOVER_SCOPE")
    marks = [p["tag"]]
    if version == 7:
        marks.insert(0,j["tag"])
    plan = rule_plan(version,identity,peer,canonical(prefix_routes),canonical(p["coverage"]),
                     prefix,ports,source_nets,marks)
    plan["configured_ports"] = sorted(required)
    plan["prefix_count"] = len(prefix_routes)
    plan["legacy_scope_proof_required"] = legacy
    plan["activation"] = "BLOCKED_UNTIL_PRODUCTION_PROOFS"
    plan["required_proofs"] = [
        "fresh_router_local_tunnel_witness_independent_of_vps_heartbeat",
        "exact_owned_guard_and_fallback_rule_order",
        "no_selected_existing_fasttrack_or_hardware_bypass",
        "exact_legacy_scope_if_applicable",
        "durable_controller_projection_and_pending_recovery",
        "new_policy_guard_before_new_admission",
        "retire_pause_restore_and_future_enrollment",
    ]
    return plan

def decision(*,reverse_heartbeat,local_tunnel,controller_proven,misses):
    """Conservative WAN permission policy; UNKNOWN is never a down witness.

    This is a reference contract for a future on-router implementation,
    rather than a claim that this function is already running on RouterOS.
    """
    need(reverse_heartbeat in ("UP","DOWN","UNKNOWN") and
         local_tunnel in ("UP","DOWN","UNKNOWN") and
         type(misses) is int and misses >= 0, "FAILOVER_WITNESS")
    if reverse_heartbeat == "UP" or local_tunnel == "UP":
        return "VPN_ONLY"
    if controller_proven and reverse_heartbeat == local_tunnel == "DOWN" and misses >= 3:
        return "WAN_LEASE"
    return "BLOCK_WAN"
