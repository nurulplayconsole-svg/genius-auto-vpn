# R81.25: exact dynamic IPv4 destination-port policy — qualification only

Requested additive match: TCP and UDP destination ports
88, 434, 3478, 3479, 3480, 3482, 3484, 3544, 4244, 5060, 5061, 5064, 5190, 5222, 5223, 5228, 5229, 5230, 5242, 5246, 5247, 5282, 5349, 5552, 6587, 7777, 8191, 8199, 8222, 8443, 8883, 9344, 9665, 9785, 27526, 34784, 35393, 35574, 36535, 40002, 40003, 40005, 40007, 40008, 40012, 40317, 41107, 41260, 41285, 43984, 45395, 46416, 47811, 48157, 49207, 49984, 50318, 50927, 51727, 53297, 54005, 54106, 55607, 56110, 57604, 57915, 59234, 60198, 60312, 62334, 63339.
The previous 107 unique ports minus the 36 explicitly removed ports leave 71 exact ports.
Explicitly removed: 20, 102, 119, 135, 139, 465, 521, 523, 527, 529, 530, 533, 536, 537, 538, 543, 554, 587, 595, 596, 597, 598, 599, 993, 995, 1080, 1400, 1433, 1434, 1883, 1900, 2197, 3128, 3386, 5445, 8000.
Ports 22, 53, 80, 443, 445, 500, 4500 and 8080 also remain outside this port selector.
Existing feed routing may still select the destination IPs of excluded ports.
The application is irrelevant. Existing eligible feed destinations remain
routed. The new selector must never learn or store destination IP addresses.
Management, VPN transport, router-local networks and protected/foreign-specific
routes must not be captured. Existing IPv6 behavior is unchanged.

This branch is **not an installer or an activated feature**. The reference
classifier and tests define the exact desired behavior independently of
the deployed routers. On the current VPS, the read-only preflight checks
journal ownership (including pre-R67 LAN-scope journals with verified owned
LAN mangle selectors) and the current host prefix-gate dependency, without
printing credentials, peer addresses, or packet data.

Before a production release:
- Extend the journaled v7 and v6 reconciliations, including new enrollments,
  disable/pause/retire, lease expiry, reboot/recovery and rollback. Use a
  policy-specific marked route; never replace the main WAN default route.
  WireGuard peer authorization needs a corresponding reviewed expansion.
- Extend the exact host-bound ready/armed admission and NAT/reply logic with
  original-direction port matching, and keep the existing prefix path intact.
- Update the v6 ingress fence and exclude port-only marked flows from
  acceleration until isolated real-packet and revocation tests pass.
- Test fresh unknown destinations and every exact port in both protocols,
  nonmatching ports, protected destinations, wrong ingress/peer, lease expiry,
  stale state, rollback and current/future router enrollment.
- Integrate with the pinned installer and encrypted recovery path only after
  migration/readback is proven. Do not run an existing installer on the source.

Local reference tests: `python3 -B -m unittest discover -s tests -p 'test_r8125_port_policy.py'`.
Source read-only preflight: `python3 -B source_port_preflight81.py`.

## Candidate host gate packet qualification

`r8125_port_gate.py` emits a same-table candidate with a separate port-only
conntrack mark, exact port set, protected network exclusions and separate
timed readiness. The existing IPv4 prefix and flowtable paths are unchanged.
`r8125_port_lab.py` loads the rendered original guards in fresh WireGuard and
L2TP namespaces, applies the candidate only there, and probes each selected
port over TCP/UDP to two isolated non-feed destinations. It verifies exclusion
from existing flowtable acceleration, unselected ports, protected destinations,
existing feed 8080 preservation, lease expiry, existing and new flow
revocation, and management access. No live router or firewall is mutated.
The host gate is **not yet integrated into the production ownership lifecycle**;
a lab PASS does not prove live RouterOS compatibility or activate the feature.

## R81.25B — live RouterOS topology readback and inert rule plan

R81.25A source acceptance returned 4 v7 / 2 v6 clean ownership journals.
The isolated WG and L2TP candidate host gate each returned 284 successful
selected-port probes, with denial, management, lease and revocation PASS.
Those completed packet tests are not repeated by this step.

The broad port policy needs proof beyond the old narrow prefix route check.
`source_port_router81.py` uses the installed identity-bound read-only API
connections, checks exact existing journal ownership, and obtains the real
LAN/WAN scope, local routes, foreign specific routes, and routing-rule
dependencies. It emits aggregate counts or sanitized review reasons only.
The v7 worker opens the existing encrypted managed SQLite vault in read-only
mode, uses a temporary root-owned script path and monitor credential, and
explicitly refuses every API write. The v6 reader uses live_links, not refresh.
It does not modify production services or configuration.

`r8125_router_intent.py` builds disabled resource intents in memory:
a dedicated mark and non-main table, restricted source/interface selectors,
exact 12-port-or-smaller chunks, port-only NAT for v7, and timed destination
admission coverage computed from static infrastructure exclusions only.
Existing prefix-path resources are untouched. Foreign policies are preserved
by conservative destination exclusions or source slices. RouterOS v7
FastTrack needs an independently verified exclusion of both owned marks;
no change to an existing unrelated marking policy is assumed safe. No
observed traffic destination is learned or stored, and no resource intent
is submitted on the live router. A successful topology report is not
production activation. Durable lease, lifecycle, restore, host guard and
rollback integration and an actual disabled-stage readback remain required.

### R81.25C — legacy LAN member compatibility

R81.25B qualified 3/4 v7 and 2/2 v6 routers; one v7 stopped at V7_SCOPE.
The legacy LAN list is not subject to the eight-interface R67 inferred
scope limit. Reconcile up to 128 configured legacy members, up to 64
positively proven L3 scope entries, with exact current interface and list
readbacks. Explicit invalid/disabled membership rows and positively proven
unnumbered bridge slaves are not treated as new routed ingress. The listed
bridge master itself must be proven; any WAN, management-tunnel or ambiguous
scope is still refused. UTF-8 interface names are accepted only as structured
API values, never shell or RouterOS CLI script text. The v7-only recheck
does not repeat the successful v6 RouterOS API or packet test.

### R81.25D — resolve actual legacy interface references

R81.25C still reported one V7_SCOPE_INTERFACE_NAME review. Read the complete
RouterOS interface name and internal ID inventory, verify the list membership
and interface inventories twice, and resolve an ID only when its exact
current interface exists. An absent hexadecimal internal ID is excluded
from *new* routed ingress, never removed from the existing router list.
Unknown non-ID names, unresolved live IPv4 address/bridge/DHCP references,
negation/ID-prefix selector names and actual control bytes still require
review. Exact UTF-8 names (including literal commas and non-ASCII spaces)
are structured single-value API attributes, not CLI script text; disabled
resource readback remains mandatory before production. Aggregate counters
report resolved IDs, orphans, inactive references and literal comma names.
VPS/firewall/router production configuration remains untouched.

### R81.25E — actual IPv4 interface and non-routed address references

R81.25D encountered two V7_ADDRESS_INTERFACE_UNRESOLVED reviews on routers
that previously planned successfully, and one V7_LAN_INTERFACE_REVIEW.
Retain unresolved address prefixes as protected destinations, without
claiming them as valid L3 source scopes. Read and compare the actual-interface
and invalid flags of address objects (including configured bridge-port
addresses that really belong to their bridge). If an unresolved prefix
overlaps the WAN next hop, require an independently resolved single egress.
Explicitly disabled/down legacy LAN members and loopbacks cannot currently
carry forwarded LAN ingress; their configured network exclusions remain.
Any active unproven interface is still refused, with sanitized type, state,
and L3/bridge counts in the review output. No addresses, interface names,
credentials, or live traffic are reported. The scope is read-only; no
production activation or successful final live result is asserted.


### R81.25F — protect legacy foreign WireGuard ingress

R81.25E restored planning for 3/4 v7 routers. The remaining legacy
LAN-list member is an enabled, running, unbridged `wg` interface with
one configured L3 address and no static subnet. Do not infer an ordinary
LAN from a foreign VPN interface. Exclude that legacy non-managed WG
member from the new port-only ingress selectors, while retaining its local
networks and foreign specific routes in destination protection. Do not
edit that interface, its peers, membership, routes, or existing prefix
routing. A legacy foreign WG with a static subnet or an explicit journal
scope still requires review; the managed VPN, WAN overlap, a bridge slave
with unresolved scope, or no remaining proven LAN source is never accepted
by this exception. Report the number of excluded foreign WG members.
This is LAN-only qualification, not a change to existing remote tunnel
traffic. No production mutation; previous v6 and packet passes retained.

### R81.25G — actual disabled RouterOS resource qualification

Source acceptance R81.25F passed all four v7 router plans (86 planned
resources, five source scopes); the previous v6 readback passed both routers
(30 planned resources, two scopes). No configuration had been changed.
The next explicit mode is:
```
python3 -B source_port_router81.py --disabled-stage
```
It adds and reads back only the compiled disabled route, mangle and NAT
resources, and a separate empty v7 table. All objects are removed again.
This is not a peer, FastTrack, lease, firewall or service activation.
The source still uses the exact bound existing RouterOS API and ownership
proof. All writes are constrained to the new tag and exact journaled
commands. Router ID from RouterOS acknowledgement is persisted before
checking the disabled fields; port range normalization is accepted only
if the exact selected set is equal. On API error a new bound connection
attempts cleanup. Unknown, enabled, changed, or foreign-referenced
objects are never blindly removed. A stale unresolved routing table
reference stops table creation. The disabled default route is added last
and removed first. The v7 per-router production journal lock is held so
the existing reconciler cannot edit the same router during staging;
if a sync tick overlaps, it may temporarily report a busy/review peer.
The v6 binding guard verifies registry generation and active authenticated
PPP ifindex. No existing resource may be changed; the original v7
ownership proof is rerun after cleanup, and the v6 fixed journal readback
is checked. A killed process can leave a disabled journal requiring
`--cleanup-stage` on the same source, once the router is reachable.
The current qualification does not verify marked-route activation or
change the live prefix/port host admission. Production integration is
still required and must not be inferred from this stage.

Successful exact generation/plan stages have a clean durable qualification marker.
Retrying the same bound plan reads back absence and skips previously completed writes.

### R81.25H — opt-in integration candidate, not a production release

R81.25G returned exact disabled-resource readback and cleanup on all six
actual routers (86 v7 resources + 30 v6 resources). There is no need to
repeat that stage or the prior packet lab. This candidate connects a
separate port journal, timed static admission, port-specific mark and
host gate to the v7/v6 synchronization code. It preserves the original
prefix gates, excludes port-only flows from acceleration, and leaves
the enable marker absent. The static coverage is computed from current
topology and exclusions, never learned from traffic.

The installer on the release branch is unchanged. Do not deploy the
candidate payload on the existing VPS until the installed source
controller and its dependencies have been checked against the exact
baseline; the live R77 service may differ from the target R81 controller.
Run only `python3 -B r8125_source_integration.py` for the next source check.
It compares read-only code fingerprints and service bindings, then tests
the **new** host ownership, ready lease renewal, prune and exact cleanup
in isolated namespaces using the source kernel. It does not repeat
RouterOS disabled-resource staging or the real-packet qualification.
No credentials are read or output. A kernel PASS is not live activation.
Migration and source-specific rollback, recovery enablement and the
production cutover/readback still require qualification.

### R81.25I — exact live-source adapter and supervised activation

R81.25H on the actual source kernel passed both v6 and v7 create, lease,
projection, withdrawal and cleanup checks. No old packet or disabled-stage
test is repeated. The user supplied exact live diffs; reconstructed source
SHA256 matches all three installed source files. Source overrides retain
the strict R53 recovery requirement, endpoint domain migration journal,
and R77.2 phone-pool-aware fingerprint plus source topology. The target
R81 controller remains distinct.

`source_port_activate81.py --apply` requires the ten exact hashes and
current six-router original routing, backs up code under a root-only
directory, stops only R55/R71 timer/R77 while swapping code, starts with
port policy disabled, verifies original routing, then creates the marker.
It waits for fresh v7/v6 controller reports, six active journal readbacks,
independent host leases and FastTrack reattachment. It reports live packet
counters separately (zero counters are not proof of application traffic).
A failed activation removes the marker and retains newer journal-capable
code until known resources are withdrawn and original routing verified.
The same pinned command with `--rollback` can resume rollback. A source
drift/precondition failure does not alter source files or services.

A successful readback is not an end-to-end claim about all customer apps.
New VPS installer promotion remains a separate release step after live
source success; no old installer or main branch is changed here.
