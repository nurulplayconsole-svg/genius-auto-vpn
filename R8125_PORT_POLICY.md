# R81.25: exact dynamic IPv4 destination-port policy — qualification only

Requested additive match: TCP and UDP destination ports
3478, 34784, 45395, 50318, 59234, 5222, 4244, 5223, 5228, 5242, 27526.
The application is irrelevant. Existing eligible feed destinations remain
routed. The new selector must never learn or store destination IP addresses.
Management, VPN transport, router-local networks and protected/foreign-specific
routes must not be captured. Existing IPv6 behavior is unchanged.

This branch is **not an installer or an activated feature**. The reference
classifier and tests define the exact desired behavior independently of
the deployed routers. On the current VPS, the read-only preflight checks
journal ownership and the current host prefix-gate dependency, without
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
