R81 OPSS failover mode V156 (OPSS v7 10.253.246.8 only)
Consent-bound ISP fallback instead of unconditional target failclosed drops.
Installer is based on the live V151 source hashes. It stages three exact
controller/reporter source files and creates an OPSS-only root authority marker
after verifying existing identity, original authorizations and source hashes.
Existing catalog polling (5s), batch expansion (600s), selector cap (9),
GENIUS priority, other routers and v6 are unchanged.
The current natural controller cycle applies the mode by disabling only the
exact journal-owned unconditional failclosed forward rules. Lease-dependent
marks, guards, NAT, primary WARP routes and distance254 backup blackholes
remain intact. When the authenticated WARP handshake is stale or endpoint
does not match, the controller disables selection marks and revokes leases,
retains exact static configuration and resumes on a healthy subsequent cycle.
On loss of controller connectivity, already configured dynamic leases expire
within their remaining TTL (maximum 900 seconds); no immediate failover
guarantee. Existing connections may need reconnect; no conntrack flush.
A healthy WireGuard handshake does not establish end-to-end service access.
ISP failover allows the actual ISP public IP to be exposed. No actual client
egress or live outage verification has been performed.
Install on root VPS:
python3 -B /root/R81_OPSS_FAILOVER156.py --apply --accept-isp-ip-exposure
Status: python3 -B /root/R81_OPSS_FAILOVER156.py --status
No VPN restart, forced routing cycle, router scheduler or other router changes.
Do not manually delete blackhole routes or remove the mode marker without
a reviewed mode migration. Backups created before source staging.
Test command from workspace root:
PYTHONPATH="$PWD/work/opss_failopen156:$PWD/work/opss_continuous:$PWD/work/deps" python3 -B -m unittest discover -s work/opss_failopen156 -q
Bundled local baseline dependencies and mocked RouterOS transport; no live credentials or production journals are required. V151 installer is retained only for regression and build reproducibility. V156 was verified by a new natural controller readback with ISP fallback enabled; end-to-end client traffic and simulated outage on the production router have not been verified. The release does not automatically deploy from GitHub.


Verification environment: Python 3.12.16, cryptography 50.0.0.
From this release directory, with the test dependency available, run
`./run-tests.sh`. This verifies the manifest and runs the local mocked suite.
Rebuild the exact original installer with
`python3 -B work/opss_failopen156/build_installer.py`.
No credentials, live journal files, deployment logs or checkpoint data are
included. This versioned package is not wired into the repository's default
installation entrypoint. The V156 installer remains a V151-baseline-only,
explicitly invoked deployment for the designated OPSS peer.

Independent release-layout regression: Ran 243 tests in 80.541s
Result: OK. All cases passed in a single run.
