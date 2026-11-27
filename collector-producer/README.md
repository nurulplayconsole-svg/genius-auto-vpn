# Optional separate collector producer (candidate, not yet deployed)
The existing Collector producer runs consented phone evidence reception, DNS
verification and the history endpoint. The routing host must not install that
whole unrelated Mobile VPN receiver. This relay projects the complete published
history API to just its IPs, using verified TLS and no customer/phone metadata,
and writes a timestamped snapshot to a private Cloud Storage object.

Only the designated live Collector producer should run this timer. If it
moves, transfer authority deliberately and revoke the old publisher account.
A dead producer stops creating new observations; it cannot be replaced by
a storage copy. The relay rejects future or more-than-600-second-old snapshots.
The existing R80 cache then uses its bounded last-good grace period; stale
collector destinations are eventually withdrawn, not silently refreshed.

The service unit assumes the candidate checkout's collector_publish.py and
payload/opt/genius-r79-sources/collector_bridge.py are installed in the same
relative layout under /opt/genius-r81-collector-relay. The root-only config
JSON has keys origin (the proven HTTPS /collector/history.json endpoint),
local_ipv4 (the producer's assigned IP for NAT hairpin avoidance, or null),
destination (https://storage.googleapis.com/BUCKET/OBJECT identifier).
The writer needs narrowly scoped IAM permissions for the designated object,
including object read/create/delete to replace it with generation preconditions.
The routing reader account needs read only. Neither requires a downloadable
service-account key. Do not grant a shared broad project role or make the
bucket public. GCE metadata credentials are accessible to VM processes, so
the VM identities must be narrowly scoped and trusted.

Before enabling the candidate unit, separately confirm origin read-only
mode, producer upload and readback, reader access/denial of writes, outage
expiry, authority handoff, and the existing R80 feed sync. No cloud resource
has been provisioned or service installed by this repository change.
