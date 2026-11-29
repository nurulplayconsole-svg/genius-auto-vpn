# GENIUS AUTO VPN — R81 standalone installer candidate

**Development checkpoint, not a production release.** Do not run this against an existing deployment. Do not use this repository as a dead-server recovery backup: it contains source code, not your encrypted registry or keys.

This candidate packages the current R80 router management and selected-destination routing source, with the permanent domain `bgp.geniusapps.store`. It removes the unrelated Mobile VPN host rules and uses the same private IPv4 pools.

## Components and current state

| Component | Setting |
|---|---|
| Admin panel | https://bgp.geniusapps.store (TCP 443) |
| Direct IP admin panel (R81.23+) | https://PUBLIC_IPV4:18644/login (TCP 18644; separate self-signed IP certificate) |
| ACME/redirect | TCP 80 |
| WireGuard v7 | UDP 51826; 10.253.246.0/24 |
| Plain L2TP v6 | UDP 1701; 10.253.247.0/24 |
| Router API | TCP 8728 over private tunnel only |
| Automatic routing | Existing R80 selected-destination routing and unified API registry |
| Live dashboard | R73/R74 telemetry and R80 UI |
| FastTrack | Normal path until isolated, kernel-specific safety qualification succeeds |
| Mobile VPN | Independent, not installed |

`payload/` contains 124 checked runtime templates (and a SHA-256 manifest). `render_payload.py` validates the manifest, renders the actual WAN/IP/user and independent collector URL, compiles Python files and generates the closed WireGuard guard and gate fingerprint (126 rendered files). `fresh_install.py` implements a candidate empty-fleet deployment, including packages, systemd units, private state, individual server keys, seed admin, three feeds, host guard, and ACME bootstrap and certificate renewal. There is no production apply mode.

The setup requests local mobile-number confirmation after private IAM authorization, and a new administrator username/password (minimum six characters; longer recommended). No OTP. The number is not a secure recovery credential; neither the actual number, backup credentials, tunnel keys, router registrations nor cloud tokens are included here.

## Tests

```sh
python3 -B -m unittest discover -s tests -v
```

94 local tests passed, including full payload rendering, source tamper detection, endpoint settings, manifest validation, host/ACME templates and mocked private IAM retrieval. These tests do not prove a running Ubuntu/VPN deployment.

## Private settings and provider prerequisites

`private_config.py` supports a private GCS JSON object using the GCE VM's service-account identity, with only object-read permission, or a pre-provisioned root-only file. Schema: schema=1, owner_phone (eight digits as a string), optional collector_url (defaults to https://cdn.geniusapps.store/collector/history.json), optional collector_mode (https by default or gcs-private-relay; relay requires its own explicit URL). The owner-confirmed direct HTTPS domain source is the default; GCS feed relay is optional and not required. The installer still rejects a Collector hosted on the new routing VPS itself. Do not commit this file. The bucket/object/service-account provisioning has not been performed. The captured Collector publisher is dependent on the separate authorized Mobile VPN observation receiver, not the routing daemon. The optional private GCS relay can isolate the transport: `collector_publish.py` checks the complete published history API over validated TLS and exports only the public IP list. A generation-conditional object write and readback is implemented. The reader uses narrowly scoped VM identity and sends only the bounded envelope to the existing isolated parser. Stale snapshots (over 600 seconds old) are reported as failed fetches, subject to the original bounded last-good cache. See `collector-producer/README.md`. The receiver itself must remain on a functioning separate producer VPS for continued new observations; the relay is not a replacement receiver. No cloud bucket/IAM, live producer timer, or endpoint migration is claimed here. The fresh host and cloud firewall must both allow the four public ports. The candidate applies only its own host firewall, not cloud-provider rules.

Plain L2TP and plain RouterOS API do not encrypt traffic or API credentials. Keep RouterOS API off the public WAN.

## Production release gates

- Provision private off-host recovery with authorized VM identity, including WireGuard server identity, peer mappings, L2TP credentials, API vaults, ownership journals and feed registry. Test a consistent restore without using the old VPS. This candidate currently initializes a new empty fleet.
- Verify independent collector availability; validate all three source responses.
- Test the fresh installer, systemd ordering, restart/reboot, actual certificate issuance/renewal, cloud firewall and rollback on a disposable Ubuntu 24.04 VPS. Do not point production DNS at an unqualified VPS.
- Qualify v6 DNS-to-IP endpoint updates and v7 domain endpoint re-resolution, then separately plan and test the existing routers' endpoint changes. The generated v7 command uses the domain; v6 remains numeric pending validation.
- Test actual v6/v7 onboarding, API writes, withdrawals, traffic counters, firewall gates, and call quality. Run the isolated directional fastpath safety suite on the target kernel; only attach if proven.
- Publish a pinned, integrity-checked one-command production release only after these gates pass.

No live server, RouterOS configuration, DNS record, cloud firewall, key or live backup was changed during this code checkpoint.

## Existing R80 Collector domain migration

`collector_domain_check.py` is a read-only live check for the existing R80 server. It attests the known R80 source, checks the new HTTPS domain as the actual unprivileged fetch user, compares both native parser results and checks the current source/cache identity. It does not edit the registry or restart anything. The later migration must preserve the native adapter and safe caching; editing only the URL through R80's generic UI is not equivalent.

`collector_domain_migrate.py --apply` performs that live migration only on the attested R80 baseline. It rechecks old/new native feed equality and exact current cached rows, locks out competing installers, lets an in-flight refresh finish, briefly pauses the web services, takes a root-only backup, changes the two registry adapters and the native Collector fetch URL, and changes only the registry URL/revision and corresponding cache fingerprint. It preserves the existing source ID, all other sources, cached data and last-success timestamp. It never writes the active policy, firewall, router or VPN configuration. A failed pre-commit write or web-health check restores the old files if there is no unexpected external drift. It then resumes the feed timer and waits for an ordinary refresh externally; a post-commit timer-start failure is a review condition, not permission to restore stale state. The user confirmed the live source migration and subsequent healthy 90-prefix three-source refresh; a transient v7 REVIEW subsequently returned to four synced and zero review.

## R81 recovery capture rehearsal

`recovery_snapshot.py --check` performs a local-only rehearsal as root on the existing server. It takes nonblocking shared-writer interlocks, uses SQLite's online backup API (including WAL contents), checks database integrity and the current WireGuard server identity and peer allocation, validates L2TP credentials against the active fleet, and detects concurrent state changes. The allowlist includes the management vault, enrollment databases, lifecycle and ownership journals, L2TP vault/fleet, source registry and optional history/traffic ledger. It omits kernel/session state, the host-specific firewall shape, current feed cache, and the separate Mobile VPN. Login sessions are deleted only in the in-memory database copy. It tests AES-256-GCM with an ephemeral RSA-3072 OAEP-SHA256 wrapping key, then exact in-memory readback. No recovery data or wrapping key is written, printed, uploaded, or committed. This does not yet preserve data off-host; the durable authorized backup channel and full new-host restore must still be implemented and qualified. Busy locks and transient state changes retry with bounded randomized delays (default 180 seconds), releasing all acquired locks between attempts and reporting only subsystem categories. Persistent contention and structural inconsistencies fail closed. The script never stops routing, VPN or panel services.

## R81.2 off-host backup candidate

The owner confirmed the live recovery capture rehearsal: four v7 reservations and managed routers, two v6 active/reserved routers, 20 files, encrypted roundtrip PASS. No production configuration writes.

Run `cloud_recovery_setup.py --project PROJECT_ID --project-number PROJECT_NUMBER --source-ip CURRENT_PUBLIC_IP` in the owner's authenticated Google Cloud Shell once. It identifies the one running source instance via its external IP and existing default service account/Pub/Sub scope. It asks for explicit confirmation and, only when the private installer settings do not exist, asks for the eight-digit owner mobile number without echo. It creates a dedicated nonpublic bucket, RSA-3072 software Cloud KMS key version 1, separate recovery service account, Pub/Sub topic and Cloud Storage subscription. Cloud usage can incur charges. It has no delete operation; exact existing resource shape is checked on rerun. It grants scoped source publish and bucket read roles, storage service-agent write/metadata roles, and the new recovery service account bucket read and KMS decrypt roles. No service-account key is generated. No instance, DNS, router or firewall configuration is altered by cloud setup. Project IDs are runtime parameters/VM metadata rather than committed private project identifiers.

On the existing source VPS run the hash-pinned `install_recovery_timer.py --apply` alongside the exact `recovery_snapshot.py` and `recovery_cloud.py`. It captures consistent state, encrypts entirely in memory for the provisioned public key, publishes to the private topic via VM identity and requires exact ciphertext readback from the private bucket before enabling only the new ten-minute backup timer. No existing services are restarted. Pub/Sub acceptance alone is not reported as backup success. Retry time and payload size are bounded. No automatic deletion/retention expiry is configured for stored snapshots so that the last backup can survive extended source downtime; storage usage grows. Protect the GCP account/project and KMS version from deletion. This protects against source VPS failure, not loss of the entire cloud project.

`recovery_cloud.py --restore-check` is a memory-only validation for a new authorized GCE VM in the same project, using the dedicated recovery service account and cloud-platform scope. It lists the private backups, validates the latest candidate, unwraps the data key using KMS with CRC32C verification, authenticates/decrypts the archive and checks all peer mappings. It cannot change live state. It has not yet been executed against live Cloud KMS or a disposable target VPS. Old and new publishers must be fenced before migration; the current backup config is bound to the old VM identity. Full restore integration, endpoint migration, FastTrack qualification and the normal one-command production release are still pending.

## R81.3 provider-independent recovery (supersedes the GCE-only setup for this deployment)

The owner will delete the entire original Google Cloud project/account. Do not provision the R81.2 bucket, KMS or Pub/Sub resources there. Those resources would be lost too.

`portable_recovery.py` implements a provider-independent offline archive using the already live-rehearsed consistent capture. It requires Python and the cryptography package, and uses no cloud API or network upload. Create a root-only recovery directory and capture with a new RSA-3072 key and AES-256-GCM encrypted archive. Verify byte-for-byte decryption in memory and exact on-disk ciphertext readback. It never modifies live routing or stops services. 103 local tests passed, including 9 portable recovery tests. Actual live capture and independent-machine validation remain to be performed.

On the source VPS, using the pinned scripts together:

```sh
python3 -B portable_recovery.py create
```

The printed paths identify `recovery-private.pem`, `recovery-public.pem` and `snapshot.json`. Copy the private key and encrypted snapshot off the original cloud onto independently controlled storage, keep them private (prefer separate protected storage for the private key), and check the snapshot digest. **The private key is an unencrypted bearer credential protected by file permissions; anyone who obtains it and a snapshot can recover the archived credentials.** Never publish it or paste it into a chat. No memorized recovery password is required when using this saved key file. Keep redundant private copies. The public key alone is harmless, and can encrypt future snapshots; it does not decrypt them.

Alternatively create the key pair directly on an independently controlled machine using `keygen --directory /absolute/private/directory`, copy only the public key to the source, and run `capture --public-key /absolute/path/recovery-public.pem --output /absolute/private/directory/snapshot.json`. Repeat with a new immutable filename to avoid overwriting the previous valid snapshot. On an independent machine (not the project being deleted), copy the two needed scripts and both the private key and encrypted snapshot into a private directory with files mode 0600. Verify:

```sh
python3 -B portable_recovery.py check --private-key /absolute/path/recovery-private.pem --snapshot /absolute/path/snapshot.json
```

A successful check proves decryption and structural validation of the captured data only, not a live restored deployment. No live restore, automatic external backup or encrypted backup upload is enabled by this release. An independently controlled storage destination and authorized transport must be chosen before setting up scheduled off-host backup. Retain the old VPS until off-host readback, test restoration, existing router domain endpoint compatibility, independent collector availability, and migration/cutover are verified. Do not put private keys or real router data in this public source repository.

## R81.4 fixed three-field confirmation

For future candidate installations the owner requests exact matching of the Qatar mobile number (8 digits), passport number (uppercase letters/digits), and Qatar ID number (11 digits). All three are required, with no normalization and no SMS OTP. No real personal identifiers or real derived verifier are committed. The new schema-2 private configuration stores a random salt and combined scrypt verifier, not the cleartext identifiers. It is still sensitive and must not be published. Since the identifiers may be guessable, they are **confirmation only**, not sufficient remote authorization for VPN/API credentials.

One-time enrollment on a trusted independently controlled server with a root-only directory: `python3 -B install_gate.py --init-private-config /absolute/private/directory/installer-settings.json`. It prompts privately twice, does not take values on the command line, refuses overwrite (0600 file). The fresh test installer accepts the authorized configuration through its existing `--config-file` or IAM path, and requires schema 2 and all three matches before installation. The old schema-1 reader remains available for legacy plans but cannot bypass the new install test gate. The public repo contains synthetic tests only. The actual owner values have not been provisioned, as the independent host/vault is not yet chosen. No remote verification endpoint or automatic off-host storage is active. The local confirmation checks cannot be used alone to release encrypted backup data or keys.

112 local tests passed, including all three mismatch cases, exact casing, private configuration guard and no legacy bypass. This is a code checkpoint, not an operational restore release.

## R81.5 independent GitHub ciphertext publisher

A separate private routing-only data repository, `nurulplayconsole-svg/genius-auto-vpn-dr-data`, must be owner-created and have a dedicated source deploy key with write access. No secrets or backups are stored in this public source repository. The publisher uses GitHub's pinned Ed25519 host key, disables other SSH identities and Git configuration, and creates a normal fast-forward commit from the remote main branch with only the encrypted snapshot and its integrity metadata. It independently clones the repository after the push and checks the exact SHA, ciphertext and metadata. It never checks out remote code. Git history retains earlier snapshots. The repository will grow over time and must remain private; never grant access to untrusted users or publish it.

`install_github_backup.py --apply --portable-directory /root/GENIUS_R81_PORTABLE.EXAMPLE` validates the existing portable ciphertext by decrypting in memory with the existing local private key, uploads only ciphertext, and enables a new 30-minute systemd timer only after exact remote readback. The timer captures fresh consistent snapshots using only the public recovery key; the source private key is not copied into the timer directory or uploaded. Initial success is not proof that the latest live state was captured: verify the first scheduled fresh snapshot too. No running VPN or routing service is restarted. Previous Google Cloud backup is not needed for this design.

**The recovery private key still needs independently protected off-host storage.** The data repository and its write deploy key are not a recovery key vault. Do not delete the old cloud until both data and key are recoverable, and the target restore and production cutover have been tested. The three-field confirmation alone cannot securely authorize release of archived credentials. GitHub account authentication or another independent trusted authorization mechanism is required for credential recovery. This release does not claim untested fresh or restored server production readiness.

## R81.6–R81.7: separate private key escrow and read-only recovery check

The initial recovery key is held as an encrypted Actions secret in the owner-controlled private repository `nurulplayconsole-svg/genius-auto-vpn-dr-escrow`, separate from the ciphertext-only data repository. Never publish either private repository. The provisioning script asks for a short-lived scoped fine-grained PAT once, stores the combined local identity verifier (not cleartext personal identifiers) with the recovery key, and requires explicit confirmation. Revoke the temporary token after success. The separate manual verification workflow has verified the exact expected RSA public fingerprint and identity schema.

For the independent restore-data rehearsal, `recovery_handoff.py request` generates a target-only ephemeral RSA-3072 key and a public request valid for 30 minutes in a root-only directory. The owner authenticates to GitHub and manually dispatches the escrow workflow with this request. That workflow seals the recovery bundle using RSA-OAEP/SHA-256 and AES-256-GCM bound to the exact target request, and emits only the encrypted handoff. The target validates the request, recovery fingerprint, three hidden identity fields, snapshot integrity and decrypted structural state. It never writes the archive's plaintext data or the escrow private key to disk. On successful checking it removes its ephemeral private key file. The local identity verifier is confirmation, not authorization to release the key; owner-authenticated GitHub dispatch remains required, with no OTP built into the installer.

`recovery_handoff.py check --directory /root/... --envelope-file /root/.../envelope.b64 --source-readonly` clones the data repository using the already provisioned source deploy key, without pushes, checkouts or production writes. This source rehearsal does not prove independent future-host repo access. On an authorized independent target use `--snapshot ... --manifest ...` instead of `--source-readonly`; its private data must be fetched using an independently authorized GitHub account or a separately scoped read credential. Remove expired ephemeral request directories after use. Successful checks prove recoverable data, not deployed services; no live restore, DNS cutover, endpoint migration or production installer qualification is claimed.

## R81.8 restore-state readiness (read only)

The owner confirmed the target-encrypted handoff and remote snapshot decryption rehearsal succeeded, and that the ephemeral receiving key was removed. This was a source-side read-only test using the existing source deploy key, not an independent new-host installation.

`restore_state.py --source-check --private-key /absolute/private/recovery-private.pem` verifies the latest private GitHub snapshot and its manifest, authenticates each archived v7 and v6 API credential using the associated vault key and exact runtime AAD, checks the v7 journal generation digest and v6 journal binding, validates the feed registry, and rejects unfinished legacy stage transactions. Preserves ordinary pending and dormant per-router journal entries for subsequent live ownership review, rather than guessing or clearing them. It computes an allowlisted target state plan including the destination ownership class and private mode. The old administrator database is deliberately excluded from this plan: initialize a new owner on the target instead. The script never writes the plan or plaintext credentials to disk or changes services, DNS, routing, FastTrack or firewall. It prints only aggregate counts and fixed result categories. Source validation is not target deployment validation. New-host materialization, independent repository authorization, service startup and live endpoint qualification remain necessary.

## R81.9 clean-target state materialization and management-only candidate

The owner confirmed the live R81.8 plan: four v7 registrations/vaults, two v6 registrations/vaults, six bound ownership journals, no pending or dormant journals, and three enabled sources.

`restore_materialize.py` is called after clean-host empty initialization and before application workers start. It validates the entire archive and every destination, checks the exact new-install marker, refuses existing/unexpected files, symlinks, hard-linked seeds, nonempty peer or staging databases and SQLite sidecars. Only known empty/generated seed files can be replaced. Additional allowlisted state is created without overwriting, with explicit private ownership/mode, fsync and byte-exact readback. The newly generated administrator database stays unchanged. Host status, firewall journals outside the allowlist, ephemeral leases, and old login sessions are not reactivated.

`restore_install.py --plan` and `--apply-management-test` are explicit **candidate** entry points for an independently authorized clean Ubuntu target with the encrypted snapshot, its manifest, the authorized recovery private key and private config already available as root-only inputs. The plan is read-only and validates rendered source adapters. Application additionally requires explicit confirmation that the former routing host is fenced/offline and the DNS points to this target. An older recovery point requires explicit acceptance. These inputs are not included in this public repository; the previous read-only escrow handoff is not silently repurposed as installation authorization. This is not the owner's final short command and does not require the owner to save files on their personal computer. Independent authenticated handoff-to-install integration remains to be completed.

The restore candidate uses the normal fresh-host package, systemd, TLS and state initialization path. It rebuilds the firewall for the new host and materializes the verified data. First feed fetch checks each enabled/disabled registry row and binds the fresh policy digest to the report. It verifies WireGuard key and exact allowed peer mappings and L2TP CHAP/guard. It deliberately leaves IPv4 forwarding off, a persistent default-drop forwarding perimeter with no exceptions, no routing workers, no recovery timer/gate socket, and no FastTrack. Only management services start; router-changing UI operations are not qualified. Live customer traffic activation, reboot and failover checks, endpoint conversion, independent target GitHub delivery, renewed backup publisher enrollment and real TLS/collector checks are outstanding. Do not use this candidate as a production cutover command.

160 local tests passed (including materialization, refusal and closed-forwarding checks). No source-host or router changes were performed in this checkpoint. Do not delete the old cloud account merely on the basis of this code or the previous data-only recovery checks.

## R81.10 owner-authorized one-command recovery candidate

The new target CLI uses a temporary root-only GitHub CLI device authorization
session. Authenticate as the owner (browser approval; no remembered PAT or
local backup file is requested). The independent private escrow workflow
accepts only the new installation-specific request type, checks the owner
and exact pinned workflow revision, and seals the recovery bundle to a
one-time target key. The three exact hidden identity values are a local
confirmation only. They never replace independent owner authentication.
The new target fetches both ciphertext and its manifest at one immutable
private data repository commit, validates/decrypts in memory, and rejects
unverified or changed recovery state. No old deploy private key is copied.

`target_install.py --plan` is the independent target plan; `--apply` is a
**clean-target candidate**, not a qualified production failover command.
It requires Ubuntu 24.04, a supported stable default route and a correctly
assigned public domain, independent Collector reachability, provider ingress,
source host confirmed fenced/offline, and a new panel administrator.
A stale backup needs explicit acceptance. All host packages, owned systemd
services, local firewall and ACME TLS setup are automated on the supported
clean host. It first restores management with customer forwarding closed.
After verified target credentials, it provisions a new repo-scoped write
deploy key through the authenticated GitHub owner session and reestablishes
30-minute encrypted backup. The first push refuses a moved backup commit.
The old data and key remain in separate private GitHub repositories.

A root-only activation timer starts normal routing workers with the closed
outer perimeter and waits for both fleets to complete the same current
feed revision with exact expected counts and zero review/unknown drain.
Only then is the dedicated outer forwarding perimeter opened atomically.
The R77 directional fastpath candidate re-runs isolated WireGuard/L2TP
TCP/UDP, revocation and target-withdrawal checks against the standalone
firewall on the new kernel; it derives its expected full forwarding
shape in a separate namespace, not from arbitrary live rules. It attaches
only after exact topology and rule checks. Known unsupported topologies
(including public addresses directly assigned on WAN in this R77 variant),
unexpected firewall changes or failed qualification remain on normal
routing. The monitor is an asynchronous fallback, not an atomic root
network-change interlock. Do not modify external firewall/routing rules
while accelerated.

The fresh v7 command targets the stable domain. The new v6 command candidate
resolves it to an IPv4 address and creates a per-slot scheduler restricted
to its named, commented, matching-user L2TP client. The scheduler's RouterOS
syntax and failover/re-enrollment behavior still require live device testing.
Existing v6 and v7 registrations are preserved but **their actual existing
router endpoint configurations have not been migrated**. Existing v7
ownership journals may also require exact endpoint reconciliation; never
clear journals or blindly overwrite live routers to make this pass.

Do not delete the source cloud account yet. New target boot, actual GitHub
CLI workflow/credential permissions, TLS, target router reconnection, routing,
FastTrack throughput and backup publication have not been proven on a real
new VPS. The Collector DNS name alone does not establish that its producer
will survive deletion of the old Google project; check the independent
producer. Provider-level security groups/firewalls are outside the host:
open the documented TCP 80/443/18644 and UDP 1701/51826 ingress on the target
provider before use if required. The installer does not possess arbitrary
cloud account credentials. Retain the previous verified backup and
source until end-to-end migration is qualified.

## R81.14-R81.15 domain continuity

Source live migration evidence: all four existing v7 peers and their ownership
journals were verified with the permanent hostname. Both existing v6 peers
received an exact owned `genius-r81-l2tp-dns-{slot}` scheduler via their existing
authorized API. Router readback showed enabled, run-count=1, and the expected DNS
success log for both. No tunnel service restart. These results prove execution
with the present A record, not re-resolution after a real server IP change.

The target enrollment template now uses the identical bounded scheduler event
and recurring midnight-based 1-minute schedule. It creates the scheduler before
starting the L2TP client. `source_v6_enrollment.py --apply` updates only the
attested source v6 command builder, briefly restarts its enrollment broker and
rolls back on failed health verification. No router write or tunnel/routing
restart. New enrollment commands retain the 2500-character panel limit.

Source state backup must be refreshed and checked after the v7 journal
migration. Source domain/HTTPS without a port and independent collector producer
are separate checks; actual target installation and migration are unqualified.

## R81.18: recovery planning before DNS cutover

The owner-authorized `--plan` flow can now rehearse snapshot recovery and
temporary payload rendering on a clean Ubuntu 24.04 VPS without changing or
resolving the production BGP DNS record. It derives the target public address
from verified provider metadata (existing GCE method) or a directly assigned
public WAN IPv4. Unsupported NAT without independently verified public IPv4
still fails closed. Existing host, route, port, restore and manifest checks
remain in effect. An authorized GitHub device session and encrypted recovery
handoff are still required. The bootstrap installs its prerequisite packages
on the test host; no production tunnel, routing service, backup publisher or
perimeter is activated by planning. Temporary rendered state is discarded.

`R81_INDEPENDENT_TARGET_PLAN_PASS` proves the explicitly scoped recovery
plan only. The output reports production DNS and live-source validation as
deferred, and production readiness and service activation as `NO`. The
configured feed URL is still validated and preserved, but the plan makes no
live feed DNS request. `--apply` retains the existing DNS/IP/AAAA and feed
checks and source-offline confirmation. This change does not modify any
Collector producer, endpoint, DNS, source registry, live router, or source VPS.
Real target qualification and approved cutover are still required; no source
cloud resource should be deleted based on a plan result.

## R81.19: encrypted fleet-continuity audit (source read-only)

`backup_domain_audit.py --source-check --private-key <existing-private-path>
--expected-v7 4 --expected-v6 2` verifies a fresh, exact remote encrypted
snapshot and checks coverage of all expected registered/managed peers. Each
v7 OWNED clean journal must contain the permanent domain, UDP 51826 and the
public identity derived from the archived WireGuard server key in both its
current and original peer objects. Each v6 active API-bound router must have
its clean recovery journal. The v6 on-router DNS scheduler is not part of the
server archive; this audit cannot prove its behavior after target IP change.
Missing, stale, pending, dormant or inconsistent state is REVIEW, not PASS.
Only aggregate counts and fixed diagnostic categories are emitted. The
existing local private-key path is used only on the authorized source; it is
not needed for independent GitHub escrow recovery on a new host. No router
API, production configuration, service, backup publisher, feed, or DNS
change is performed. This is additional archive evidence, not target live
qualification. The R81.18 target installer pin is unchanged.

## R81.20: actual archive materialization rehearsal, no activation

`restore_rehearsal.py --source-check --private-key <existing-private-path>
--expected-v7 4 --expected-v6 2` loads the fresh encrypted remote snapshot
using the existing source authorization and runs the exact target
`restore_materialize.materialize` function against synthetic empty seed
files in an isolated root-only temporary tree under /run. It requires
root-owned tmpfs and no active swap before decrypting; it disables process
core dumps. No decrypted archive is uploaded or intentionally written to
persistent disk. Normal completion and handled failures clean the private
tree; abrupt SIGKILL or power loss is not a normal cleanup guarantee.
The materializer verifies file bytes, ownership and mode, preserves the
synthetic new-admin database and excludes the old admin database. Actual
restored bytes are then independently re-read and checked for fleet
continuity. The temporary tree is removed before PASS is printed. No
live router, source configuration, service, feed, DNS or backup publisher
is modified or activated. No actual target software installation, account
creation, panel authentication, tunnel, or firewall is tested. The R81.18
installer pin is unchanged; new VPS live qualification remains mandatory.

## R81.21 — isolated shared-VPS/coexistence candidate

The previous `--plan` / `--apply` clean-host route is retained. Do not remove the
existing-Routing-Panel guard or install a duplicate identity on its source.
The new `install.sh --coexist-plan` first inventories the shared host without
running apt, changing a firewall, restarting a service, modifying DNS, or
publishing a backup. Existing **other** VPN interfaces, forwarding and TCP
80/443/18645 listeners are not in themselves grounds for refusing the shared
host. If the dedicated namespace is absent the result is a review, not a
deployment success. Do not bypass it by deleting old project files.

**Scope and required host-specific provisioning:** No generic automatic
takeover of an existing public listener, firewall, or other VPN is permitted.
The host owner must provision and verify the following on the actual target
before `--coexist-apply`. The installer does not do these host changes:

- Ubuntu 24.04/systemd, all required tools/dependencies already present
  (including python3-cryptography), kernel WireGuard and PPP support.
- A root-owned **dedicated** `genius-r81` network namespace at
  `/run/netns/genius-r81`, created and maintained by the active/enabled
  `genius-r81-netns.service`. It must be empty of other workloads, have only
  loopback and one dedicated veth WAN, unique private point-to-point addresses,
  default gateway, no overlapping routing pools, no forwarding initially,
  and no nftables tables. The host network is not the namespace.
- Root-owned, non-writable-by-others `/etc/netns/genius-r81/resolv.conf`
  containing only 1–3 reachable IPv4 nameservers; the directory contains
  only that file. The host's systemd-resolved loopback stub is not reused.
- Independently verified single public IPv4; shared-host forward ingress for
  UDP 1701 and 51826 and raw TCP 18644 to this namespace (must not conflict with other local
  listeners), egress/NAT and return traffic. Do not flush or replace existing
  firewall chains. Provider ingress and egress must be verified independently.
- Existing shared public HTTP frontend routes only
  `bgp.geniusapps.store` ACME HTTP-01 challenge requests to namespace TCP 80.
  Existing shared public TCP 443 frontend must route this domain via TLS
  SNI passthrough to namespace TCP 443, prepend PROXY v1 or v2, and originate
  from the namespace's private WAN gateway. Preserve every other domain,
  default SNI destination and existing service. The dedicated nginx trusts
  PROXY only from that gateway so per-client throttling is not collapsed
  onto the host proxy IP. Hairpin access from the namespace through the
  public IP is required for the nonce and login checks. No non-BGP frontend
  configuration is installed or reloaded by R81.21.

The host planner reports reserved port collisions and missing prerequisites,
not foreign firewall contents or credentials. Once the isolated network
exists, the existing owner-authorized encrypted restore plan runs inside it.
The candidate apply installs only Routing Panel files/unit definitions,
without invoking apt, masking the default nginx/xl2tpd services, writing a
host forwarding sysctl, reloading shared nginx, enabling global certbot
renewal or changing other projects. Every Routing Panel service (including
the periodic backup publisher, routing activation and dedicated certificate
renewal) is attached to the dedicated persistent network namespace, with
effective systemd property verification. Privileged network-mutating start/stop/reload commands
independently check that their execution namespace is not the host, including after reboot.
The actual long-running panel,
telemetry, enrollment and L2TP workers must attest their namespace. The WG,
PPP, nftables, conntrack and forwarding gates therefore remain independently
scoped. The original global-drop perimeter is confined to the isolated
network, not installed on the host. FastTrack is disabled until separately
qualified in this deployment shape.

The native `https://cdn.geniusapps.store/collector/history.json` feed may
resolve to the same public IP in coexistence mode only, using the original
TLS-pinned transport and exact native collector schema. The exception does
not authorize redirects, other URLs, private addresses, or routing the
public management address as a customer destination. The Collector project
itself is not modified.

As before: owner authentication, archive consistency, source fenced/offline,
latest snapshot, new admin, independent backup publication, all enabled feed
checks, trusted HTTPS, exact fleet sync and real router acceptance are
mandatory. The additional coexistence isolation and shared-host network
contract are **candidate code, not yet tested on a real shared VPS**.
No target VPS or host-side ingress integration has been provided, so a
read-only audit/review is not a claim that installation is immediately
possible, and no production-ready result is expected until live qualification.

## R81.22 — source acceptance and isolated shared-ingress rehearsal

R81.21 remains an unqualified target install candidate. R81.22 does not
install or migrate the new VPS. `shared_ingress81.py --wan ... --host-local
... --subnet ...` only renders an explicitly scoped shared-host NAT fragment
and HTTP-01/SNI integration fragments; validate actual ports, address,
subnet, host/foreign firewall, persistent namespace service and provider
ingress before applying anything. The source's existing routing/Nginx
configuration is not changed.

`source_acceptance81.py` is read-only on the current old source: it checks
trusted BGP HTTPS and renewal timer, current 4 v7 + 2 v6 telemetry (actual
VPN/API/sync/firewall and gate), exact current source policy/version and
existing directional FastTrack ownership/readback/counters. It emits
aggregate status rather than secrets, raw router rows or packet captures.
A flow-add rule counter is not an offload throughput measurement.

`r8122_lab.py` is a separate real-kernel rehearsal on the same old VPS:
only randomly named, isolated lab namespaces with temporary synthetic
certificates, ports and benchmark/private IPs. It uses actual nginx SNI
and PROXY-protocol/TLS, validates both BGP and synthetic foreign HTTPS
and HTTP-01, verifies UDP 1701/51826 DNAT alongside unrelated UDP 51824,
and checks the independently simulated firewall remains unchanged. It
then runs the exact staged target WireGuard and L2TP directional
FastTrack probes, using only synthetic tunnel credentials, genuine
TCP/UDP echo, admission expiry/revocation/withdrawal and management
fencing. No live host firewall changes, router mutations, certbot
renewal/issuance, service restarts or backup publications. Existing
production source health is checked independently; lab success is not
new VPS qualification. Coexistence installer FastTrack remains disabled
until separately qualified on the actual target network/kernel.

Do not run the deployment installer on the current source. Do not activate
both hosts with duplicate identities. Actual target delivery, provisioning,
HTTPS CA, router reconnect and target FastTrack remain deferred until a new
VPS is available.

### R81.22A — isolated FastTrack resume only

Actual source R81.22 live HTTPS, all six routers (four v7 and two v6) at
90 prefixes with all gates/API/sync healthy, and source directional
FastTrack ownership passed. Actual isolated shared HTTPS (SNI/PROXY and
HTTP-01), UDP ingress for 1701/51826 with unrelated UDP 51824 intact, and
firewall scope/cleanup also passed. The v7 lab returned every 80 UDP
and 80 TCP message on the directional fastpath (0 slow outbound,
160 slow replies); new traffic after withdrawal and traffic after
revocation were denied. Its final management ping failed, before
the v6 lab started. The lab peers have /32 addresses and the router
fixture lacked an IP route to the synthetic server's /32 despite
WireGuard AllowedIPs authorizing it. R81.22A installs and reads back
the explicit two routes in the disposable namespace only, and requires
two actual ICMP replies both before offload and after revocation.
No runtime firewall or production routing rule was relaxed.

Run `python3 -B r8122_lab.py --fasttrack-only` on the original source using
the pinned R81.22A revision to resume only this incomplete lab; do not
rerun the successful source readback/shared ingress or apply installation.
Both v7 and v6 isolated checks must pass before closing the staged
qualification. Actual target-network/kernel qualification remains separate.

### R81.22A — accepted source and staged laboratory evidence (2026-11-28)

The operator-provided source terminal result for revision
`0fb651476580a5985f3d72491cb641486023ae90` is
`R81_22A_FASTTRACK_ONLY_LAB_PASS`. Both synthetic v7 WireGuard and v6
L2TP/PPP real-kernel directional FastTrack qualifications passed:
80/80 UDP and 80/80 TCP messages each, zero slow outbound packets,
160 slow reply packets per fast phase, exact gates, closed-target/ready
and bound revocation for v6, withdrawal/revocation for v7, and the
management probes. Both lab namespaces were cleaned up. The previous
source live-fleet and shared-ingress passes were not repeated. The
operator log reports zero production-firewall writes, router
configuration writes and service restarts.

This completes the currently requested source-side and isolated-lab
preparation; it is not acceptance of a new VPS. The pinned bootstrap
now selects that exact staged revision. For a future clean Ubuntu
24.04 test VPS use `--plan` first; for an already shared VPS use
`--coexist-plan` first. The latter refuses missing isolation and
host-owner integration prerequisites rather than modifying an existing
project. The actual target setup, trusted certificate, fleet reconnect
and target-kernel qualification remain pending. Do not run the
installer on the active source or mark any target production-ready
based on this laboratory result. Do not enable concurrent duplicate
router identities. Coexistence FastTrack remains disabled until the
actual target is qualified.

### R81.23 — direct IP panel compatibility (target candidate only)

The old source retains both `https://34.2.142.71:18644/login` and
`https://bgp.geniusapps.store`. On a future target, the same domain
and ports are preserved, using the independently verified target public
IPv4 for `https://PUBLIC_IPV4:18644/login`. The backend remains loopback
TCP 18645. No credentials are restored from the old admin database.

The target installer creates a fresh target-specific self-signed IP TLS
certificate with exact IP SAN, separate private key, 365-day validity and
SHA-256 fingerprint. The domain retains its trusted CA certificate and
automatic renewal. **The direct-IP certificate is not publicly trusted.**
Verify the fingerprint from the trusted SSH installation output before
trusting it or entering any credentials; prefer the normally trusted domain.
Direct-IP certificate replacement after expiry or IP change requires a
reviewed renewal and updated fingerprint; no silent trust bypass or
automatic replacement with an unverified certificate.

Both listeners share the same backend and aggregate login rate limit.
The configured domain and exact public-IP host are the only allowed
Host values, and POSTs require their own matching Origin. The proxy
credential and host-only secure cookies remain mandatory. The isolated
public TCP 18644 path uses raw DNAT, not the domain's PROXY-protocol
listener. The host planner refuses a conflicting TCP 18644 listener.
The rendered shared ingress NAT candidate only adds that exact port;
the existing host firewall/provider owner must independently allow the
path and hairpin and provision the dedicated namespace as before.
No host rules are applied by the rendering helper.

The existing apply command performs its own preflight, authenticated
restore, new admin setup, HTTPS (including a certificate-pinned direct
IP login readback) and installs the automatic routing activation timer.
Use `--coexist-apply` once on an independently provisioned shared target;
no separate `--coexist-plan` command is required, but owner approval,
provider ingress, DNS cutover and source fencing are still mandatory.
Failure stops the candidate; do not bypass safeguards. The standalone
target checks the local listener; shared target requires public hairpin
readback. Actual public access, target fleet and target kernel are not
accepted until tested on the real target. Coexistence FastTrack remains
disabled pending target qualification. This release does not modify the
old source or any other project.

### R81.24 — one-session automatic shared network (bounded target candidate)

`install.sh --coexist-auto` is the new single installation entry point.
If an empty owner-provisioned persistent namespace already exists, it uses
the original coexistence checks. Otherwise, it can provision a shared-host
network itself on an eligible Ubuntu 24.04/systemd target. The bootstrap
requires curl, git, Python 3, iproute2 and ss. The target public IPv4 must
be independently established and the BGP A record must already point
there. The owner must permit the exact provider ingress ports and confirm
source fencing before recovery, GitHub authentication and admin setup.
These external account and cutover operations are never silently attempted.

The automatic path is deliberately bounded: only unclaimed TCP 80, 443,
18644 and UDP 1701, 51826; no pre-existing nftables tables, legacy rules,
non-default policy routes, VPN-pool overlap, Docker/network firewall
owner or conflicting units. If host forwarding is initially off, the
WAN and loopback must be its only interfaces. The installer requests
explicit authorization before setup. Missing application dependencies
can be installed only on a clean/simple host with base system listeners,
using an install-only apt simulation and service-start suppression. It
will not upgrade/remove packages or disable pre-existing default services.
If those constraints are not met, use the owner-provisioned coexistence
path after tailored review. In particular, an occupied unrelated port
80/443 is NOT automatically replaced or reloaded.

For an eligible target the installer picks an unused private /30 veth
subnet, creates root-owned resolver files (public IPv4 resolvers 1.1.1.1
and 8.8.8.8), creates the persistent `genius-r81-netns.service`, installs
scoped own NAT and interface-only filter tables, and enables host IPv4
forwarding if authorized. No generic host drop policy, existing firewall
flush, global nginx config change or other project restart. The namespace
is initially forwarding-disabled; its own restore activation marker is
required to re-enable it on reboot. The host frontend is a separate
`genius-r81-shared-front.service` with explicit WAN/gateway binds, exact
BGP SNI and PROXY protocol, HTTP/ACME forwarding, and a raw TCP 18644
hairpin/NAT path. Unknown SNI is refused. Future compatible frontend
routes may be added by the host owner in the dedicated include directories
after review (each TLS upstream must speak PROXY protocol); other projects
are not installed or reconfigured by this installer.

Before restoring credentials, the installer checks actual isolated
GitHub HTTPS egress, real synthetic HTTP/SNI TLS+PROXY and certificate-
pinned direct-IP hairpin on the target, plus enabled systemd units. The
synthetic service and keys are disposable, and no router credentials
are used. Failure removes only the newly created owned network objects
when ownership can be proved; newly installed packages may remain.
Provider-side public ingress, real ACME, fleet reconnection and target
kernel qualification are still mandatory. The subsequent existing restore
runs in the same command session. This is an offline regression-tested
candidate, not a real-target acceptance claim.

### R81.25J — restored dynamic destination-port policy (target candidate)

R81.25I source activation was verified on all four RouterOS v7 and both
RouterOS v6 managed routers, including real host egress/NAT/reply counters.
The target carries the same 71 unique TCP/UDP IPv4 destination ports,
without recording observed destination IPs. The original prefix policy
continues to apply, even for a port absent from the port selector.
The existing encrypted snapshot format preserves nested port ownership
journals byte-for-byte; recovery validates their envelope and reports
active, pending and dormant counts. Older snapshots without these journals
are accepted and the feature is reconciled by the managed routing workers.

The restored target creates the root-owned port enable marker while the
forwarding perimeter is closed, before the controllers start. The initial
perimeter remains closed until both original and port-specific fleet sync
and exact host gate/lease readback pass. The same controllers reconcile
future eligible managed routers. No live source changes are made here.
A target still needs external provider/DNS setup, owner authentication,
source fencing and actual target validation. The coexistence FastTrack
safety restriction from R81.24 is unchanged. Do not use a candidate on
the current running source. Offline target acceptance tests:
`python3 -B r8125_target_acceptance.py`.

### R81.25K — Port Monitoring

A read-only, authenticated main-navigation page at /port-monitoring.
It lists all 71 configured destination ports, TCP and UDP tracked connection
counts for both v6 and v7, observed ready leases, and the existing port-policy
forwarding counters and sampled aggregate upload/download rates. It uses
bounded read-only nft and mark-filtered conntrack queries, at 10-second
sampling intervals, in the routing project's own network namespace.
No destination addresses or raw conntrack output are recorded. Expired
connections and overlapping existing prefix-policy traffic are distinguished
in the page's scope notes; no app identity or per-port lifetime volume claim.
Unknown data is shown as unavailable, never as zero.

The new sampler has its own service and uses the existing root-owned telemetry
directory. Fresh and restored installations include the page and sampler
automatically. The source update requires exact authenticated panel anchors,
live kernel readback and a root-only code backup; it restarts only the panel
backend, not any VPN or routing service. No firewall or MikroTik change.

### R81.25L — live one-second port speed

Existing marked forwarding counters are sampled every second, with the
actual elapsed interval used for rate calculation. Slow mark-filtered
conntrack scans run independently every ten seconds. The authenticated
Port Monitoring page reads a compact speed-only response every second
while visible, leaving the existing full-table refresh independent.
Counter resets, delayed samples and missing/stale values are unavailable,
not zero. Upgrade the accepted K deployment using source_port_speed81.py;
only the telemetry sampler and panel backend are restarted.

### R81.25M: owner-managed destination ports

Port Monitoring includes an owner-only CSRF-protected Add ports form. Comma or
whitespace-separated integer ports are deduplicated against the existing 71
and against one another; duplicate-only submissions do not rewrite policy.
Up to 128 additional ports are persistent; protected management, DNS, web,
and tunnel ports are refused. The normal v6/v7 worker cycle updates exact
TCP/UDP routing, without learned destination IPs. A changed router policy
uses the established withdrawal/readback/rebuild path; port-only traffic may
briefly reconverge. The established 12-port grouping is retained rather than
assuming an unproved single-rule port-list limit. The host port set expands
atomically with journaled exact old/new readback, preserving existing nft
rules, handles and leases. The monitor distinguishes configured, pending host,
and pending router sync. Encrypted recovery includes the optional validated
policy file (old backups remain compatible). Current-source code upgrade
requires successful existing-fleet and isolated kernel checks; actual new
port packet acceptance remains pending the first owner-requested addition.

### R81.25N: manual IPv4 / subnet routing

Application Routing includes an owner-only Add IP / Subnet form, with exact
saved CIDR display and confirmed removal. Bare IPv4 addresses become /32;
host-bit CIDRs are normalized, overlaps and duplicate address coverage are
collapsed without inferring other addresses. The same periodic API feed
compiler merges saved manual destinations with the existing automatic union,
under the existing source lock. Both RouterOS versions use the same verified
prefix forwarding/lease mechanism. Private/protected infrastructure and
server IPs are rejected, as are unsupported broad prefixes or requests that
exceed the existing 128 merged-prefix / 65,536 IPv4-address / 3500-byte API
capacity. Manual additions persist even if currently covered by an API. If a
future automatic feed growth makes the union exceed capacity, the API union
remains unchanged and manual policy reports REVIEW rather than silently
claiming full routing. Removal only withdraws manual coverage; other policy
sources can still route that traffic. Manual data is included in the encrypted
backup and exact restore. Target activation checks the restored manual policy
binding before opening forwarding. The live upgrade only changes the feed,
panel and backup code; no VPN transport or routing service restart is needed.
New manually selected traffic requires actual router readback and packet test.
