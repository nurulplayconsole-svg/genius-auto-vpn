# GENIUS AUTO VPN — R81 standalone installer development

**Development checkpoint. Not a production installer.** Do not run this on an operating router-management server.

Goal: reproduce the current R80 v6/v7 routing panel on a clean Ubuntu 24.04 VPS, independently of the Mobile VPN system, with the permanent domain `bgp.geniusapps.store`.

## Current implementation

- `host_preflight.py`: read-only detection of WAN interface, local address, DNS IPv4, conflicting routes/ports and an existing deployment. A NAT address is not accepted as verified solely from DNS.
- `panel_config.py`: renders a dedicated ACME-only HTTP bootstrap and HTTPS reverse proxy. The backend stays on loopback port 18645. New administrator name/password and per-install proxy credential; no OTP. Certbot webroot command and renewal hook templates (not executed by these functions).
- `install_gate.py`: exact, local Qatar mobile-number confirmation **after independent authenticated access to private configuration**. No real number, private config, access token, low-entropy phone hash or recovery key is in this repository. The number is a confirmation, not sufficient authentication to recover router credentials.
- `tests/`: 29 unit tests passed, plus a successful rendering/compile check of the captured R80 admin source.

Run the development tests with Python 3:

```sh
python3 -B -m unittest discover -s tests -v
```

## Deployment contract

| Component | Setting |
|---|---|
| Admin panel | https://bgp.geniusapps.store (TCP 443) |
| ACME/redirect | TCP 80 |
| WireGuard v7 | UDP 51826; 10.253.246.0/24 |
| Plain L2TP v6 | UDP 1701; 10.253.247.0/24 |
| Router API | TCP 8728 over private tunnel only |
| Automatic routing | Existing selected-destination R80 behavior |
| FastTrack | Guarded directional software fastpath only after qualification; otherwise normal routing |
| Mobile VPN | Independent, not installed by this package |

Plain L2TP and plain RouterOS API do not encrypt customer traffic or API credentials. Do not expose TCP 8728 publicly. The host and the VPS provider's separate firewall must both permit the required public ports. The user changes DNS when moving servers. Certificate issuance must validate the new host, and renewal must be tested; no invented email address is used.

## Remaining production release gates

1. Package and attest the complete sanitized R80 runtime, including shared broker/gate units, fresh schemas, file ownership, service ordering and fail-closed host guard initialization. The installed source capture is not a usable installer by itself.
2. Replace host-specific IP/WAN assumptions and remove Mobile VPN dependencies. Verify both RouterOS versions' domain endpoint behavior; no live endpoint migration until successful independent tests and rollback planning.
3. Identify and validate the independent collector URL so the three existing sources still work after loss of the old VPS. Do not silently omit the collector.
4. Implement provider-specific firewall authorization, package installation, systemd boot activation and certificate issue/renewal; test on a disposable clean VPS.
5. Run isolated kernel fastpath tests, confirm lease/revocation fencing, and validate fallback without disruption. Do not activate unsupported flow offload.
6. Implement separately authorized off-host encrypted recovery of router registries, tunnel keys, API credentials and source configuration; exact local phone confirmation is not enough to authorize this recovery. Fresh install without recovery starts with an empty router fleet and the same IP pools.
7. Verify reboot, new peer onboarding, automatic routing/withdrawal, dashboard telemetry, and call traffic with v6/v7 test routers. Only then publish a pinned, integrity-verified one-command release.

No active service, router, DNS record, firewall, key or production backup is changed by this checkpoint.
