# New VPS migration — 2026-12-08

## Release status: HOLD (not a new production installer)

- The last reported installed OPSS update is R22 (API recovery).
- R23–R28 are offline development candidates, not an integrated release. R28's protected lease source has 135 passing offline test methods (114 previous + 21 new); these are not live RouterOS acceptance.
- The operator reported a 158-file current-runtime source export completed on December 8. The archive itself has not been received or verified by the release process.
- The existing install.sh still selects the R81.24 candidate at commit 762f13193d540614cc19a2fa8d8319274a4c4b34. It does not include the verified current runtime as a consolidated target payload. Do not label it R28 or use it as proof of a complete current-state migration.
- Do not change the existing installer pin until the current runtime, dependency manifest, owner-only OFF integration, protected GENIUS renewals, backup/restore coverage and target packaging are verified together.
- Preserve the existing authenticated recovery process, direct-IP HTTPS panel on port 18644, existing domain, router identities and separate Collector service. Never publish credentials, keys, subscriber identifiers, private state, recovery snapshots or raw topology to this public source repository.
- Emergency ON must be durable until an authenticated owner OFF. Health/verification failure must not trigger automatic route withdrawal or ISP fallback for VPN-designated traffic. Preserve the authorized direct exceptions and GENIUS calling priority. The current R22 runtime does not satisfy the new persistent-ON contract.
- Before migration: verify the latest independently recoverable encrypted backup and its authorization, keep the old VPS available, qualify the new target, and fence duplicate controller/tunnel identities before cutover. Do not delete the old VPS based on a source export or a plan result.

## Existing installer

The existing installer remains unchanged. Its `--plan` and `--coexist-plan` modes are for qualification of the previous candidate only. A new consolidated installer is not published by this checkpoint.

This file records the migration release gate; it contains no production configuration or customer data.
