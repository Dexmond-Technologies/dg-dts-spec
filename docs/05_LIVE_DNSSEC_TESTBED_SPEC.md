# DG-DTS Live Authoritative DNSSEC Testbed & Zero-Trust Wire Verification Spec

**Date:** 2026-12-31  
**Status:** Reference Testbed Blueprint (complements `reference/python/wire_chain_verifier.py` — closes `F07` AD-bit blind trust for apex zone chains).

## 1. Why a Self-Owned Testbed + Wire-Level Verifier Matter
Banks cannot verify an independent DNSSEC checker using only synthetic JSON files or trusting a resolver's `AD=1` flag. Two mechanisms establish mathematical credibility:

1. **Zero-Trust Wire Verifier (`reference/python/wire_chain_verifier.py`):**
   - Queries pinned DoH endpoints (`cloudflare-dns.com/dns-query`, `dns.google/resolve`, no redirects, no proxies, strict `TC=0` & RCODE `0/3` checks) with **`CD=1` (Checking Disabled)** and **never reads `AD`**.
   - Binds every `DS → DNSKEY` link by **exact constant-time digest equality** (never by 16-bit `keyTag` alone — immune to key-tag collision spoofing).
   - Verifies every link cryptographically from pinned IANA Root Trust Anchors (`KSK-2017` tag `20326` + `KSK-2024` tag `38696`) down to the target RRset (`DS → DNSKEY → RRSIG(DNSKEY) → RRSIG(DS) → RRSIG(RRset)`).
   - Supports offline `--bundle` mode for air-gapped auditor reproduction.
   - **Honest current limitations:**
     - Does **not** yet verify RFC 5155 `NSEC`/`NSEC3` authenticated denial of existence: absent `DS` returns `UNSIGNED_UNPROVEN_DENIAL`, and wildcard expansion returns `WIRE_VALIDATED_WILDCARD_UNPROVEN_DENIAL` (`closestEncloserProofVerified: false`).
     - Live `--zone` fetch assumes delegated apex zones (non-apex zone-cut discovery is queued for follow-up).

2. **Controlled Authoritative Testbed Zone Matrix (Self-Owned Dedicated Test Domain):**
   Deploy one isolated test subdomain per scenario (never touching production domains or third-party banks):

| Test Subdomain | Authoritative Config | Expected `wire_chain_verifier.py` Verdict | Expected `DG-DTS` Class |
|---|---|---|---|
| `valid-p256.<test-zone>` | Alg 13 (`ECDSAP256SHA256`), DS SHA-256 | `WIRE_VALIDATED` | `SIGNED_VALIDATED` |
| `valid-p384.<test-zone>` | Alg 14 (`ECDSAP384SHA384`), DS SHA-384 | `WIRE_VALIDATED` | `SIGNED_VALIDATED` |
| `valid-ed25519.<test-zone>` | Alg 15 (`ED25519`), DS SHA-256 | `WIRE_VALIDATED` | `SIGNED_VALIDATED` |
| `valid-rsa256.<test-zone>` | Alg 8 (`RSASHA256`), DS SHA-256 | `WIRE_VALIDATED` | `SIGNED_VALIDATED` |
| `valid-csk.<test-zone>` | Combined Signing Key (`flags=257` only) | `WIRE_VALIDATED` | `SIGNED_VALIDATED` |
| `unsigned.<test-zone>` | No `DNSKEY`, no `DS` | `UNSIGNED_UNPROVEN_DENIAL` | `UNSIGNED` |
| `nods.<test-zone>` | Signed zone (`DNSKEY`), parent `DS` omitted | `UNSIGNED_UNPROVEN_DENIAL` | `SIGNED_NOT_VALIDATING` |
| `mismatch-ds.<test-zone>` | Parent `DS` points to wrong key digest | `WIRE_BOGUS` | `SIGNED_BROKEN` |
| `expired-rrsig.<test-zone>` | Valid chain, `RRSIG` expiration in the past | `WIRE_BOGUS` | `SIGNED_BROKEN` |
| `future-rrsig.<test-zone>` | Valid chain, `RRSIG` inception in the future | `WIRE_BOGUS` | `SIGNED_BROKEN` |
| `revoked-ksk.<test-zone>` | `DNSKEY` with `REVOKE` bit (`0x0080`) set | `WIRE_BOGUS` | `SIGNED_BROKEN` |
| `alg5-legacy.<test-zone>` | Alg 5 (`RSASHA1`) — RFC 9905 deprecated | `WIRE_VALIDATED_DEPRECATED_ALG` | `SIGNED_VALIDATED` (blocks `LEVEL_4`) |
| `sha1-ds.<test-zone>` | Valid chain, `DS` digest type `1` (SHA-1) | `WIRE_VALIDATED_DEPRECATED_ALG` (`deprecatedSha1Ds: true`) | `SIGNED_VALIDATED` (blocks `LEVEL_4`) |
| `nsec3-optout.<test-zone>` | `NSEC3` Opt-Out (`0x01`) + unsigned child | `UNSIGNED_UNPROVEN_DENIAL` | `UNSIGNED` |
| `wildcard.<test-zone>` | Delegated zone serving signed wildcard (`*.wildcard.<test-zone>` -> query `probe.wildcard.<test-zone>`) | `WIRE_VALIDATED_WILDCARD_UNPROVEN_DENIAL` (`closestEncloserProofVerified: false`) | `SIGNED_VALIDATED` |

## 2. Independent Cross-Check Protocol
Every release of `wire_chain_verifier.py` must be cross-checked against **≥2 independent validating implementations** (e.g., BIND `delv`, Unbound `unbound-host`, Knot `kdig`) on frozen real-world/RFC known-answer bundles and well-known public reference zones (`iana.org`, `ietf.org`, `cloudflare.com`, `dnssec-failed.org`).
