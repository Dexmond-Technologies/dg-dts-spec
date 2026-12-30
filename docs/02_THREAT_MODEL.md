# DG-DTS (GT-DTS) — Formal Threat Model & Evidence Trust Hierarchy

**Date:** 2026-12-31  
**Methodology:** STRIDE + adversarial attacker-path analysis across 14 financial-infrastructure threat vectors.  
**Core Principle:** *Never conflate a digitally signed report with ground-truth proof of an upstream DNS lookup.*

---

## 1. Three-Layer Evidence Trust Hierarchy (Non-Negotiable Distinction)

| Layer | Name | What It Actually Proves | What It Does **NOT** Prove |
|---|---|---|---|
| **Layer 1** | **Raw Observation** | That a named vantage point (`workerId`, `resolver`, `utc`) received specific wire/JSON bytes (`raw_body_b64`, `raw_body_sha256`, `http_status`). | Does **not** prove the upstream path was free of spoofing, poisoning, stale caching, or a compromised collector. |
| **Layer 2** | **Validated Result** | That deterministic rules (plus RFC 4034/4509/5011/5155/6840 checks) evaluated Layer 1 bytes across ≥2 independent resolvers (and, at target P2+, wire-level `RRSIG` verification from root trust anchor) to produce a classification and score. | Does **not** prove organizational governance, private key custody, registrar MFA, TLS/WAF posture, or regulatory compliance. |
| **Layer 3** | **Cryptographically Authenticated Report** | That holder of `issuerKeyId` signed the exact canonical JSON digest of Layers 1+2 at `issuedAt`, proving **issuer attribution and post-signing tamper resistance**. | Does **not** retroactively prove the underlying observation was free of forgery if Layer 1/2 itself was compromised before signing. |

---

## 2. Reference Trust Boundaries

```mermaid
flowchart LR
  subgraph External["Untrusted External DNS / Internet"]
    AUTH["Authoritative NS / Parent TLD"]
    RES["Public Validating DoH Resolvers"]
  end
  subgraph Collector["Measurement Boundary (Remote or Self-Hosted)"]
    W["Stateless Collector Worker"]
    LOC["P2: Local Unbound / Knot / BIND + Root Trust Anchor"]
  end
  subgraph Control["Control Plane (Multi-Tenant Isolated)"]
    API["API Gateway + Auth / RBAC / MFA"]
    ENG["Deterministic Rule & Scoring Engine"]
    SIGN["Isolated Signer (KMS / HSM Custody)"]
    DB["Relational DB (RLS) + Hash-Chained Audit"]
  end
  subgraph Tenant["Institution Boundary"]
    SOC["SIEM / SOAR / GRC / Ticket"]
    VER["Offline Clean-Room Verifier"]
  end

  AUTH --> RES
  AUTH -. P2 .-> LOC
  RES -->|"TLS verify, no redirects, bounded body"| W
  LOC --> W
  W -->|"P2: mTLS + Signed Obs Envelope"| ENG
  API --> ENG
  ENG --> DB
  ENG --> SIGN
  SIGN --> SOC
  DB --> SOC
  SOC -->|"Verify offline (zero issuer call)"| VER
```

---

## 3. Mandated 14-Vector STRIDE Threat Matrix

| # | Threat Vector | STRIDE | Required Control Baseline | Target Hardening & Verification Test |
|---|---|---|---|---|
| **1** | **Forged DNS responses / cache poisoning** | S / T | ≥2 independent validating resolvers, TLS certificate & hostname verification, `TC=0`, `CD=0` validation, strict RR owner-name filtering (blocks `CNAME` contamination), `DNSKEY` ZONE/non-revoked/proto-3 checks, multi-pass reproducibility | **P2:** Heterogeneous local recursive engines (Unbound/Knot/BIND) + wire-level `RRSIG` verification from root anchor. *Negative test:* inject `CNAME`-owned `DNSKEY`, `TC=1`, `CD=1`, revoked key, mismatched digest |
| **2** | **Manipulated DNS evidence** | T | Retain raw response bytes (`raw_body_b64`) + SHA-256 sidecars + canonical JSON serialization + detached asymmetric signature (`Ed25519`, optional dual `ML-DSA-65`) | Persistent KMS-backed issuer keys + public keyset discovery (`/.well-known/`) + key-rotation log. *Negative test:* flip 1 byte of canonical JSON → verify FAIL |
| **3** | **Compromised measurement worker** | S / T / E | Verify collector package SHA-256 checksums before execution; forbid double-start & mutable bytecode caches; run least-privilege read-only workers | **P2:** mTLS/hardware worker identity, quorum agreement across independent operators/ASNs, anomaly alerting vs prior baseline |
| **4** | **Malicious tenant** | E / D / I | Strict FQDN allowlisting (reject IPs, dotted-hex, `localhost`, `.internal`, `.local`, `.arpa`, schemes/ports/paths, control chars); outbound HTTPS restricted to resolver allowlist; DNS-rebinding & CGNAT/IPv6-mapped webhook SSRF blocks | Per-tenant quotas, `max_redirects=0`, strict timeouts, bounded streaming reads. *Negative test:* `0x7f.0.0.1`, `::ffff:127.0.0.1`, `169.254.169.254`, `100.64.0.1` |
| **5** | **API abuse / cache-busting DoS** | D | Strict query-parameter allowlists (`400` on unknown/array params), canonical IPv4-mapped IPv6 unwrap & `/64` collapse for rate limiting, fail-closed `503` when limiter store is unreachable | Edge micro-caching for public reads, async queued bulk jobs, per-key RPM caps. *Negative test:* query-param fuzzing + limiter-outage `503` |
| **6** | **Credential theft** | S / I | Hash API tokens at rest, zero secret memory after signing where runtime permits, envelope-encrypt outbound webhook targets and MFA seeds (AEAD + HKDF/AAD), recursive secret redaction in logs/errors, header-only auth | Reject unencrypted webhook targets by schema constraint; enforce short-lived tokens & rotation; forbid query-string credentials |
| **7** | **Cross-tenant data exposure** | I | Scope every record/domain/approval/audit entry by immutable `(tenantId, userId)`; prohibit global `is_pro`/`is_admin` booleans; keep public benchmarks strictly totals-only (zero customer/entity/domain names) | Relational Row-Level Security (`tenant_id` session binding) + automated cross-tenant Tenant B→A negative tests in CI |
| **8** | **Replay attacks** | T / E | Single-use DNS TXT ownership nonce, JWT `jti` replay tracking, MFA consumed-time-step tracking, HMAC webhook timestamp tolerance window | Persist `jti`, nonces, and consumed MFA steps in a shared durable store with unique index & TTL cleanup so restarts cannot reset replay state |
| **9** | **Webhook forgery** | S / T | Sign outbound webhook deliveries with `HMAC-SHA256(timestamp + "." + raw_body)` using per-subscription secrets; reject stale timestamps | Constant-time verification reference snippets for SIEM/SOAR consumers + seamless dual-secret rotation |
| **10** | **Privilege escalation** | E | Granular RBAC matrix separating admin config from `change:approve` (two-person `requestedBy !== approvedBy`); restrict OIDC/JWT `alg` to explicit asymmetric allowlist (`RS256`/`ES256` — reject `none` & `HS256` confusion); forbid unverified-email account overwrites | MFA step-up for high-risk mutations & key rotation. *Negative test:* self-approval, `alg:none`, spoofed email binding |
| **11** | **Supply-chain compromise** | T | Zero external runtime dependencies in specification verifiers and core conformance tooling; pin third-party CI Actions to full 40-char commit SHAs | Automated dependency triage, signed release artifacts, package checksum verification, and CycloneDX SBOM generation |
| **12** | **Denial of service** | D | Bounded response-body streaming, strict client timeouts & `AbortController`, batch size & concurrency caps on browser checkers, polite per-NS & per-resolver rate limits | Preserve strict `CSP` & `Referrer-Policy` headers at edge/CDN; isolate public free-check worker pools from institutional SLA pools |
| **13** | **Historical evidence manipulation** | T / R | Immutable append-only archive with per-record SHA-256 sidecars, hash-chained audit logs (redacted **before** hashing), and versioned `scoringEngineVersion` (never retroactively mutates prior editions) | **P2:** Periodic Merkle root anchoring to independent append-only WORM storage (e.g., Object Lock Compliance mode) |
| **14** | **Scoring / governance gaming** | T / R | Hard caps (`SIGNED_BROKEN <= 20`, `SIGNED_NOT_VALIDATING <= 35`, `UNSIGNED = 15`, unattested governance `<= 85` / `LEVEL_2`, `LEVEL_5` requires `independentFromDexmond: true` + unexpired digest-bound record); unknown algorithms & GOST DS fail closed | **P2:** Cryptographically verify detached signatures of external auditor attestations against a registered auditor keyset; public dispute process (`2/5` business days) |
