# DG-DTS (GT-DTS) — Formal Threat Model & Evidence Trust Hierarchy

**Date:** 2026-12-31  
**Methodology:** STRIDE + adversarial attacker-path analysis across all 14 mandated financial-infrastructure threat vectors.  
**Core Principle:** *Never conflate a digitally signed report with ground-truth proof of an upstream DNS lookup.*

---

## 1. Three-Layer Evidence Trust Hierarchy (Non-Negotiable Distinction)

| Layer | Name | What It Actually Proves | What It Does **NOT** Prove |
|---|---|---|---|
| **Layer 1** | **Raw Observation** | That a named vantage point (`workerId`, `resolver`, `utc`) received specific wire/JSON bytes (`raw_body_b64`, `raw_body_sha256`, `http_status`). | Does **not** prove the upstream path wasn't spoofed, poisoned, cached stale, or manipulated by a compromised worker. |
| **Layer 2** | **Validated Result** | That deterministic rules (`rule-v4` + RFC 4034/4509/5011 checks) evaluated Layer 1 bytes across ≥2 independent resolvers (and, at P2+, wire-level RRSIG verification from root anchor) to produce a classification and score. | Does **not** prove organizational governance, private key custody, registrar MFA, TLS/WAF posture, or regulatory compliance. |
| **Layer 3** | **Cryptographically Authenticated Report** | That holder of `issuerKeyId` signed the exact canonical JSON digest of Layers 1+2 at `issuedAt`, proving **issuer attribution and post-signing tamper resistance**. | Does **not** retroactively prove the underlying observation was free of forgery if Layer 1/2 itself was compromised before signing! |

---

## 2. Trust Boundaries

```mermaid
flowchart LR
  subgraph External["Untrusted External DNS / Internet"]
    AUTH["Authoritative NS / Parent TLD"]
    RES["Public DoH Resolvers (CF / Google)"]
  end
  subgraph Collector["Measurement Boundary (Remote / Self-Hosted)"]
    W["Stateless Collector Worker"]
    LOC["P2: Local Unbound/Knot + Root Trust Anchor"]
  end
  subgraph Control["Control Plane (Multi-Tenant Isolated)"]
    API["API Gateway + Auth/RBAC/MFA"]
    ENG["Deterministic Rule & Scoring Engine"]
    SIGN["Isolated Signer (KMS/HSM Seed)"]
    DB["Postgres (RLS) + Hash-Chained Audit"]
  end
  subgraph Tenant["Institution Boundary"]
    SOC["SIEM / SOAR / GRC / Ticket"]
    VER["Offline Clean-Room Verifier"]
  end

  AUTH --> RES
  AUTH -. P2 .-> LOC
  RES -->|"TLS verify, no redirects, <=256 KiB"| W
  LOC --> W
  W -->|"P2: mTLS + Signed Obs Envelope"| ENG
  API --> ENG
  ENG --> DB
  ENG --> SIGN
  SIGN --> SOC
  DB --> SOC
  SOC -->|"Verify offline (zero Dexmond call)"| VER
```

---

## 3. All 14 Mandated Threat Vectors (STRIDE Matrix)

| # | Threat Vector | STRIDE | Current Control (Verified) | Residual Gap / Attack Path | Planned Mitigation & Negative Test |
|---|---|---|---|---|---|
| **1** | **Forged DNS responses / cache poisoning** | S / T | Dual independent validating DoH resolvers (`1.1.1.1` + `8.8.8.8`), TLS `verify_peer`+`verify_peer_name`, `TC=0`, `CD=0` check, strict RR owner-name filtering (`CNAME` contamination guard), `DNSKEY` ZONE/non-revoked/proto-3 checks, 2-pass `>=10m` reproducibility in `R4` | Both public DoH providers could share BGP/caching anomalies or JSON encoding quirks; no wire-level RRSIG curve verification yet in stdlib reference | **P2:** Local Unbound/Knot + root trust anchor + wire-level RRSIG verification. *Negative test:* inject `CNAME`-owned `DNSKEY`, `TC=1`, `CD=1`, revoked key, mismatched digest |
| **2** | **Manipulated DNS evidence** | T | `R4` retains `raw_body_b64` + SHA-256 sidecars; Guardian canonical JSON + SHA-256 + Ed25519 (and Node 24 `ML-DSA-65`) | Ephemeral one-time signing key in prod PHP until `DEX_COMPLIANCE_SIGNING_SEED` enabled; public `/.well-known/` keyset absent | **P1:** Provision persistent KMS seed + `/.well-known/dexmond-dnssec-issuer.json`. *Negative test:* flip 1 byte of canonical JSON → verify FAIL |
| **3** | **Compromised measurement worker** | S / T / E | `R4` verifies `SHA256SUMS.txt` before execution; `start_*.sh` refuses double-start & `__pycache__`; read-only least-privilege worker | Single compromised worker could emit fabricated `raw_body_b64` before central signing | **P2:** Worker-level hardware/mTLS identity, quorum agreement across independent operators/ASNs, anomaly detection vs historical baseline |
| **4** | **Malicious tenant** | E / D / I | `domain.js` / `dx_badge_normalize_domain()` reject IPs, dotted-hex, `localhost`, `.internal`, `.local`, `.arpa`, schemes/ports/paths; outbound HTTPS hardcoded to DoH allowlist; DNS-rebinding & CGNAT/IPv6-mapped webhook SSRF blocks | Tenant could submit large expensive portfolios or abuse webhook targets via slowloris/redirect | Strict allowlist, 3s timeout, `max_redirects=0`, streaming `<=256 KiB` cap, per-tenant quotas. *Negative test:* `0x7f.0.0.1`, `::ffff:127.0.0.1`, `169.254.169.254`, `100.64.0.1` |
| **5** | **API abuse / cache-busting DoS** | D | Strict query-key allowlist (`400 unexpected_query_param`), `is_string()` guards (`400` on arrays), Cloudflare-CIDR `dex_auth_client_ip()`, IPv4-mapped IPv6 unwrap + `/64` collapse, PG `dex_auth_rate_limit(..., failClosed=true)` → `429`/`503` | Public `/check/` & badge share upstream DoH rate limits; `compliance_report` synchronous up to `25` domains | **P1:** Edge CDN micro-caching (300s), async queued portfolio scans, per-API-key RPM caps |
| **6** | **Credential theft** | S / I | SHA-256 hashed API keys (`apiKeyIndex`), `sodium_memzero()` on signing seeds, `XChaCha20-Poly1305` `enc:v1:` webhook URLs, AES-256-GCM HKDF-AAD sealed TOTP seeds, `redactDeep()` recursive scrubber, header-only auth | Legacy plaintext `https://%` webhook URLs still permitted by `022` CHECK constraint until migrated | **P1:** Migrate legacy rows & tighten `022` CHECK to `enc:v1:`-only; short-lived JWTs + rotation; zero query-string keys |
| **7** | **Cross-tenant data exposure** | I | Control plane scopes every query/domain/approval/audit record by immutable `(tenantId, userId)`; zero global `is_pro`/`is_admin`; benchmark firewall publishes **totals only** (zero entity/domain/brand-TLD names) | Two separate backends (`node:sqlite` vs PHP Postgres) require unified RLS verification | **P2:** Postgres Row-Level Security (`tenant_id = current_setting('app.tenant_id')`) + automated Tenant B→A negative tests in CI |
| **8** | **Replay attacks** | T / E | Single-use DNS TXT ownership nonce (`_dexmond-trust-verify.<domain>`); OIDC JWT `jti` replay map; TOTP consumed-step replay prevention; HMAC webhook timestamp window (`nowTs`) | In-memory `seenJwtJtis` in `controlPlane.js` resets on process restart unless backed by persistent store | **P1/P2:** Persist `jti` / nonce / TOTP last-step in Postgres with unique index & TTL cleanup |
| **9** | **Webhook forgery** | S / T | Outbound alerts carry HMAC-SHA256 signature over timestamp + raw body (`dex_dnssec_dispatch_signed_webhook`) | Receivers who ignore timestamp tolerance or use non-constant-time comparison remain exposed | Provide verified constant-time verifier snippets in SPL/KQL/Node/Python (`dnssec-siem-pack.html`) + rotate webhook secrets |
| **10** | **Privilege escalation** | E | `ROLE_PERMISSIONS` matrix separates `tenant_admin` from `change:approve` (two-person rule `requestedBy !== approvedBy`); `OIDC` restricts `alg` to `RS256`/`ES256` ONLY (rejects `none` & `HS256` confusion); zero unverified-email overwrites | Ensure PHP & Node permission matrices stay identical; enforce MFA step-up for `change:approve` & key rotation | Automated negative tests: self-approval rejected, `alg:none` rejected, `tenant_admin` without `approver` rejected |
| **11** | **Supply-chain compromise** | T | Zero external runtime deps in `dg-dts-spec`, `dnssec-guardian` core, `check/` browser checker, and `R4` runner; GH Action SHA pinning rule enforced | `DEXMONDWEBSiTE` Dependabot reports `14` alerts (`6` mod, `8` low) on default branch (mostly `remotion-academy`/dev tooling) | Triage & patch Dependabot PRs (`#339`/`#340`), enforce `SHA256SUMS` + signed container images + SBOM (CycloneDX) |
| **12** | **Denial of service** | D | Streaming body cap (`262144` bytes), `3s` curl timeout + `curl_errno`, `6s` browser AbortController, max `100` domains / concurrency `3` in `/check/portfolio.html`, `1 MiB` CSV limit, `max_questions` & `quiet_window_utc` in `R4` | Edge/CDN headers currently overwrite badge PHP `CSP` & `Referrer-Policy`; no automated DDoS scrubbing runbook documented | Cloudflare Transform Rule for badge headers; dedicated worker pool separation between public `/check/` and paid SLAs |
| **13** | **Historical evidence manipulation** | T / R | Immutable per-tenant SHA-256 hash-chained audit trail (redacted **before** hashing); `R4` immutable output dirs + `.sha256` sidecars; versioned `scoringEngineVersion` (`never` retroactively mutates old datasets) | Hash chain inside mutable single DB can be truncated/rebuilt by DB superuser without external anchoring | **P2:** Periodic Merkle root anchoring to independent append-only WORM storage (S3 Object Lock Compliance mode) |
| **14** | **Scoring / governance gaming** | T / R | Hard caps (`SIGNED_BROKEN <= 20`, `SIGNED_NOT_VALIDATING <= 35`, `UNSIGNED = 15`, unattested gov `<= 85` / `LEVEL_2`, `LEVEL_5` requires `independentFromDexmond: true` + unexpired digest-bound audit); `UNKNOWN` algorithms & GOST DS `3` fail closed | `verifyIndependentAuditRecord()` checks metadata format & expiry, **not** cryptographic signature of the external auditor's attestation itself! | **P2:** Verify detached cryptographic signature of external auditor attestation against registered auditor keyset; public dispute SLA (`2/5` business days) |
