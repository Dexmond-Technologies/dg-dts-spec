# DG-DTS (GT-DTS) — Reference, Integration & Reliability Architecture

**Date:** 2026-12-31  
**Status:** Architectural blueprint separating **verified live today** from **planned target stages (P1–P3)**. Zero invented uptime guarantees or unverified certifications.

---

## 1. Provider-Independent Multi-Layer Reference Architecture

DG-DTS **never requires DNS migration**. Authoritative DNS (Cloudflare, AWS Route 53, Azure DNS, Google Cloud DNS, Akamai, NS1, BIND9, PowerDNS, Knot DNS) and registrars are assessed identically over standard public DNS protocols (`RFC 4034`, `RFC 4035`, `RFC 4509`, `RFC 6605`, `RFC 8080`, `RFC 9615`, `RFC 9904–9906`).

### Deployment Modes (Strict Tenant & Data-Residency Boundaries)
1. **Mode A — Zero-Upload Browser Mode (LIVE):** `dexmond.com/check/` & `check/portfolio.html`. Queries flow directly from visitor browser → `cloudflare-dns.com` & `dns.google`. Zero vendor domains leave the browser; zero login.
2. **Mode B — Multi-Tenant SaaS Control Plane (LIVE MVP):** `dexmond.com/api/` + `dnssec-guardian` Node 24 core. Strict tenant scoping (`tenantId`, `userId`, entitlements, encrypted webhooks, hash-chained audit).
3. **Mode C — Self-Hosted Collector / Sovereign Bank Mode (PLANNED P2):** Institution runs the containerised collector + `dg_dts_verifier.py` inside its own VPC / on-prem network (zero domain inventory leaves bank perimeter). Only optional aggregate/signed evidence receipts are exported to the bank's SIEM/GRC.
4. **Mode D — Public Benchmark Observatory (LIVE, Totals-Only Firewall):** Separate infrastructure (`i21` `R4`), official public registers only, zero customer domains mixed in, zero entity/domain/brand-TLD names published.

---

## 2. Financial-Institution Integration Architecture

| Integration Surface | Protocol / Format | Current Live Status | Target Institutional Use |
|---|---|---|---|
| **Public Read-Only Badge & JSON API** | `GET /api/v1/dnssec-badge.php?domain=<fqdn>&format=svg\|shields\|json` | **LIVE** (`30 req/60s` per IPv6 `/64` / IPv4, PG fail-closed `503`, `certification=false`) | Trust centers, vendor onboarding checks, READMEs |
| **Public Research Benchmark API** | `GET /api/v1/dnssec-benchmark.php` (`schema_version: "1.5"`) | **LIVE** (totals only) | Regulatory & board peer context |
| **Guardian Commercial API** | `POST /api/dnssec-guardian.php` (`dx_live_...` header-only API key) | **LIVE** (watchlists, compliance snapshot up to `25` domains) | Automated checks, CI/CD, TPRM workflows |
| **Signed Webhooks** | HTTPS POST + `HMAC-SHA256(timestamp.body)` + replay window + SSRF/DNS-rebind guard | **LIVE** (code hardened; apply `022` SQL before `DEX_DNSSEC_WEBHOOK_ENC_KEY`) | Slack, PagerDuty, SOAR, custom SOC intake |
| **SIEM / Log Pipeline** | Splunk SPL, Microsoft Sentinel KQL, Elastic ECS, CEF | **LIVE** templates (`dnssec-siem-pack.html`, `dnssec-siem-templates.json`) | Alert correlation & incident triage |
| **Ticketing** | Jira / ServiceNow payload exporters (`siemAndExports.js`) | Code built; **unverified against live customer sandbox** | Automated remediation tickets with rollback notes |
| **CLI & Clean-Room Verifier** | `dg_dts_verifier.py` (Python 3 stdlib), `dnssec_crypto_ref.py`, `cli.js` | **LIVE** (zero network, zero telemetry, Apache-2.0) | Air-gapped / CI / auditor offline verification |
| **Enterprise Auth & Governance** | OIDC (`RS256`/`ES256` only), RFC 6238 TOTP MFA (replay-guarded), 6-role RBAC, two-person approval (`requestedBy !== approvedBy`) | **BUILT** in `dnssec-guardian/src/enterprise/controlPlane.js`; **not yet unified with PHP Postgres prod plane** | Bank IAM, segregation of duties |
| **SDKs** | `@dexmond/sdk` (npm), `dexmond-sdk` (PyPI) | General Dexmond SDKs exist; **dedicated DG-DTS portfolio helper planned P1** | App/platform integration |
| **Exportable Evidence** | Canonical JSON + SHA-256 + Ed25519 (and Node 24 `ML-DSA-65`) | Unsigned browser snapshot **LIVE**; persistent issuer Ed25519 ready via `DEX_COMPLIANCE_SIGNING_SEED` (awaiting owner key auth) | DORA / NIS2 / vendor-risk audit folders |

*Honest API Gap:* `openapi.json` has a pre-existing double `/api/v1` prefix on `/dnssec-benchmark.php` (cleanup queued P0). Full OpenAPI 3.1 unification of PHP + Node enterprise routes is queued P1.

---

## 3. Security Controls Summary (Defense in Depth)
- **Authentication:** Header-only API tokens (hashed at rest), OIDC `RS256`/`ES256` allowlist, TOTP MFA with AES-256-GCM HKDF-AAD sealed seeds & consumed-step replay prevention.
- **Authorization:** Immutable `(tenantId, userId)` binding, per-resource & per-feature entitlements (zero global `is_pro`/`is_admin`), `tenant_admin` separated from `change:approve`.
- **Safe-by-Default DNS Changes:** `autoExecute: false`, dry-run preview, dual-DS rollover state machine (`DUAL_DS_OVERLAP_ADD` → TTL wait → retire), mandatory rollback plan, two-person approval with TTL expiry.
- **Zero-Leak Logging:** Recursive `redactDeep()`, zero application-level domain logging on `/check/` & badge endpoints (note: CDN/edge HTTP access logs may record requested URLs).
- **Cryptographic Key Hygiene:** `sodium_memzero()` after signing, fail-closed `503` on malformed key config, zero key generation without explicit owner mandate (`B-4634 v2`).

---

## 4. Banking-Grade Reliability, Disaster Recovery & Honest SLOs

> **Zero invented SLAs:** Current production runs on **single-region infrastructure** (`AWS eu-north-1` / shared web hosting + single `i21` benchmark runner). Dexmond does **not** currently claim `99.99%` or `99.999%` uptime.

| Metric | Current Verified Reality (Dec 2026) | Target P2 (Single-Region HA) | Target P3 (Multi-Region Bank Grade) |
|---|---|---|---|
| **Measurement Plane Availability** | Best-effort (no formal SLA; `2` public DoH upstreams) | `99.5%` SLO (measured, synthetic canary) | `99.9%` SLO (≥2 regions, ≥3 resolver engines) |
| **Badge / Check Endpoint Latency (p95)** | Unmeasured formal SLO; `6` DoH queries steady-state (`3s` timeout each) | `< 1.2s` p95 (300s edge cache hit rate >80%) | `< 500ms` p95 (regional edge cache) |
| **Alert Detection Freshness** | `~55 min` PHP cron loop (`DEX_DNSSEC_MONITOR_DUE_MINUTES = 55`) | `5 min` critical / `15 min` standard | `<= 5 min` continuous multi-vantage |
| **Database Backup & RPO** | Standard host/Supabase backups (**not yet quarterly-drilled**) | Daily encrypted + WAL archiving (`RPO <= 1h`) | Continuous replication + WORM (`RPO <= 15m`) |
| **Recovery Time Objective (RTO)** | Manual restore (**unverified drill**) | `RTO <= 4h` (runbook-tested quarterly) | `RTO <= 1h` (automated IaC failover) |
| **Audit / Evidence Retention** | Configurable policy (`365–2555` days in `controlPlane.js`) | `1–7 yrs` tenant-configured | `7 yrs` S3 Object Lock WORM |
| **Controlled Deployment & Rollback** | Git SHA pinning, CI gates, FTP/Lambda rollback anchors, `4`-way drift guard | Blue/green + canary + automated schema rollback | Multi-region canary + zero-downtime migrations |
| **Incident Response** | Manual CEO/ops triage; `2/5` business-day dispute SLA | Formal SEV1–SEV3 on-call + status page | 24/7 bank escalation desk + post-mortem SLA |

### Capacity Planning Note
At `0.55s` polite interval per query and `20–40` queries per domain (`R4` 2-pass), **one single-thread worker** measures `~200–250` domains/hour cleanly. A `50,000`-domain institutional/global sweep finishes in **`~2 hours`** with **`100` horizontally sharded rate-limited workers** (respecting per-authoritative-NS and per-resolver politeness caps — never flooding a single bank's authoritative servers).

### Disaster Recovery Verification Rule
No target RTO/RPO may appear in a customer contract until an **end-to-end backup restore drill** has been executed into an isolated environment, timed, hash-verified against the audit chain head, and signed off.
