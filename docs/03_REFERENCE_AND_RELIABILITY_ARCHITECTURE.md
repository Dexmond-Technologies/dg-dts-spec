# DG-DTS (GT-DTS) — Reference, Integration & Reliability Architecture

**Date:** 2026-12-31  
**Status:** Vendor-neutral architectural blueprint separating **open-spec reference capabilities** from **target institutional deployment stages (`P1–P3`)**. Zero invented uptime guarantees or unverified certifications.

---

## 1. Provider-Independent Multi-Layer Reference Architecture

DG-DTS **never requires DNS migration**. Authoritative DNS providers (Cloudflare, AWS Route 53, Azure DNS, Google Cloud DNS, Akamai, NS1, BIND 9, PowerDNS, Knot DNS) and registrars are assessed identically over standard public DNS protocols (`RFC 4034`, `RFC 4035`, `RFC 4509`, `RFC 5155`, `RFC 6605`, `RFC 6840`, `RFC 8080`, `RFC 9276`, `RFC 9615`, `RFC 9904–9906`).

### Deployment Modes (Strict Tenant & Data-Residency Boundaries)
1. **Mode A — Zero-Upload Browser Mode:** Visitor browser queries public validating DoH resolvers directly (`cloudflare-dns.com`, `dns.google`). Zero vendor domains leave *to the benchmark/platform operator* (they are queried directly at the chosen public DoH resolvers from the browser itself); no account required.
2. **Mode B — Multi-Tenant SaaS Control Plane:** Hosted API + tenant-scoped monitoring, encrypted webhooks, RBAC, and hash-chained audit logs.
3. **Mode C — Self-Hosted / Sovereign Collector Mode (Target P2):** Institution deploys the containerised collector + clean-room verifier inside its own VPC or on-premises perimeter so domain inventories never leave institutional boundaries; only optional signed evidence bundles export to internal SIEM/GRC.
4. **Mode D — Public Benchmark Observatory (Totals-Only Firewall):** Separate measurement pipeline over official public registers only; zero customer domains mixed in; published outputs contain **totals only** (zero entity, domain, or brand-TLD names).

---

## 2. Financial-Institution Integration Surfaces

| Integration Surface | Protocol / Format | Normative Design Requirement |
|---|---|---|
| **Public Read-Only Badge & JSON Status** | `GET` JSON / SVG / Shields endpoint (`format=svg\|shields\|json`) | Strict FQDN allowlist, fail-closed rate limiting (`429`/`503`), `CSP: default-src 'none'; sandbox` preserved through CDN, explicit `certification: false` |
| **Public Research Benchmark API** | `GET` versioned JSON (`schema_version`) | Totals only, dated UTC methodology & scan timestamps, immutable monthly history |
| **Institutional Assessment API** | `POST`/`GET` REST + header-only bearer token | Immutable `(tenantId, userId)` scoping, async queued bulk portfolios (`50–5,000` domains), machine-readable JSON findings + evidence digests |
| **Signed Webhooks** | HTTPS POST + `HMAC-SHA256(timestamp.body)` | AEAD-encrypted destination URLs at rest, SSRF/DNS-rebind guard, replay window, dual-secret rotation |
| **SIEM / SOAR Pipelines** | Splunk SPL, Microsoft Sentinel KQL, Elastic ECS, CEF | Structured severity/classification codes preserving per-resolver observations |
| **Ticketing & GRC** | Jira / ServiceNow payload exporters, SARIF/CSV/JSON | Neutral factual findings + safe dual-DS rollover & rollback guidance (*validate in customer sandbox before production use*) |
| **CLI & Clean-Room Verifier** | Python 3 stdlib (`dg_dts_verifier.py`, `dnssec_crypto_ref.py`) & Node.js (`check_conformance.mjs`) | Zero external dependencies, zero network access, zero telemetry, Apache-2.0 — suitable for air-gapped auditors |
| **Enterprise IAM & Change Control** | OIDC (`RS256`/`ES256`), SAML 2.0 (P2), SCIM (P2), TOTP MFA, 6-role RBAC | Strict segregation of duties (`requestedBy !== approvedBy`), MFA step-up on key/policy changes |
| **Exportable Evidence Packs** | Canonical JSON + SHA-256 + `Ed25519` (optional dual `ML-DSA-65`) | Offline verifiable via published `/.well-known/` issuer keyset without calling issuer infrastructure |

---

## 3. Defense-in-Depth Security Controls
- **Header-Only Auth:** API credentials strictly in HTTP headers (never query strings); hashed at rest; recursive secret redaction before logs or error responses.
- **Least-Privilege Authorization:** Immutable subject + resource + entitlement checks; no global admin/tier booleans.
- **Safe-by-Default DNS Guidance:** Read-only by default (`autoExecute: false`), dry-run preview, dual-DS overlap rollover (`DUAL_DS_OVERLAP_ADD` → TTL overlap wait → retire), mandatory rollback instructions.
- **Privacy Firewall:** Application logs avoid recording checked domains on public endpoints *(note: CDN/edge HTTP access logs may still record requested URLs)*.

---

## 4. Banking-Grade Reliability, Disaster Recovery & Honest SLO Framework

> **Zero invented SLAs:** No DG-DTS implementer should advertise `99.99%` or `99.999%` uptime without measured multi-region failover proof and timed restore drills.

| Metric | Minimum Pilot Baseline | Target P2 (Single-Region HA) | Target P3 (Multi-Region Bank Grade) |
|---|---|---|---|
| **Measurement Plane Availability** | Best-effort (explicitly non-SLA; ≥2 public DoH resolvers) | `99.5%` measured SLO (synthetic canary) | `99.9%` measured SLO (≥2 regions, ≥3 resolver engines) |
| **Public Read Endpoint Latency (p95)** | Bounded upstream timeouts (`<= 3s` per lookup) | `< 1.2s` p95 (with micro-cache) | `< 500ms` p95 (regional edge cache) |
| **Alert Detection Freshness** | Hourly scheduled sweep | `5 min` critical / `15 min` standard | `<= 5 min` continuous multi-vantage |
| **Backup & RPO** | Daily encrypted backups | Daily + continuous WAL (`RPO <= 1h`) | Cross-region replication + WORM (`RPO <= 15m`) |
| **Recovery Time Objective (RTO)** | Runbook restore (**drill required before SLA**) | `RTO <= 4h` (tested quarterly) | `RTO <= 1h` (automated IaC failover) |
| **Audit / Evidence Retention** | `1 yr` minimum | `1–7 yrs` tenant-configured | `7 yrs` append-only WORM |
| **Deployment & Rollback** | Commit-pinned CI, pre-deploy checks, rollback anchor | Blue/green + canary + reversible migrations | Multi-region canary + zero-downtime migrations |
| **Incident Response** | Documented triage + `2/5` business-day dispute SLA | SEV1–SEV3 on-call + status page | 24/7 escalation desk + post-mortem SLA |

### Capacity Planning Model
At a polite `0.55s` inter-query interval and `20–40` queries per domain (2-pass verification), **one single-threaded worker** takes `11–22s/domain` (`164–327` domains/hour). A `50,000`-domain institutional or global sweep completes in **`~2 hours`** with **`100` horizontally sharded rate-limited workers**, enforcing per-authoritative-NS and per-resolver politeness caps so no single institution's authoritative nameservers are flooded.

### Disaster Recovery Verification Rule
No contractual RTO/RPO guarantee may be published until an **end-to-end backup restore drill** has been executed into an isolated environment, timed, hash-verified against the audit chain head, and signed off independently.
