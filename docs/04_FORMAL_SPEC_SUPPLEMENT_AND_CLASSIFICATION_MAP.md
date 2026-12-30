# DG-DTS (GT-DTS) — Formal Specification Supplement: Taxonomy, Crypto, Scoring & Adoption

**Date:** 2026-12-31  
**Companion to:** `draft-secchi-dg-dts-00` (Individual Submission, Informational — working draft for review, **not** an RFC, consensus document, regulatory endorsement, or certification) and `schema/dg-dts-assessment.schema.json`.

---

## 1. Normative Classification Cross-Map (Zero Conflation of Outages vs DNSSEC Failures)

| Framework Term (GT-DTS) | DG-DTS v1.0-draft Class | Micro-Class Examples | Badge Class | Meaning & Operational Implication |
|---|---|---|---|---|
| **Secure** | `SIGNED_VALIDATED` | `VALIDATING_PROTECTED`, `VALIDATING_ORPHANED_DS_OBSERVATION`, `VALIDATING_SHA1_BESIDE_SHA256_LOW` | `VALIDATING`, `VALIDATING_PARENT_ZONE`, `VALIDATING_LEGACY_OR_UNKNOWN_ALG` | ≥2 independent validating resolvers return `NOERROR` + `AD=1` with verified `DS↔DNSKEY` match (legacy/unknown algorithms downgrade hygiene and block `LEVEL_4`). |
| **Insecure** | `UNSIGNED` | `NOT_DEPLOYED` | `NOT_SIGNED` | No `DNSKEY` and no `DS` observed on a healthy responding zone. **Neutral factual state** — says nothing about TLS/WAF/MFA. Baseline score `15`, `LEVEL_0` (`LEVEL_0_UNASSESSED` in schema/verifier). |
| **Bogus** | `SIGNED_BROKEN` | `BROKEN_CHAIN_OR_DELEGATION`, `SOA_CD0_SERVFAIL_CD1_NOERROR_WITH_PARENT_DS` | `SIGNED_BROKEN_CHAIN` | Cryptographic validation failed (`SERVFAIL` with `CD=0` while `CD=1` succeeds, expired/not-yet-valid `RRSIG`, `DS↔DNSKEY` mismatch, or orphan parent `DS` with zero `DNSKEY`). Hard cap **`<= 20`**, `LEVEL_1`. |
| **Partially Configured** | `SIGNED_NOT_VALIDATING` | `SIGNED_DS_NOT_PUBLISHED_CF_PENDING`, `DEPLOYED_MISCONFIGURED_MISSING_DS` | `SIGNED_DS_NOT_PUBLISHED` | Authoritative zone publishes `DNSKEY` (often CDN/host auto-signing), but parent TLD lacks matching `DS`. Not validating yet. Hard cap **`<= 35`**, `LEVEL_1`. |
| **Misconfigured** | `SIGNED_VALIDATED` (degraded) or `SIGNED_BROKEN` | `VALIDATING_DEPRECATED_ALGORITHM`, `VALIDATING_SHA1_ONLY_DS`, `STALE_EXTRA_DS_PRESENT` | `VALIDATING_LEGACY_OR_UNKNOWN_ALG` | Zone may validate today, yet carries deprecated RFC 9904/9905/9906 crypto, unknown algorithm, stale extra `DS`, or NSEC3 misconfiguration. Blocks `LEVEL_4`. |
| **Indeterminate** | `INDETERMINATE` | `INCONCLUSIVE_RESOLVER_DISAGREEMENT`, `INCONCLUSIVE_PASSES_DIFFER`, `INCONCLUSIVE_DS_OR_DNSKEY_QUERY_FAILED`, `INCONCLUSIVE_ONE_RESOLVER_SERVFAIL_*` | `RESOLVER_DISAGREEMENT`, `INCONCLUSIVE`, `INCONCLUSIVE_CHILD_ERROR`, `SERVFAIL_INCONCLUSIVE` | Resolvers disagree, transient error, `TC=1`, unexpected `CD=1`, invalid counts (`validated > total` or negative), or child `RCODE` anomaly. **Individual resolver observations MUST be preserved — never averaged away.** |
| **Unreachable** | `INDETERMINATE` (or `UNASSESSED` if no input) | `INCONCLUSIVE_NXDOMAIN`, `NAMESERVERS_NOT_ANSWERING_*`, `AUTHORITATIVE_SERVFAIL` (`CD=1` also `SERVFAIL`) | `NXDOMAIN`, `UNKNOWN_QUERY_ERROR` (`502` on JSON) | Name does not exist or authoritative servers failed even with `CD=1`. **Must NOT be misclassified as a DNSSEC vulnerability.** |

---

## 2. DNSSEC Protocol Edge Cases Covered by Specification

1. **Delegation Chain & Parent-Child Consistency:** Require matching `keyTag` (`RFC 4034` Appendix B; `RFC 6840` §5.5 for Algorithm 1), `algorithm`, `digestType`, and constant-time digest hash (`H(wire(ownerName) || wire(DNSKEY))`) against an active (`ZONE=0x0100`, non-revoked `REVOKE=0x0080`, `protocol=3`) key. Multi-digest KSKs (e.g., SHA-256 + SHA-384) MUST NOT be flagged as stale if all digests match an active key.
2. **RRSIG Validity & Rollover Monitoring:** Reject expired (`expiration <= now`), not-yet-valid (`inception > now`), or inverted (`inception > expiration`) signatures (`signatureLifecycle = 0`, `SIGNED_BROKEN`). Warn `< 72h` (`60`, blocks `LEVEL_4`) and critical `< 24h` (`20`, blocks `LEVEL_4`). Rollovers MUST follow `DUAL_DS_OVERLAP_ADD` (publish new DS alongside old, wait parent/resolver TTL overlap, then retire old DS — never swap atomically in one step).
3. **NSEC and NSEC3 Behaviour (`RFC 4034`, `RFC 5155`, `RFC 9276`):**
   - **Important RFC 5155 §4.1.2 vs §3.1.2 distinction:** The **Opt-Out flag (`0x01`)** exists **only on `NSEC3` records (RR type `50`, §3.1.2)** — it permits unsigned delegations inside a signed parent zone, so a subdomain under Opt-Out MUST NOT be assumed bogus without checking the authenticated denial proof. On **`NSEC3PARAM` records (RR type `51`, §4.1.2)**, the Flags field MUST be `0`; any `NSEC3PARAM` RR with `flags != 0` MUST be ignored (`mustIgnore: true`).
   - Recommend reporting `NSEC` vs `NSEC3` (per `RFC 9276`, `iterations > 0` is discouraged to avoid CPU-exhaustion DoS, and empty salt is recommended).
   - Reference helpers implemented in `reference/python/dnssec_crypto_ref.py`: `parse_nsec3param_rdata()` (RFC 5155 §4.1.2) and `parse_nsec3_flags()` (RFC 5155 §3.1.2).
4. **Measurement Confidence & Evidence Quality (Separate from Cryptographic Correctness):**
   - Record explicitly: `resolverCount`, `heterogeneousEngineCount`, `passesCompleted`, `passGapSeconds`, `rawBytesRetained` (`bool`), `wireRrsigVerified` (`bool`), `truncatedRetriedTcp` (`bool`), and `disagreementCount`.
   - **Rule:** High measurement confidence on an unsigned zone (`confidence = HIGH`, `classification = UNSIGNED`) MUST remain distinct from a low-confidence transient error (`confidence = LOW`, `classification = INDETERMINATE`).

---

## 3. Scoring Weight Methodology & Critical-Failure Caps (`1.0.0-dg-dts-draft`)

- **Technical Dimensions (1–8):** `deploymentCoverage`, `chainOfTrust`, `algorithmHygiene`, `keyManagement`, `signatureLifecycle`, `delegationConsistency`, `infrastructureResilience`, `recursiveValidation`.
- **Governance Dimensions (9–12, `null` when unattested — never inferred from DNS):** `operationalMonitoring`, `incidentDetectionRecovery`, `changeManagement`, `evidenceAuditability`.
- **Roll-Up Formula:**
  - `deployment = avg(dim 1, dim 2, dim 6)`
  - `cryptographicHygiene = avg(dim 3, dim 4, dim 5)`
  - `operationalReliability = avg(dim 7, dim 8, dim 9..12)`
  - `technicalAvg = avg(deployment, cryptographicHygiene, avg(dim 7, dim 8))`
  - `overallAssurance`: if `govAvg` attested → `round(0.75 * technicalAvg + 0.25 * govAvg)`; if unattested → `round(0.85 * technicalAvg)` (capped at `<= 85`, `LEVEL_2`).
- **Critical-Failure Anti-Gaming Caps (Stronger performance elsewhere can NEVER conceal failure):**
  - `SIGNED_BROKEN` or invalid resolver counts → **`overall <= 20`**, max **`LEVEL_1`**
  - `SIGNED_NOT_VALIDATING` (half-signed, no DS) → **`overall <= 35`**, max **`LEVEL_1`**
  - `UNSIGNED` → **`overall = 15`**, **`LEVEL_0`** *(emitted as `LEVEL_0_UNASSESSED` in the schema/verifier for both unassessed and assessed `UNSIGNED` zones)*
  - Partial / disagreeing resolvers (`!multiVantageValidated`) → **`overall <= 59`**, max **`LEVEL_1`**
  - Deprecated/unknown `DNSKEY` alg or `DS` digest (`SHA-1`, `GOST`, `alg 99`, `digest 99`) or `RRSIG < 72h` or `domainCoverage < 90%` → **blocks `LEVEL_4`**
  - Missing/self-issued/expired/future-dated external audit → **blocks `LEVEL_5`**

*(Semantic versioning follows `governance/GOVERNANCE.md`: `MAJOR` increments for breaking control, scoring, or cap changes and never retroactively rewrites historical datasets; `MINOR` increments for new optional controls, crosswalks, or conformance vectors; `PATCH` increments for editorial clarifications and typo fixes.)*

---

## 4. Compatibility, Conformance & Institutional Adoption Model

- **Backward Compatibility:** `conformance/vectors.json` (`22` core vectors, `SHA-256 = 95869f2dfa5343104c760419241ca3d27c29c50ee8e30b2ba502ffd50430e381`) is **immutable** for `v1.0-draft`. Additional vectors ship as versioned additive files (`conformance/vectors-extended-v1.1.json`, `V23–V30`).
- **Serving All 7 Financial-Sector Audiences:**
  1. **Central Banks:** Sovereign/self-hosted collector mode + neutral national-register trends.
  2. **Commercial & Digital Banks:** Multi-provider monitoring (apex + API + online banking subdomains) + DORA/NIS2 vendor portfolios (`50–500` third parties).
  3. **Fintechs & PSPs:** Free browser check + live trust-center badge + CI/CD checks + continuous monitoring.
  4. **Exchanges & Financial Market Infrastructure (FMIs):** Two-person change gates, dual-DS overlap rollover verification, WORM-anchored evidence packs.
  5. **Insurers:** Anonymous cohort benchmarking + non-certifying risk-underwriting context (totals only, zero shaming).
  6. **Financial Technology Suppliers:** Self-serve unsigned snapshots for incoming bank TPRM questionnaires.
  7. **Regulators & Supervisors:** Reproducible, provider-independent open methodology (`draft-secchi-dg-dts-00`), zero vendor lock-in, zero pay-to-score.
- **Public Benchmark Privacy Rule:** Zero private customer findings ever enter public benchmarks. Public benchmarks derive solely from official public registers, totals only, zero entity/domain/brand-TLD names, explicit non-endorsement notice, and `2/5` business-day dispute SLA.
