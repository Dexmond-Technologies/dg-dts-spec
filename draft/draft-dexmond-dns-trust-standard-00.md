# Dexmond Global DNS Trust Standard (DG-DTS): A Measurable Framework for DNSSEC Deployment, Validation, and Operational Assurance

**Document:** `draft-dexmond-dns-trust-standard-00`  
**Stream:** Informational / Independent Submission Track (NOT YET SUBMITTED to IETF Datatracker)  
**Intended Status:** Proposed Open Technical Framework (Working Draft v1.0-draft)  
**Expires:** 2 July 2027  
**Author:** Mirko Secchi, Dexmond Technologies Ltd (CRO 821095), Dunlough, Trim, Co. Meath, C15 V009, Ireland  
**Contact:** `secchimirko@dexmond.com`  
**Date:** 30 December 2026  

---

## Abstract

This document specifies **DG-DTS v1.0-draft** (Dexmond Global DNS Trust Standard), a vendor-neutral, evidence-based technical and operational framework for measuring, validating, and reporting Domain Name System Security Extensions (DNSSEC) deployment and operational assurance. DG-DTS separates authoritative zone signing from recursive validation, separates publicly observable technical controls from attested organizational governance controls, applies deterministic anti-gaming score caps so broken signed zones cannot be misreported as protected, and defines six progressive assurance levels (`LEVEL_0` through `LEVEL_5`).

This document is an **independent draft proposal** published for public technical peer review. It is **not** an IETF consensus document, **not** an officially recognized industry standard, **not** an accreditation, and **not** a regulatory certification. Alignment with DG-DTS does not by itself establish compliance with any law or regulation.

## Status of This Memo

This draft has **not** been submitted to the IETF Datatracker and has **not** received IETF consensus, endorsement from any standards development organization, or approval from any financial regulator. It is published by Dexmond Technologies Ltd in RFC-style structure to facilitate independent technical review, reproducible conformance testing, and discussion in appropriate DNS and security engineering forums.

## Table of Contents

1. Introduction and Scope Boundaries
2. Requirements Language
3. Asset Attribution and Terminology
4. Normative Control Requirements (DG-DTS v1.0-draft)
   - 4.1 Domain A: Publicly Observable Technical Controls
   - 4.2 Domain B: Attested Organizational Governance Controls
5. Scoring Model and Anti-Gaming Invariants
6. Progressive Assurance Levels (0–5)
7. Independent Conformance Verification
8. Security Considerations
9. Privacy Considerations
10. Operational Impact Considerations
11. IANA Considerations
12. Normative and Informative References

---

## 1. Introduction and Scope Boundaries

DNSSEC (`RFC 9364`, BCP 237) provides cryptographic origin authentication and data integrity for DNS answers. Historically, public and enterprise reporting has collapsed DNSSEC posture into a binary "enabled/disabled" flag. That binary framing hides three critical operational failures:

1. **Signed-but-broken zones** (mismatched `DS`/`DNSKEY`, expired `RRSIG`, or `SERVFAIL` under validating resolvers) misclassified as "protected".
2. **Half-signed zones** (active `DNSKEY` at the child authoritative nameserver without a matching parent `DS` record) misclassified as validating.
3. **Conflation of technical DNS observations with governance maturity** (treating public DNS records as proof of rollover testing, change approval, or incident response).

DG-DTS resolves these failure modes through 26 discrete, testable controls split across Domain A (observable via public DNS) and Domain B (evidenced through explicit governance attestation), a strict separation of authoritative signing vs. recursive validation, and a zero-dependency open conformance vector suite.

**Scope Boundary:** DNSSEC provides **origin authentication and data integrity** for DNS data only. It does **not** encrypt DNS queries or responses (confidentiality requires DoT, DoH, or DoQ) and does **not** protect against DDoS, registrar account compromise, compromised authoritative APIs, or application-layer vulnerabilities.

## 2. Requirements Language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in BCP 14 (`RFC 2119`, `RFC 8174`) when, and only when, they appear in all capitals, as shown here.

## 3. Asset Attribution and Terminology

Implementations assessing an organization's domain inventory **MUST** classify each DNS zone into exactly one attribution category before computing coverage ratios:

- **`OWNED`**: An apex or sub-zone legally owned and directly operated by the assessed organization.
- **`CONTROLLED`**: A brand, subsidiary, or operational zone under direct organizational control.
- **`DELEGATED`**: A delegated sub-zone or partner-hosted operational zone.
- **`THIRD_PARTY_MANAGED`**: A SaaS, CDN, or vendor-owned domain. Implementations **MUST** track these separately and **MUST NOT** include them in the primary `OWNED` domain coverage numerator or denominator.

Key terms:

- **Independent Validating Resolver**: A DNSSEC-validating recursive resolver operated by an organization distinct from the other resolvers in the measurement quorum (for example, Cloudflare `1.1.1.1` and Google `8.8.8.8`, or self-operated Unbound instances).
- **Authoritative Signing State**: Presence or absence of `DNSKEY`, `RRSIG`, and `CDS`/`CDNSKEY` records retrieved directly from authoritative nameservers or with `CD=1`.
- **Recursive Validation State**: Outcome observed with `CD=0` and `DO=1` (`AD=1` validating, `NOERROR` with `AD=0` unsigned/not-validating, or `SERVFAIL` bogus/failure).
- **Unattested Governance**: Absence of explicit verifiable operational evidence for Domain B controls. Implementations **MUST** represent unattested governance dimensions as `null` rather than guessing or assigning a default score.

## 4. Normative Control Requirements (DG-DTS v1.0-draft)

### 4.1 Domain A: Publicly Observable Technical Controls

| Control ID | Normative Requirement | RFC / External Basis |
|---|---|---|
| `DG-DTS-DEP-01` | Critical `OWNED`/`CONTROLLED` zones **MUST** publish a `DNSKEY` RRset and matching parent `DS` RRset to qualify as deployed. | RFC 4033/4034/4035, RFC 9364 |
| `DG-DTS-DEP-02` | Validating status **MUST** require `AD=1` across at least 2 independent validating resolvers (4 resolvers or 2 independent two-pass runs are **RECOMMENDED** for public research benchmarks). | RFC 9364, NIST SP 800-81r3 |
| `DG-DTS-DEP-03` | Signed zones **MUST** provide valid authenticated denial of existence (`NSEC` or `NSEC3`). Implementations **SHOULD** flag excessive `NSEC3` iteration counts. | RFC 4034, RFC 5155, RFC 9276 |
| `DG-DTS-CRY-01` | Active signing algorithms **MUST** be evaluated against the live IANA DNSSEC Algorithm Numbers registry per **RFC 9904** (obsoleting RFC 8624). SHA-1 signature algorithms (`RSASHA1`, `RSASHA1-NSEC3-SHA1`) are deprecated per **RFC 9905** and `ECC-GOST` (12) is deprecated per **RFC 9906**; neither **MAY** satisfy `LEVEL_4`. Preferred algorithms include ECDSAP256SHA256 (13), ECDSAP384SHA384 (14), Ed25519 (15), and Ed448 (16); RSASHA256 (8) is acceptable; RSASHA512 (10) is `NOT RECOMMENDED` for signing. Unregistered or unknown algorithms **MUST** fail closed and block `LEVEL_4`. | RFC 9904, RFC 9905, RFC 9906, NIST SP 800-81r3 |
| `DG-DTS-CRY-02` | Parent `DS` records **SHOULD** use SHA-256 (digest type 2) or SHA-384 (digest type 4). SHA-1 `DS` (digest type 1, **RFC 9905**), GOST `DS` (digest type 3, **RFC 9906**), and unknown digest types **MUST** be flagged and **MUST NOT** satisfy `LEVEL_4`. | RFC 9904, RFC 9905, RFC 9906 |
| `DG-DTS-CRY-03` | Zones **SHOULD** maintain documented KSK/ZSK separation or CSK policy and honor `RFC 5011` revocation flags. | RFC 5011, RFC 6781 |
| `DG-DTS-SIG-01` | Implementations **MUST** classify expired, not-yet-valid, or non-positive-window `RRSIG` records as broken (`SIGNED_BROKEN`). | RFC 4035 |
| `DG-DTS-SIG-02` | Remaining `RRSIG` validity margin **SHOULD** be monitored proportionally to signer window (online vs. offline signing) and reported as `null` when `RRSIG` TTLs are not observed. | RFC 6781, NIST SP 800-81r3 |
| `DG-DTS-DEL-01` | At least one parent `DS` record **MUST** cryptographically match an active child `DNSKEY` digest; orphan `DS` without `DNSKEY` **MUST** classify `SIGNED_BROKEN`. Stale extra `DS` records remaining beyond rollover overlap **SHOULD** be flagged. | RFC 4034, RFC 7583 |
| `DG-DTS-DEL-02` | Automated bootstrapping and delegation signaling (`CDS`/`CDNSKEY`) **MAY** be published and evaluated for readiness under **RFC 9615**, **RFC 7344**, and **RFC 8078**. | RFC 9615, RFC 7344, RFC 8078 |
| `DG-DTS-RES-01` | Zones **SHOULD** operate at least 2 diverse authoritative nameservers with consistent parent/child `NS` delegation and `SOA` serials. | RFC 9364, NIST SP 800-81r3 |
| `DG-DTS-RES-02` | `CAA` lookups **SHOULD** validate cleanly under `CD=0` so automated TLS certificate issuance/renewal is not blocked by broken DNSSEC (relevant to CA/B Forum `SC-085v2` and shorter `SC-081v3` lifetimes). | RFC 8659, CA/B Forum SC-085v2 |
| `DG-DTS-VAL-01` | Implementations **MUST** record authoritative signing state separately from recursive validation state (`CD=0` vs. `CD=1`). | RFC 9364, NIST SP 800-81r3 |

### 4.2 Domain B: Attested Organizational Governance Controls

Domain B controls **MUST NOT** be inferred from public DNS responses alone. Missing evidence **MUST** leave the corresponding dimension `null`.

| Control ID | Normative Requirement | Evidence Format |
|---|---|---|
| `DG-DTS-GOV-01` | Domain ownership/authorization **MUST** be verified before continuous active monitoring or any record mutation. | Single-use DNS TXT challenge receipt |
| `DG-DTS-GOV-02` | Continuous monitoring **MUST** run at a criticality-appropriate cadence (financial-sector profile `DG-DTS-FIN` recommends ≤5 min payment, ≤10 min online banking, ≤60 min corporate). | Monitor policy + timestamped history |
| `DG-DTS-GOV-03` | Historical DNSSEC state **SHOULD** be retained in an append-only store (3–7 years recommended for financial entities). | Append-only history log digest |
| `DG-DTS-INC-01` | Authenticated alerting (e.g., HMAC-SHA256 webhooks, SIEM, SOC) **MUST** be active for `LEVEL_3+`. | Signed delivery log |
| `DG-DTS-INC-02` | A dated incident escalation playbook covering `SERVFAIL` and TLS-renewal outages **MUST** be attested for `LEVEL_4+`. | Dated playbook attestation |
| `DG-DTS-INC-03` | A documented rollback plan **MUST** exist prior to any production `DS`, `DNSKEY`, or delegation modification. | Change-ticket rollback reference |
| `DG-DTS-CHG-01` | Tooling **MUST** operate read-only by default and **MUST NOT** perform silent automatic `DS`, `DNSKEY`, or delegation changes. | Configuration audit |
| `DG-DTS-CHG-02` | Production `DS`/key changes **MUST** enforce two-person approval (`requester != approver`) with expiring authorization tokens for `LEVEL_4+`. | Approval ledger record |
| `DG-DTS-CHG-03` | Key rollovers **SHOULD** follow `RFC 7583` timing calculations and dual-`DS` overlap (`>= 3600s + parent TTL`). | Practice statement (`RFC 6841`) |
| `DG-DTS-AUD-01` | Assessment and remediation receipts **SHOULD** be cryptographically signed (reference engine supports Ed25519 + ML-DSA-65). | Verifiable signed receipt |
| `DG-DTS-AUD-02` | Audit trails **MUST** be tamper-evident (SHA-256 hash chain) with secrets redacted prior to hashing. | Hash-chain verification output |
| `DG-DTS-AUD-03` | Multi-tenant platforms **MUST** enforce strict tenant isolation, RBAC, verified identity, and MFA. | IAM + negative-test evidence |
| `DG-DTS-AUD-04` | `LEVEL_5` **MUST** require an unexpired external audit attestation asserting `independentFromDexmond: true` (or independence from the scoring tool vendor) with a 64-hex SHA-256 evidence digest. Production verifiers **MUST** cryptographically verify the external auditor signature; metadata validation alone is insufficient. | External signed attestation |

## 5. Scoring Model and Anti-Gaming Invariants

Conforming implementations report **five separate axes** (`0–100` or `null`): `deployment`, `cryptographicHygiene`, `operationalReliability`, `domainCoverage`, and `overallAssurance`.

When governance is attested, `overallAssurance` combines technical (`75%`) and governance (`25%`) averages. When governance is unattested (`null`), `overallAssurance` is scaled by `0.85` (leaving governance headroom so DNS observations alone can never yield `100`).

Conforming implementations **MUST** enforce the following hard caps:

1. **`SIGNED_BROKEN`:** `overallAssurance` **MUST** be `<= 20`.
2. **`SIGNED_NOT_VALIDATING`** (`DNSKEY` without matching parent `DS`): `overallAssurance` **MUST** be `<= 35`.
3. **`UNSIGNED`:** `overallAssurance` **MUST** be `15`, and classification **MUST** be `UNSIGNED` (never labeled "broken", "insecure", or "vulnerable").
4. **Partial resolver disagreement (`INDETERMINATE`):** `overallAssurance` **MUST** be `<= 59`; impossible resolver counts (`validatedByResolvers > totalResolversChecked`) **MUST** fail closed (`<= 20`).
5. **Unattested governance:** `overallAssurance` **MUST** be `<= 85`, and assurance level **MUST NOT** exceed `LEVEL_2_DNSSEC_VALIDATED`.
6. **Zero self-certification:** No tool vendor **MAY** self-award `LEVEL_5_INDEPENDENTLY_VERIFIED`.

## 6. Progressive Assurance Levels (0–5)

| Level | Code | Entry Criteria Summary |
|---|---|---|
| 0 | `LEVEL_0_UNASSESSED` | No valid measurement, unreachable/`NXDOMAIN`, `UNSIGNED` zone (no DNSSEC deployed), or unresolved hold. |
| 1 | `LEVEL_1_DNSSEC_OBSERVED` | `DNSKEY` or `DS` observed, but multi-vantage validation requirements are not met (includes broken or half-signed zones). |
| 2 | `LEVEL_2_DNSSEC_VALIDATED` | `AD=1` across ≥2 independent resolvers, matched `DS↔DNSKEY`, zero broken findings, `overallAssurance >= 60`. Validating deprecated algorithms remain eligible for Level 2/3 with scoring penalties but are blocked from Level 4. |
| 3 | `LEVEL_3_CONTINUOUSLY_MONITORED` | `LEVEL_2` + verified ownership + continuous monitoring + historical retention + active alerting. |
| 4 | `LEVEL_4_OPERATIONALLY_ASSURED` | `LEVEL_3` + non-deprecated/known active algorithms & DS digests + `>= 2` NS + `signatureLifecycle >= 70` + two-person approval + rollback plan + attested playbook + immutable audit log + signed receipts + `domainCoverage >= 90` + `overallAssurance >= 80`. |
| 5 | `LEVEL_5_INDEPENDENTLY_VERIFIED` | `LEVEL_4` + valid, unexpired independent third-party audit attestation (`independentFromDexmond: true`, valid SHA-256 digest, `issuedAtIso <= now < validUntilIso`, signature verified at control-plane layer). |

All levels set `isRegulatoryCertification: false`.

## 7. Independent Conformance Verification

To eliminate vendor lock-in, DG-DTS defines a JSON Schema (`dg-dts-assessment.schema.json`, Draft 2020-12) and a deterministic conformance vector suite (`vectors.json`) containing 22 test vectors spanning `LEVEL_0` through `LEVEL_5` plus anti-gaming cap and fail-closed tests. Third-party implementations **MAY** execute the zero-dependency checker (`check_conformance.mjs`) offline as a local CLI tool with no API key or network telemetry.

## 8. Security Considerations

- **No active exploitation or excessive DNS traffic:** Measurement nodes **MUST** respect bounded per-resolver query rates, backoff on transient `SERVFAIL`/429 responses, and avoid amplification or unauthorized zone walking.
- **SSRF and input validation:** Assessment APIs **MUST** reject private/loopback/link-local IPs, internal TLDs (`.local`, `.internal`, `.invalid`, `.onion`), CRLF/control characters, and enforce hard response-size caps on DoH HTTP responses.
- **Key material and signing integrity:** Signing seeds used for attestation receipts **MUST** fail closed when malformed and be zeroized after use where supported.
- **Oracle prevention:** Public error responses **SHOULD** avoid distinguishing internal policy denials from non-existent internal hostnames.
- **No automated destructive writes:** Tools implementing DG-DTS **MUST** require explicit human authorization, two-person approval where configured, and documented rollback plans prior to modifying `DS`, `DNSKEY`, or delegation records.
- **Honest threat boundary:** Implementations **MUST** state prominently that DNSSEC does not provide confidentiality (encryption) and does not replace TLS, email authentication enforcement, or endpoint security.

## 9. Privacy Considerations

Passive or authorized DNSSEC assessment of public domain apex records (`SOA`, `NS`, `DS`, `DNSKEY`, `RRSIG`) queries publicly published infrastructure metadata and does not require collecting end-user browsing traffic or personal data. Named publications **MUST NOT** identify individual staff members and **SHOULD** follow a documented correction/appeal procedure and advance notification period before naming organizations in public comparative research.

## 10. Operational Impact Considerations

Operators transitioning zones toward `DG-DTS-DEL-01` and `DG-DTS-CRY-01` **MUST** account for TTL propagation and caching during algorithm rollovers (`RFC 7583`) and verify `CAA` validation (`DG-DTS-RES-02`) before rotating keys so automated TLS certificate renewals are not disrupted. Transient resolver faults (`SERVFAIL` at one vantage) **MUST** be surfaced as an indeterminate/inconclusive observation rather than misattributed as operator misconfiguration.

## 11. IANA Considerations

This document has no IANA actions and creates no new IANA registries. Algorithm classification references the existing IANA "DNS Security Algorithm Numbers" registry maintained under the update process defined in **RFC 9904**.

## 12. Normative and Informative References

### 12.1 Normative References

- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC4033]** Arends, R., et al., "DNS Security Introduction and Requirements", RFC 4033, March 2005.
- **[RFC4034]** Arends, R., et al., "Resource Records for the DNS Security Extensions", RFC 4034, March 2005.
- **[RFC4035]** Arends, R., et al., "Protocol Modifications for the DNS Security Extensions", RFC 4035, March 2005.
- **[RFC5155]** Laurie, B., et al., "DNS Security (DNSSEC) Hashed Authenticated Denial of Existence", RFC 5155, March 2008.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC9364]** Hoffman, P., "DNS Security Extensions (DNSSEC)", BCP 237, RFC 9364, February 2023.
- **[RFC9904]** Hardaker, W., and W. Kumari, "DNSSEC Cryptographic Algorithm Recommendation Update Process", RFC 9904, November 2025 (obsoletes RFC 8624).
- **[RFC9905]** Hardaker, W., and W. Kumari, "Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms", RFC 9905, November 2025.
- **[RFC9906]** Hardaker, W., and W. Kumari, "Deprecate Usage of ECC-GOST within DNSSEC", RFC 9906, November 2025.

### 12.2 Informative References

- **[RFC5011]** StJohns, M., "Automated Updates of DNS Security (DNSSEC) Trust Anchors", RFC 5011, September 2007.
- **[RFC6781]** Kolkman, O., et al., "DNSSEC Operational Practices, Version 2", RFC 6781, December 2012.
- **[RFC6841]** Ljunggren, F., et al., "A Framework for DNSSEC Policies and DNSSEC Practice Statements", RFC 6841, January 2013.
- **[RFC7344]** Kumari, W., et al., "Automating DNSSEC Delegation Trust Maintenance", RFC 7344, September 2014.
- **[RFC7583]** Morris, S., et al., "DNSSEC Key Rollover Timing Considerations", RFC 7583, October 2015.
- **[RFC8078]** Wouters, P., et al., "Managing DS Records from the Parent via CDS/CDNSKEY", RFC 8078, March 2017.
- **[RFC8659]** Hallam-Baker, P., et al., "DNS Certification Authority Authorization (CAA) Resource Record", RFC 8659, November 2019.
- **[RFC9276]** Hardaker, W., and V. Dukhovni, "Guidance for NSEC3 Parameter Settings", BCP 236, RFC 9276, August 2022.
- **[RFC9615]** Thomassen, P., and N. Wisiol, "Automatic DNSSEC Bootstrapping Using Authenticated Signals from the Zone's Operator", RFC 9615, July 2024.
- **[NIST-SP-800-81r3]** Rose, S., C. Liu, and R. Gibson, "Secure Domain Name System (DNS) Deployment Guide", NIST SP 800-81 Revision 3, Finalized 19 March 2026.
- **[DORA]** Regulation (EU) 2022/2554 on digital operational resilience for the financial sector (supporting evidence mapping only).
- **[NIS2]** Directive (EU) 2022/2555 on measures for a high common level of cybersecurity across the Union (supporting evidence mapping only).
- **[ISO27001]** ISO/IEC 27001:2022, Information security, cybersecurity and privacy protection — Annex A (supporting evidence mapping only).
