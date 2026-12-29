# DG-DTS Open Governance Charter (`v1.0-draft`)

**Framework:** Dexmond Global DNS Trust Standard (`DG-DTS`)  
**Current Steward:** Dexmond Technologies Ltd (CRO 821095, Republic of Ireland)  
**Status:** Proposed Open Technical Framework — seeking independent multi-stakeholder review.

## 1. Why Governance Separates the Standard from the Vendor
Global adoption fails when a single vendor controls scoring rules secretly, charges for better scores, or self-awards its highest tier. DG-DTS enforces five structural neutrality guarantees:

1. **Zero Pay-to-Score Rule:** No commercial contract, subscription tier, or sponsorship may alter a DG-DTS score, anti-gaming cap, classification, or assurance level.
2. **Zero Self-Certification:** Dexmond **cannot** award `LEVEL_5_INDEPENDENTLY_VERIFIED` to itself or solely on its own tooling; `LEVEL_5` requires an unexpired external attestation asserting `independentFromDexmond: true`.
3. **Open Specification & Offline Conformance:** Anyone may download the specification, JSON Schema, conformance test vectors, and checker script and verify outputs offline with zero API key, zero license fee, and zero telemetry sent to Dexmond.
4. **Neutral, Dated Evidence:** Public measurements state the exact scan UTC date, resolver set, query tuples, and methodology SHA-256. Unsigned zones are reported neutrally as `UNSIGNED`, never as "broken", "insecure", or "untrustworthy".
5. **Commercial Firewall:** Commercial products (including DNSSEC Guardian) are *implementers* of DG-DTS, never the sole arbiter of compliance with it.

## 2. Proposed Licensing (Owner Confirmation Before External Release)
To maximize global implementation while preserving specification integrity:
- **Specification text & crosswalks** (`draft-dexmond-dns-trust-standard-00.{md,xml}`, `GOVERNANCE.md`, `REGULATORY-CROSSWALK.json`): **CC BY 4.0** (free to copy, adapt, translate, and implement with attribution).
- **Conformance checker, JSON Schema & test vectors** (`check_conformance.mjs`, `dg-dts-assessment.schema.json`, `vectors.json`): **Apache License 2.0** (patent grant, commercial-friendly implementation).

*(Final license file placement in a public repository requires explicit owner confirmation.)*

## 3. Revision Lifecycle & Semantic Versioning
| Stage | Meaning | Gate to Advance |
|---|---|---|
| `Working Draft (draft-*-00)` | Initial proposal published for scrutiny. | Complete RFC-style draft + schema + passing conformance suite. |
| `Public Review (60–90 days)` | External comment window open to DNS operators, cryptographers, banks, and auditors. | Every substantive critique logged with an accept/reject/defer disposition table. |
| `Release Candidate (RC)` | Feature-frozen edition incorporating peer feedback. | Independent adversarial re-test + ≥2 independent interoperable implementations. |
| `Normative Edition (v1.0)` | Stable edition with immutable SHA-256 digest and errata log. | Independent Technical Review Committee approval + conflict-of-interest disclosures. |

- **`MAJOR`** increments for breaking control/scoring/cap changes (never retroactively rewrites historical benchmark datasets).
- **`MINOR`** increments for new optional controls, new crosswalks (e.g., new RFC or regulatory updates), or additional conformance vectors.
- **`PATCH`** increments for editorial clarifications and typo fixes only.

## 4. Independent Technical Review Committee (Target Structure — Not Yet Seated)
*Note: Zero external members are claimed as seated today.* The target composition for independent stewardship comprises:
- DNS protocol engineers / authoritative & recursive operators
- Applied cryptographers / key-management specialists
- Financial-sector CISOs & operational-resilience architects
- Independent external auditors & standards-body liaisons
- Academic network-measurement researchers

Members disclose financial/vendor affiliations publicly; vendors hold no unilateral veto over technical errata or benchmark methodology disputes.

## 5. Correction, Dispute & Appeal SLA
- Any operator or institution may challenge a finding or methodology interpretation via `https://dexmond.com/dnssec-dispute.html` or `support@dexmond.com`.
- **Acknowledgement target:** within **2 business days**.
- **Independent re-check target:** within **5 business days**, with raw timestamped responses retained and SHA-256 hashed.
- **Public correction:** Confirmed errors are patched with an explicit dated errata note; unresolved methodological disagreements are preserved in the public minority-comment log.
