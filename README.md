# Dexmond Global DNS Trust Standard (`DG-DTS v1.0-draft`)

**Status:** Proposed open technical framework — seeking independent peer review.  
**Not** an officially recognized industry standard, **not** an IETF consensus document, **not** an accreditation, and **not** a regulatory certification. Alignment with DG-DTS supplies supporting technical evidence only and does **not** establish compliance with DORA, NIS2, NIST, ISO/IEC 27001, or any law or regulation.

## Why DG-DTS Exists
Binary "DNSSEC enabled/disabled" reporting hides signed-but-broken zones (`SERVFAIL`), half-signed zones (`DNSKEY` without parent `DS`), deprecated algorithms (`SHA-1` per RFC 9905, `ECC-GOST` per RFC 9906), and unattested governance. DG-DTS separates:
1. **Authoritative signing** vs. **recursive validation** (`CD=0` vs. `CD=1`).
2. **Publicly observable technical controls** (Domain A) vs. **attested organizational governance** (Domain B, `null` when unattested).
3. **Progressive assurance levels (`LEVEL_0`–`LEVEL_5`)** with hard anti-gaming caps (`SIGNED_BROKEN <= 20`, `SIGNED_NOT_VALIDATING <= 35`, `UNSIGNED = 15`, unattested governance `<= 85` / `LEVEL_2`, zero vendor self-certification for `LEVEL_5`).

## Repository Layout
| Path | Contents |
|---|---|
| `draft/draft-secchi-dg-dts-00.{xml,txt}` | **Posted IETF Internet-Draft** (`Individual Submission`, Informational, `2026-12-30`) — `https://datatracker.ietf.org/doc/draft-secchi-dg-dts/` (working draft for review, NOT an RFC or IETF consensus document) |
| `draft/draft-dexmond-dns-trust-standard-00.{md,xml,txt,html}` | Pre-submission staging snapshot retained for reference (superseded by posted `draft-secchi-dg-dts-00`) |
| `schema/dg-dts-assessment.schema.json` | JSON Schema Draft 2020-12 locking `isRegulatoryCertification: false` |
| `conformance/vectors.json` | 22 deterministic RFC 2606 `.example` vectors (`SHA-256: 95869f2d...e381`) |
| `conformance/check_conformance.mjs` | Zero-dependency Node.js conformance runner + Draft 2020-12 validator (local CLI only) |
| `reference/python/dg_dts_verifier.py` | Clean-room, stdlib-only Python 3 reference verifier (byte-identical 22/22 parity with Node engine) |
| `crosswalk/REGULATORY-CROSSWALK.json` | 26 controls mapped to 22 authorities (RFC 9364/9904/9905/9906/9615, NIST SP 800-81r3, CA/B Forum, DORA, NIS2, ISO 27001:2022) |
| `governance/GOVERNANCE.md` & `ADOPTION-ROADMAP.md` | Zero pay-to-score rule, conflict-of-interest firewall, 2/5-day dispute SLA, 5-track adoption roadmap |
| `outreach/` | Draft review briefings & IETF submission checklist (**drafts only — not sent**) |

## Run Conformance Offline (Zero API Key, Zero Telemetry)

```bash
# Python 3 clean-room reference verifier (stdlib only, zero network)
python3 -B reference/python/dg_dts_verifier.py \
  --vectors conformance/vectors.json \
  --schema schema/dg-dts-assessment.schema.json

# Node.js conformance checker (against your own local engine module — local CLI only!)
node conformance/check_conformance.mjs \
  --vectors conformance/vectors.json \
  --schema schema/dg-dts-assessment.schema.json \
  --engine ./path/to/your-engine.js
```

## DNSSEC Scope Boundary
DNSSEC provides **origin authentication and data integrity** for DNS answers. It does **not** encrypt DNS queries (use DoT/DoH/DoQ) and does **not** protect against DDoS, registrar account compromise, or application-layer vulnerabilities.

## Public Hub & Corrections
- Live hub: https://dexmond.com/dg-dts-framework.html
- Posted IETF Internet-Draft (`-00`, Individual Submission): https://datatracker.ietf.org/doc/draft-secchi-dg-dts/
- Corrections & disputes: https://dexmond.com/dnssec-dispute.html · `support@dexmond.com`
