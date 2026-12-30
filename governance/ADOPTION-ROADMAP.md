# DG-DTS Global Standardization & Adoption Roadmap

**Status:** Living Adoption Roadmap — `draft-secchi-dg-dts-00` **posted** `2026-12-30` (Individual Submission, Informational — **not** an RFC, consensus document, or official standard); `dg-dts-spec` public repository and `dexmond.com/standards/dg-dts/` download hub are live.  
**Last Updated:** 2026-12-31

An actual global standard cannot be declared by marketing copy. Standards such as DNSSEC (`RFC 9364`), DMARC (`RFC 7489`), `security.txt` (`RFC 9116`), SLSA, and OpenSSF Scorecard earned global adoption through five disciplined tracks:

## Track 1 — IETF Submission Track (Informational / Independent Submission)
- **Posted:** **`draft-secchi-dg-dts-00`** (2026-12-30, Individual Submission, Informational) at **`https://datatracker.ietf.org/doc/draft-secchi-dg-dts/`** (note: working Internet-Draft for discussion — **not** an RFC, IETF consensus document, or official standard).
- **Remaining steps (owner approval required before uploading):**
  1. Run `xml2rfc --v3 --text --html draft-dexmond-dns-trust-standard-00.xml` in an environment with `xml2rfc` installed to verify zero schema errors/warnings (`idnits` clean).
  2. Upload to `https://datatracker.ietf.org/submit/` targeting **Independent Submission Stream** (Informational) or request technical discussion on the `dnsop@ietf.org` mailing list *as a draft seeking review* (never imply WG adoption).
  3. Incorporate mailing-list critiques into `-01`, `-02` revisions with full disposition tracking.

## Track 2 — DNS Operator & Measurement Community Peer Review
- **Target forums (no endorsement claimed):** DNS-OARC workshops, RIPE NCC DNS Working Group, ICANN SSAC public input, CENTR technical groups.
- **What to bring (NOT sales slides):**
  - Open `vectors.json` + `check_conformance.mjs` (22 reproducible vectors with full JSON Schema validation).
  - Round 4 dual-resolver two-pass measurement methodology (`600 s` gap, transient `SERVFAIL` honesty rule, `INCONCLUSIVE_PASSES_DIFFER`).
  - Empirical aggregate datasets only (with neutral dated wording and zero unverified claims).

## Track 3 — Standalone Open-Source Specification Repository
- **Why:** Banks, regulators, and rival DNS vendors will NOT adopt a standard trapped inside a private commercial repository.
- **Action (owner approval required to create public repo):** Publish a dedicated clean repository (e.g., `Dexmond-Technologies/dg-dts-spec`) containing **only**:
  - `draft-secchi-dg-dts-00.{txt,xml}` (posted Individual Informational draft) and prior editorial snapshot `draft-dexmond-dns-trust-standard-00.{md,xml}`
  - `dg-dts-assessment.schema.json`
  - `conformance/vectors.json` & `conformance/check_conformance.mjs`
  - `REGULATORY-CROSSWALK.json`, `GOVERNANCE.md`, `LICENSE-CC-BY-4.0`, `LICENSE-APACHE-2.0`
  - **Zero** internal paths, secrets, customer data, or commercial Guardian internals.
- Tag releases with immutable SHA-256 digests and accept public GitHub Issues / Pull Requests for errata.

## Track 4 — Interoperable Implementations & Financial-Sector Pilots
- **Goal:** At least **2 independent third-party implementations** passing 100% of `vectors.json` (e.g., an independent Go/Python/Rust checker alongside Dexmond's Node reference engine).
- **Read-only bank pilots:** Offer zero-migration assessment pilots using `DG-DTS-FIN` (`https://dexmond.com/bank-pilot-pack.html`), separating `.bank`/`.bank.in` registry-mandated cohorts from non-mandated domains, and inviting independent external auditors to validate `LEVEL_5` evidence bundles.

## Track 5 — Regulatory & Standards Consultation Briefings
- **Target bodies (informational technical input only, zero claimed endorsement):** ENISA, EBA / ESAs (DORA ICT resilience context), BIS Innovation Hub, national central banks & CERTs, NIST NCCoE (follow-up aligned with **NIST SP 800-81 Rev. 3**, finalized 19 March 2026).
- **Mandatory framing rule:** Present DG-DTS strictly as an open technical measurement framework supplying *supporting evidence*, **never** as a statutory requirement or certification seal.

## Milestones & Verification Gate
| Milestone | Measurable Exit Evidence | Current Status |
|---|---|---|
| M1: RFC-style Draft + Schema + Crosswalk + Governance | Files committed, XML v3 / RFC 7991 + JSON valid, `RFC 9904/9905/9906/9615` + `NIST 800-81r3` accurate | **COMPLETE (audit-fixed)** |
| M2: Offline Conformance Suite (`22/22` passing) | `check_conformance.mjs` (full Draft 2020-12 check) + `node:test` green | **COMPLETE (audit-fixed)** |
| M3: Public `dexmond.com/standards/dg-dts/` Download Hub | All artifacts HTTP `200`, `RFC 8624` drift removed live | **COMPLETE (live)** |
| M4: Public Standalone Spec Repo (`dg-dts-spec`) | Clean repo live with CC-BY-4.0 / Apache-2.0 + CI | **COMPLETE (public)** |
| M5: `xml2rfc` + IETF Datatracker `-00` Submission | `draft-secchi-dg-dts-00` **Posted** `2026-12-30` (`https://datatracker.ietf.org/doc/draft-secchi-dg-dts/`, Individual Submission, Informational) | **COMPLETE (posted)** |
| M6: ≥2 Independent Implementations + Peer Review Log | External PRs/reports logged in public disposition table | Not started |
