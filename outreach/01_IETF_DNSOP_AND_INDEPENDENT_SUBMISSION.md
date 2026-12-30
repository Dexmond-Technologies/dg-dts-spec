# Draft Review Request — IETF `dnsop` / Independent Submission Discussion

**Status:** **DRAFT ONLY — NOT SENT** (outbound email disabled; owner approval required).  
**Suggested Subject:** `Seeking technical review: draft-dexmond-dns-trust-standard-00 (DNSSEC assurance & conformance vectors)`

---

Hello DNSOP reviewers,

We have published an independent draft specification, **DG-DTS v1.0-draft** (`draft-dexmond-dns-trust-standard-00`), seeking technical critique from DNS protocol engineers and operators:

- Open specification repository (CC-BY-4.0 / Apache-2.0): https://github.com/Dexmond-Technologies/dg-dts-spec
- Draft (Markdown & `xml2rfc 3.35.0` v3 clean render): https://dexmond.com/standards/dg-dts/draft-dexmond-dns-trust-standard-00.md
- XML source: https://dexmond.com/standards/dg-dts/draft-dexmond-dns-trust-standard-00.xml
- JSON Schema (Draft 2020-12): https://dexmond.com/standards/dg-dts/dg-dts-assessment.schema.json
- 22 deterministic conformance vectors (`RFC 2606 .example`, SHA-256 `95869f2d...e381`): https://dexmond.com/standards/dg-dts/vectors.json
- Offline checker (zero telemetry): https://dexmond.com/standards/dg-dts/check_conformance.mjs

**Why we are asking for review (not adoption claims):**
Binary "DNSSEC enabled/disabled" reporting frequently obscures signed-but-broken zones, active `DNSKEY` without matching parent `DS`, deprecated algorithms (`RFC 9905` SHA-1, `RFC 9906` ECC-GOST), and unverified governance. DG-DTS separates authoritative signing from recursive validation, separates observable DNS checks from attested governance (`null` when unattested), enforces anti-gaming caps, and maps algorithm status to the IANA registry per `RFC 9904` (obsoleting `RFC 8624`).

**Specific questions for critical feedback:**
1. Should `RSASHA512` (algorithm 10) be blocked from `LEVEL_4` rather than penalized `-25`?
2. Are the 22 conformance vectors missing important negative cases (e.g., `NSEC3` opt-out/high iterations, `RFC 5011` revoke transitions, dual-DS rollover timing edges, `CDS`/`CDNSKEY` `RFC 9615` signaling)?
3. Is the separation between `LEVEL_2` (validating deprecated algorithm allowed with penalty) and `LEVEL_4` (modern/acceptable non-deprecated algorithms required) operationally sensible for phased bank migrations?

**Explicit boundary:** This is an independent proposal written by Dexmond Technologies Ltd (Ireland, CRO 821095). It is **not** an IETF consensus document, **not** an official standard, and **not** a regulatory certification.

All critiques (including "this should be dropped or narrowed") are welcome at `support@dexmond.com` or https://dexmond.com/dnssec-dispute.html.
