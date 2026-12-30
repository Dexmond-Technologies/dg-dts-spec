# Draft Technical Briefing — ENISA / EBA / EU Operational Resilience Teams

**Status:** **DRAFT ONLY — NOT SENT** (owner approval required).  
**Mandatory Compliance Boundary:** DG-DTS v1.0-draft is an independent technical framework. It is **NOT** a statutory requirement, accreditation, certification, or compliance seal under **DORA (Regulation (EU) 2022/2554)** or **NIS2 (Directive (EU) 2022/2555)**.

## Purpose
Provide EU financial and cybersecurity resilience specialists with a transparent, machine-readable crosswalk linking 26 testable DNSSEC operational controls to existing technical standards and supporting-evidence expectations:
- IETF Datatracker (`draft-secchi-dg-dts-00`, Individual Submission — working draft, not an RFC): https://datatracker.ietf.org/doc/draft-secchi-dg-dts/
- Open specification repository (CC-BY-4.0 / Apache-2.0): https://github.com/Dexmond-Technologies/dg-dts-spec
- Crosswalk JSON (all 26 controls marked `supporting_evidence_only: true, establishes_compliance: false`): https://dexmond.com/standards/dg-dts/REGULATORY-CROSSWALK.json
- Technical baseline: `RFC 9364` (BCP 237), `RFC 9904` (Nov 2025), `RFC 9905` (Nov 2025), `RFC 9906` (Nov 2025), `RFC 9615` (Jul 2024), `NIST SP 800-81 Rev. 3` (final 19 Mar 2026), `ISO/IEC 27001:2022` Annex A (`A.5.3, A.5.9, A.8.3, A.8.15, A.8.16, A.8.20, A.8.21, A.8.24, A.8.32`).

## Why Supporting Evidence Matters (Without Overclaiming)
Neither DORA nor NIS2 mandates the literal acronym "DNSSEC" in primary text. However, DNSSEC validation, modern algorithm hygiene, key-rollover governance, and continuous monitoring can generate timestamped, SHA-256-hashed **supporting technical evidence** relevant to:
- **DORA Arts. 5–7, 9–11, 17, 24–25, 28** (ICT risk management, continuity, incident detection, resilience testing, and authoritative DNS third-party dependency visibility).
- **NIS2 Art. 21(2)(a–j)** (risk policies, incident handling, supply chain, effectiveness assessment, cryptography, access control).

## Scope Limitation
DNSSEC provides origin authentication and data integrity for DNS records only. It does **not** encrypt DNS queries (confidentiality requires DoT/DoH/DoQ) and does **not** replace TLS, email authentication enforcement, or endpoint controls.

## Invitation
We welcome technical feedback on control granularity, evidence retention windows, and wording accuracy at `support@dexmond.com`.
