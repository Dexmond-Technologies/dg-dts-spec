# Draft Technical Review Brief — DNS-OARC / RIPE NCC DNS WG / ICANN SSAC

**Status:** **DRAFT ONLY — NOT SENT** (owner approval required).  
**Framing:** Operator & measurement-researcher peer review; zero implied endorsement.

## Summary
Dexmond Technologies Ltd has published **DG-DTS v1.0-draft** alongside a cross-language, zero-telemetry conformance suite verified across **both Node.js and clean-room Python 3.12 (`22/22` byte-identical JSON receipts)**:
- IETF Datatracker (`draft-secchi-dg-dts-00`, Individual Submission): https://datatracker.ietf.org/doc/draft-secchi-dg-dts/
- Open specification repository (CC-BY-4.0 / Apache-2.0): https://github.com/Dexmond-Technologies/dg-dts-spec
- Specification & XML v3: https://dexmond.com/dg-dts-framework.html#open-standard-kit
- Conformance vectors (`SHA-256 = 95869f2dfa5343104c760419241ca3d27c29c50ee8e30b2ba502ffd50430e381`)
- Public Research Aggregate API (totals only): https://dexmond.com/api/v1/dnssec-benchmark.php

## Measurement Honesty Rules (Seeking Critique)
1. **Two-resolver, two-pass protocol (`600 s` gap):** Single-pass `SERVFAIL` from one resolver is held as inconclusive rather than misattributed as operator misconfiguration.
2. **Authoritative vs. recursive separation:** Active child `DNSKEY` without parent `DS` is classified distinctly from validating zones and distinctly from `UNSIGNED` zones.
3. **Neutral dated wording:** Unsigned zones are never labeled "broken", "insecure", or "untrustworthy".
4. **Fast correction & dispute SLA:** Public appeal intake at https://dexmond.com/dnssec-dispute.html (target 2 business days acknowledgement, 5 business days re-check).

## Specific Peer-Review Asks
- Challenge our `CD=0` vs. `CD=1` 5-query-per-resolver tuple (`SOA DO=1 CD=0`, `SOA DO=1 CD=1`, `DS DO=1 CD=0`, `DNSKEY DO=1 CD=1`, `NS DO=0 CD=1`).
- Review whether multi-resolver vantage diversity (beyond Cloudflare + Google DoH) alters false-positive rates on anycast/geo-routed zones.
- Flag any algorithm-transition edge cases under `RFC 9904`, `RFC 9905`, `RFC 9906`, or `RFC 9615`.
