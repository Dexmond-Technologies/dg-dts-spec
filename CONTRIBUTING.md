# Contributing to DG-DTS

We welcome technical critique, errata, conformance vectors, and independent implementations from DNS operators, cryptographers, researchers, auditors, and security teams.

## Ground Rules
1. **No Pay-to-Score:** Changes to scoring caps, thresholds, or assurance levels must be justified purely on technical/protocol grounds — never commercial sponsorship.
2. **RFC 2606 Test Data Only:** Never submit real customer domains, third-party organization names, credentials, or internal logs in issues or pull requests. Use `.example`, `.test`, or `.invalid`.
3. **Neutral Language:** Describe unsigned zones neutrally (`UNSIGNED`, not "broken", "insecure", or "untrustworthy").
4. **Conflict-of-Interest Disclosure:** Disclose any vendor, registry, registrar, or DNS-provider affiliation when proposing normative scoring changes.
5. **Run Conformance Before Opening a PR:** Confirm `reference/python/dg_dts_verifier.py` passes `22/22` vectors and XML/JSON validation succeeds.

## Dispute / Errata Pathway
- Acknowledgement target: **2 business days**
- Technical re-check target: **5 business days**
- Contact: `support@dexmond.com` or https://dexmond.com/dnssec-dispute.html
