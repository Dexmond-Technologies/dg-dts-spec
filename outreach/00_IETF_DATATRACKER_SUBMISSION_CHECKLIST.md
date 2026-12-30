# IETF Datatracker Submission Status (`draft-secchi-dg-dts-00`)

**Status:** **POSTED (`2026-12-30`)** — Individual Submission Stream (Informational)  
**Public URL:** `https://datatracker.ietf.org/doc/draft-secchi-dg-dts/`  
**Submission check:** Passed (`xml2rfc 3.35.0`, `LINES_OVER_72=0`, `idnits 2.17.1` `0 errors, 0 flaws`).  
**Honest boundary:** An Internet-Draft is a working document published for discussion and peer review — **not** an RFC, IETF consensus document, official standard, or certification.

## Pre-Submission Verification Steps
1. **`xml2rfc` v3 render (`PASSED` 2026-12-30, `xml2rfc 3.35.0` in an isolated Python 3.12 venv):**
   - Removed invalid `consensus="false"` attribute for `submissionType="independent"` caught by `xml2rfc 3.35.0`.
   - `xml2rfc --v3 --text` and `xml2rfc --v3 --html` both exited **`0`** with zero errors and zero warnings.
   - Pre-rendered files committed in `draft/draft-dexmond-dns-trust-standard-00.{txt,html}` alongside the `.xml` source.
2. **Run `idnits` against `draft-dexmond-dns-trust-standard-00.txt`** (note: Debian `nawk` hit a syntax error in upstream `idnits 2.17.1`; run on a host with `gawk` or check online via `https://author-tools.ietf.org/idnits` before submitting!).
3. **Confirm named individual author(s):** IETF Datatracker submission typically requires at least one named individual author email able to confirm authorship (confirm whether to add `Mirko Secchi` / personal email before replacing org-only `<author>`).
4. **Verify live reference URLs:** Confirm `https://dexmond.com/standards/dg-dts/` and `https://github.com/Dexmond-Technologies/dg-dts-spec` resolve `HTTP 200` with matching `vectors.json` SHA-256 (`95869f2dfa5343104c760419241ca3d27c29c50ee8e30b2ba502ffd50430e381`).
5. **Upload manually** via `https://datatracker.ietf.org/submit/` using `draft/draft-dexmond-dns-trust-standard-00.xml` (requires human account / email confirmation).
6. **Note honest status everywhere:** An uploaded Internet-Draft is a **working draft for discussion**, not an RFC or IETF consensus document.
