# IETF Datatracker Submission Checklist (`draft-dexmond-dns-trust-standard-00`)

**Status:** **NOT YET SUBMITTED** — requires explicit owner authorization prior to uploading.  
**Target Stream:** Independent Submission Stream (Informational) — *not* claiming Working Group adoption.

## Pre-Submission Verification Steps
1. **Run `xml2rfc` v3 locally** (not pre-installed on build hosts; run inside a clean venv or Docker image with `xml2rfc`):
   ```bash
   xml2rfc --v3 --text --html draft/draft-dexmond-dns-trust-standard-00.xml
   ```
   Confirm **zero errors** and inspect all warnings.
2. **Run `idnits` against the rendered `.txt`:**
   ```bash
   idnits draft-dexmond-dns-trust-standard-00.txt
   ```
   Resolve any line-length (>72 chars), boilerplate, or outdated-reference warnings.
3. **Confirm named individual author(s):** IETF Datatracker submission typically requires at least one named individual author email able to confirm authorship (confirm with owner before replacing org-only `<author>`).
4. **Verify live reference URLs:** Confirm `https://dexmond.com/standards/dg-dts/` and (once approved) the public `dg-dts-spec` repository URL resolve `HTTP 200` with matching `vectors.json` SHA-256 (`95869f2dfa5343104c760419241ca3d27c29c50ee8e30b2ba502ffd50430e381`).
5. **Upload manually** via `https://datatracker.ietf.org/submit/` using the `.xml` file. Confirm the confirmation email manually.
6. **Note honest status everywhere:** An uploaded Internet-Draft is a **working draft for discussion**, not an RFC or IETF consensus document.
