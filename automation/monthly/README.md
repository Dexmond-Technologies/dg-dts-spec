# DG-DTS (GT-DTS) Monthly Global DNS Trust Report Automation

Pure Python 3 stdlib orchestrator executing the recurring monthly cycle:

`SCAN -> VALIDATE -> COMPARE (MoM) -> ANALYSE -> GENERATE REPORT -> STAGE BUNDLE -> VERIFY`

## Guarantees
- **Reuses existing measurement runner** (`--runner-dir` with `SHA256SUMS.txt` verification); never runs a parallel DNS engine.
- **Retry with fresh attempt directory:** failed cohorts retry once into `attempt_2/out` because the runner refuses pre-existing `--out-dir`.
- **Totals-only public output:** archive keys domain comparisons strictly by HMAC-SHA256 hex digest in mode-`0600` `hashed_observations.json` (persist `DG_DTS_DOMAIN_HASH_KEY` across months via a mode-`0600` `EnvironmentFile=` so MoM comparisons stay continuous); zero entity, domain, or brand-TLD names appear in `aggregate.json`, `aggregate.csv`, or `report.html`.
- **Append-only immutable history:** refuses to overwrite any month containing `PUBLISHED.lock` (`rc=3`).
- **Fail-closed publication gate:** incomplete scans, empty raw logs, sidecar mismatches, raw DoH base64 SHA-256 mismatches, `>= 10 pp` swings (`N >= 15`), `> 10%` domain removal churn, mixed rule stacks, or rule-stack changes flag `requires_human_review=true` and **do not advance `latest_verified.json`**.
- **Website integration boundary:** downstream site builds read `latest_verified.json` and `YYYY-MM/aggregate.json` into a **reviewed draft PR** rather than pushing unattended directly to production.
- **SSRF-hardened alerting:** records every alert to mode-`0600` JSONL; optional `DG_DTS_ALERT_WEBHOOK_URL` allows public HTTPS port 443 only with no redirects and private/loopback/link-local/metadata IP blocking.

## Example Systemd Templates
See `systemd/gt-dts-monthly-report.{service,timer}.example` (`OnCalendar=*-*-01 05:20:00 UTC`, `Persistent=true`). Copy, customize paths for your host, review security settings, and enable **only after operator approval** and an end-to-end dry run.
