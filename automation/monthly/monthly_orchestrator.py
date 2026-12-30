#!/usr/bin/env python3
"""
DG-DTS (GT-DTS) Automated Monthly Global DNS Trust Report Orchestrator.

Pipeline:
  SCAN -> VALIDATE -> COMPARE (MoM) -> ANALYSE -> GENERATE REPORT -> STAGE BUNDLE -> VERIFY

Design invariants:
- Reuses an existing runner script (--runner-dir + SHA256SUMS.txt; ZERO parallel DNS engine).
- Append-only monthly archive (archive/YYYY-MM/): refuses to overwrite PUBLISHED.lock.
- Public outputs are strictly TOTALS ONLY (zero entity, domain, or brand-TLD names).
- Fails closed: incomplete scans, empty raw logs, sidecar mismatches, raw b64 hash mismatches,
  >= 10 pp swings (N >= 15), > 10% domain churn, or rule-stack changes set
  requires_human_review=True and prevent advancing latest_verified.json.
- Pure Python 3 stdlib (zero external dependencies).
"""
from __future__ import annotations

import argparse
import base64
import collections
import csv
import datetime
import hashlib
import html
import io
import ipaddress
import json
import os
import pathlib
import re
import socket
import subprocess
import urllib.parse
import urllib.request
from typing import Any

METHODOLOGY_VERSION = "rule-v4"
SCHEMA_VERSION = "monthly-1.1"
ANOMALY_PCT_SWING_PP = 10.0
ANOMALY_MIN_N = 15
ANOMALY_CHURN_RATIO = 0.10
ANOMALY_MAX_DIFFERS = 5

NON_NEUTRAL_WORDS = ("insecure", "unsafe", "untrustworthy", "at risk", "vulnerable")


def utc_now_iso() -> str:
    return datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_current_month() -> str:
    return datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m")


def previous_month(ym: str) -> str:
    y, m = int(ym[0:4]), int(ym[5:7])
    if m == 1:
        return f"{y - 1:04d}-12"
    return f"{y:04d}-{m - 1:02d}"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def norm_class(raw: str) -> str:
    if raw.startswith("VALIDATING_"):
        return "VALIDATING"
    if raw in ("SIGNED_DS_NOT_PUBLISHED_CF_PENDING", "DEPLOYED_MISCONFIGURED_MISSING_DS"):
        return "SIGNED_NO_DS"
    if raw == "NOT_DEPLOYED":
        return "NOT_SIGNED"
    if raw == "INCONCLUSIVE_NXDOMAIN":
        return "NXDOMAIN"
    return "OTHER"


def _is_safe_https_webhook(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return False
    if parsed.port not in (None, 443):
        return False
    host = parsed.hostname.lower().rstrip(".")
    if host in ("localhost",) or host.endswith((".local", ".internal", ".arpa")):
        return False
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return False
    return True


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return None


def emit_alert(alerts_path: pathlib.Path, code: str, month: str, message: str, details: dict[str, Any] | None = None) -> None:
    alerts_path.parent.mkdir(parents=True, exist_ok=True)
    rec = {
        "ts_utc": utc_now_iso(),
        "code": code,
        "month": month,
        "message": message,
        "details": details or {},
    }
    line = json.dumps(rec, sort_keys=True) + "\n"
    fd = os.open(str(alerts_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)
    hook = os.environ.get("DG_DTS_ALERT_WEBHOOK_URL", "").strip()
    if hook and _is_safe_https_webhook(hook):
        try:
            opener = urllib.request.build_opener(_NoRedirect())
            req = urllib.request.Request(
                hook,
                data=line.encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "User-Agent": "DG-DTS-Monthly/1.1"},
            )
            with opener.open(req, timeout=8):
                pass
        except Exception:
            # Never block archiving on alert-delivery failure
            pass


def _group_breakdown(cohorts: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, Any]] = {}
    for c in cohorts:
        k = str(c.get(key) or "UNKNOWN")
        b = buckets.setdefault(k, {
            key: k,
            "cohorts": 0,
            "listed": 0,
            "clear": 0,
            "validating": 0,
            "signed_no_ds": 0,
            "not_signed": 0,
            "nxdomain": 0,
            "other": 0,
        })
        b["cohorts"] += 1
        for field in ("listed", "clear", "validating", "signed_no_ds", "not_signed", "nxdomain", "other"):
            b[field] += int(c.get(field) or 0)
    out = []
    for b in buckets.values():
        b["validating_pct_listed"] = round((b["validating"] / b["listed"]) * 100.0, 1) if b["listed"] else 0.0
        b["validating_pct_clear"] = round((b["validating"] / b["clear"]) * 100.0, 1) if b["clear"] else 0.0
        out.append(b)
    return sorted(out, key=lambda x: (-x["validating_pct_listed"], -x["listed"], x[key]))


def verify_and_summarize_cohort(entry: dict[str, Any], base_dir: pathlib.Path, out_override: pathlib.Path | None = None) -> dict[str, Any]:
    """Verify sidecars + raw DoH base64 SHA-256 and compute totals-only metrics (never emits domains)."""
    slug = entry["slug"]
    prep_dir = base_dir / entry["prep_dir"]
    out_dir = out_override if out_override is not None else (prep_dir / "out")
    dom_path = prep_dir / entry["domain_file"]
    summary_path = out_dir / "summary.json"
    if not summary_path.is_file():
        return {"slug": slug, "ok": False, "error": "missing_summary_json"}

    sc_ok = 0
    for fn in ("declaration.json", "raw_pass1.jsonl", "raw_pass2.jsonl", "summary.json"):
        fp = out_dir / fn
        sfp = out_dir / f"{fn}.sha256"
        if not fp.is_file() or not sfp.is_file():
            return {"slug": slug, "ok": False, "error": f"missing_{fn}_or_sidecar"}
        exp = sfp.read_text(encoding="utf-8").strip().split()[0]
        if sha256_file(fp) != exp:
            return {"slug": slug, "ok": False, "error": f"sidecar_mismatch_{fn}"}
        sc_ok += 1

    if list(out_dir.parent.rglob("__pycache__")):
        return {"slug": slug, "ok": False, "error": "pycache_present"}

    s = json.loads(summary_path.read_text(encoding="utf-8"))
    if dom_path.is_file() and sha256_file(dom_path) != s.get("domains_sha256"):
        return {"slug": slug, "ok": False, "error": "domains_sha256_mismatch"}

    http_total = http_200 = b64_ok = b64_bad = 0
    ts_min: str | None = None
    ts_max: str | None = None
    for raw_fn in ("raw_pass1.jsonl", "raw_pass2.jsonl"):
        with (out_dir / raw_fn).open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                http_total += 1
                if row.get("http_status") == 200:
                    http_200 += 1
                rb = row.get("raw_body_b64")
                rs = row.get("raw_body_sha256")
                if rb is not None and rs is not None:
                    if hashlib.sha256(base64.b64decode(rb)).hexdigest() == rs:
                        b64_ok += 1
                    else:
                        b64_bad += 1
                qa = row.get("queried_at")
                if isinstance(qa, str) and qa:
                    ts_min = qa if ts_min is None else min(ts_min, qa)
                    ts_max = qa if ts_max is None else max(ts_max, qa)
    if http_total == 0:
        return {"slug": slug, "ok": False, "error": "empty_raw_observations"}
    if b64_bad > 0:
        return {"slug": slug, "ok": False, "error": f"raw_b64_bad_{b64_bad}"}

    per_domain = s.get("per_domain") or {}
    if not per_domain:
        return {"slug": slug, "ok": False, "error": "empty_per_domain"}

    counts: collections.Counter[str] = collections.Counter()
    private_class_map: dict[str, str] = {}
    for d_raw, info in per_domain.items():
        d = d_raw.rstrip(".").lower()
        nc = norm_class(str(info.get("class") or "OTHER"))
        counts[nc] += 1
        d_hash = hashlib.sha256(d.encode("utf-8")).hexdigest()
        private_class_map[d_hash] = nc

    listed = len(per_domain)
    val = counts["VALIDATING"]
    snds = counts["SIGNED_NO_DS"]
    nd = counts["NOT_SIGNED"]
    nx = counts["NXDOMAIN"]
    oth = counts["OTHER"]
    clear = val + snds + nd
    pct_listed = round((val / listed) * 100.0, 1) if listed else 0.0
    pct_clear = round((val / clear) * 100.0, 1) if clear else 0.0

    return {
        "slug": slug,
        "label": entry["label"],
        "country": entry.get("country", "MULTI"),
        "sector": entry.get("sector", "banking"),
        "source_register": entry.get("source_register", ""),
        "slot": s.get("slot"),
        "ok": True,
        "rule_stack": s.get("rule_stack", ""),
        "sidecars_ok": sc_ok,
        "passes_differ_count": int(s.get("passes_differ_count") or 0),
        "http_200": http_200,
        "http_total": http_total,
        "b64_ok": b64_ok,
        "b64_bad": b64_bad,
        "start_utc": ts_min,
        "end_utc": ts_max,
        "summary_sha256": sha256_file(summary_path),
        "domains_sha256": s.get("domains_sha256"),
        "listed": listed,
        "clear": clear,
        "validating": val,
        "signed_no_ds": snds,
        "not_signed": nd,
        "nxdomain": nx,
        "other": oth,
        "validating_pct_listed": pct_listed,
        "validating_pct_clear": pct_clear,
        "_hashed_map": private_class_map,
    }


def compute_dedup_union(cohorts: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, str], int]:
    """Deduplicate domains strictly by SHA-256 hash (zero plaintext domains persisted)."""
    union: dict[str, str] = {}
    conflicts = 0
    for c in cohorts:
        if not c.get("ok"):
            continue
        for dh, nc in c["_hashed_map"].items():
            if dh in union and union[dh] != nc:
                conflicts += 1
            else:
                union[dh] = nc
    cnt = collections.Counter(union.values())
    n = len(union)
    val = cnt["VALIDATING"]
    snds = cnt["SIGNED_NO_DS"]
    nd = cnt["NOT_SIGNED"]
    nx = cnt["NXDOMAIN"]
    oth = cnt["OTHER"]
    clear = val + snds + nd
    summary = {
        "unique_domains": n,
        "clear_domains": clear,
        "validating": val,
        "signed_no_ds": snds,
        "not_signed": nd,
        "nxdomain": nx,
        "other": oth,
        "validating_pct_listed": round((val / n) * 100.0, 1) if n else 0.0,
        "validating_pct_clear": round((val / clear) * 100.0, 1) if clear else 0.0,
        "conflicts": conflicts,
    }
    return summary, union, conflicts


def compute_mom_delta(
    curr_union: dict[str, str],
    prev_union: dict[str, str],
    curr_cohorts: list[dict[str, Any]],
    prev_cohorts_by_slug: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], list[str]]:
    """Calculate month-on-month movements and anomaly review flags (zero domain names)."""
    flags: list[str] = []
    common = set(curr_union) & set(prev_union)
    added = len(set(curr_union) - set(prev_union))
    removed = len(set(prev_union) - set(curr_union))
    newly_protected = sum(1 for h in common if prev_union[h] != "VALIDATING" and curr_union[h] == "VALIDATING")
    newly_exposed = sum(1 for h in common if prev_union[h] == "VALIDATING" and curr_union[h] != "VALIDATING")
    improved_to_snds = sum(1 for h in common if prev_union[h] == "NOT_SIGNED" and curr_union[h] == "SIGNED_NO_DS")
    regressed_from_snds = sum(1 for h in common if prev_union[h] == "SIGNED_NO_DS" and curr_union[h] == "NOT_SIGNED")

    if prev_union and removed > len(prev_union) * ANOMALY_CHURN_RATIO:
        flags.append(f"domain_removal_ratio_exceeded:{removed}/{len(prev_union)}")

    cohort_deltas = []
    for c in curr_cohorts:
        if not c.get("ok"):
            continue
        p = prev_cohorts_by_slug.get(c["slug"])
        if not p:
            cohort_deltas.append({"slug": c["slug"], "status": "new_cohort", "delta_validating_pp": None})
            continue
        d_pp = round(c["validating_pct_listed"] - p["validating_pct_listed"], 1)
        cohort_deltas.append({
            "slug": c["slug"],
            "status": "compared",
            "prev_validating_pct_listed": p["validating_pct_listed"],
            "curr_validating_pct_listed": c["validating_pct_listed"],
            "delta_validating_pp": d_pp,
            "delta_validating_count": c["validating"] - p["validating"],
        })
        if c["listed"] >= ANOMALY_MIN_N and abs(d_pp) >= ANOMALY_PCT_SWING_PP:
            flags.append(f"large_pct_swing:{c['slug']}:{d_pp:+.1f}pp")

    prev_val = sum(1 for v in prev_union.values() if v == "VALIDATING")
    curr_val = sum(1 for v in curr_union.values() if v == "VALIDATING")
    prev_pct = round((prev_val / len(prev_union)) * 100.0, 1) if prev_union else 0.0
    curr_pct = round((curr_val / len(curr_union)) * 100.0, 1) if curr_union else 0.0

    delta = {
        "common_domains": len(common),
        "added_domains": added,
        "removed_domains": removed,
        "newly_protected": newly_protected,
        "newly_exposed": newly_exposed,
        "newly_signed_no_ds": improved_to_snds,
        "reverted_from_signed_no_ds": regressed_from_snds,
        "prev_validating_pct_listed": prev_pct,
        "curr_validating_pct_listed": curr_pct,
        "delta_validating_pp": round(curr_pct - prev_pct, 1),
        "cohort_deltas": cohort_deltas,
    }
    return delta, flags


def render_report_html(agg: dict[str, Any]) -> str:
    """Render deterministic, neutral, totals-only monthly HTML report (inline SVG, zero JS/DOM XSS)."""
    u = agg["deduplicated_union"]
    month = html.escape(agg["month"])
    gen = html.escape(agg["generated_utc"])
    meth = html.escape(agg["methodology_version"])
    n_tot = max(1, u["unique_domains"])
    w_val = round((u["validating"] / n_tot) * 440.0, 1)
    w_snds = round((u["signed_no_ds"] / n_tot) * 440.0, 1)
    w_nd = round((u["not_signed"] / n_tot) * 440.0, 1)
    w_oth = round(max(0.0, 440.0 - (w_val + w_snds + w_nd)), 1)

    rows_html = []
    for c in sorted(agg["cohorts"], key=lambda x: (-x["validating_pct_listed"], x["slug"])):
        rows_html.append(
            "<tr>"
            f"<td>{html.escape(c['label'])}</td>"
            f"<td>{html.escape(c['country'])}</td>"
            f"<td>{html.escape(c['sector'])}</td>"
            f"<td class=\"num\">{c['listed']}</td>"
            f"<td class=\"num\">{c['clear']}</td>"
            f"<td class=\"num\">{c['validating']}</td>"
            f"<td class=\"num\">{c['signed_no_ds']}</td>"
            f"<td class=\"num\">{c['not_signed']}</td>"
            f"<td class=\"num\">{c['validating_pct_listed']:.1f}%</td>"
            "</tr>"
        )

    mom_html = "<p>Baseline monthly snapshot — no prior published month for month-on-month comparison.</p>"
    if agg.get("mom_delta"):
        m = agg["mom_delta"]
        mom_html = (
            "<ul>"
            f"<li>Common domains compared: <strong>{m['common_domains']}</strong> (added: {m['added_domains']}, removed: {m['removed_domains']})</li>"
            f"<li>Net validating share change: <strong>{m['delta_validating_pp']:+.1f} pp</strong> ({m['prev_validating_pct_listed']:.1f}% &rarr; {m['curr_validating_pct_listed']:.1f}%)</li>"
            f"<li>Newly validating: <strong>{m['newly_protected']}</strong> &middot; Newly non-validating: <strong>{m['newly_exposed']}</strong></li>"
            "</ul>"
        )

    review_note = ""
    if agg.get("requires_human_review"):
        reasons = ", ".join(html.escape(r) for r in agg.get("review_reasons", []))
        review_note = f'<div class="note"><strong>Publication Gate Flag (Human Review Required):</strong> {reasons}</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>DG-DTS Monthly Global DNS Trust Report &mdash; {month}</title>
  <style>
    :root {{ --bg:#FFFFFF; --bg-alt:#F7FAFC; --border:#E2E8F0; --cyan:#0E7490; --text:#17212B; --muted:#64748B; }}
    body {{ margin:0; font-family:Inter,system-ui,sans-serif; color:var(--text); background:var(--bg); line-height:1.6; }}
    main {{ max-width:1040px; margin:0 auto; padding:2rem 1.4rem 4rem; }}
    .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:0.85rem; margin:1.25rem 0 1.8rem; }}
    .kpi {{ border:1px solid var(--border); background:var(--bg-alt); border-radius:10px; padding:1rem; }}
    .kpi-v {{ font-family:monospace; font-size:1.55rem; font-weight:800; color:var(--cyan); }}
    .kpi-l {{ font-size:0.8rem; color:var(--muted); }}
    .chart {{ background:#05080F; border-radius:12px; padding:1.2rem; margin:1rem 0 1.8rem; color:#F8FAFC; }}
    .note {{ background:#FEF3C7; border:1px solid #FDE68A; border-left:4px solid #D97706; padding:0.9rem 1.1rem; border-radius:8px; margin:1rem 0; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.88rem; }}
    th, td {{ padding:0.6rem 0.7rem; border-bottom:1px solid var(--border); text-align:left; }}
    th {{ background:var(--bg-alt); color:var(--cyan); font-size:0.74rem; text-transform:uppercase; }}
    .num {{ text-align:right; font-family:monospace; }}
    footer {{ border-top:1px solid var(--border); padding:1.5rem; text-align:center; font-size:0.82rem; color:var(--muted); }}
  </style>
</head>
<body>
  <main>
    <h1>DG-DTS Monthly Global DNS Trust Report &mdash; {month}</h1>
    <p style="color:var(--muted);font-family:monospace;font-size:0.85rem;">Generated {gen} &middot; Methodology {meth} &middot; Totals only (zero institution or domain names) &middot; Not a ranking or certification</p>
    {review_note}
    <div class="kpis">
      <div class="kpi"><div class="kpi-v">{len(agg['cohorts'])}</div><div class="kpi-l">Verified cohorts ({agg['completeness_status']})</div></div>
      <div class="kpi"><div class="kpi-v">{u['unique_domains']}</div><div class="kpi-l">Unique domains ({u['conflicts']} conflicts)</div></div>
      <div class="kpi"><div class="kpi-v">{u['validating']} ({u['validating_pct_listed']:.1f}%)</div><div class="kpi-l">Validating ({u['validating_pct_clear']:.1f}% of {u['clear_domains']} clear)</div></div>
      <div class="kpi"><div class="kpi-v">{u['signed_no_ds']} ({round((u['signed_no_ds']/n_tot)*100.0,1):.1f}%)</div><div class="kpi-l">Signed without parent DS</div></div>
    </div>
    <div class="chart">
      <svg viewBox="0 0 760 88" width="100%" role="img" aria-label="Deduplicated monthly DNSSEC distribution">
        <text x="0" y="34" fill="#F8FAFC" font-size="13" font-family="sans-serif" font-weight="600">All cohorts ({u['unique_domains']} unique)</text>
        <rect x="210" y="16" width="{w_val}" height="28" rx="3" fill="#10D98B"/>
        <rect x="{210+w_val:.1f}" y="16" width="{w_snds}" height="28" fill="#F59E0B"/>
        <rect x="{210+w_val+w_snds:.1f}" y="16" width="{w_nd}" height="28" fill="#475569"/>
        <rect x="{210+w_val+w_snds+w_nd:.1f}" y="16" width="{w_oth}" height="28" rx="2" fill="#6366F1"/>
        <text x="662" y="35" fill="#10D98B" font-size="12" font-family="monospace">{u['validating_pct_listed']:.1f}%</text>
        <text x="210" y="66" fill="#CBD5E1" font-size="11" font-family="monospace">Validating {u['validating']} &middot; Signed no DS {u['signed_no_ds']} &middot; Not signed {u['not_signed']} &middot; NX/other {u['nxdomain']+u['other']}</text>
      </svg>
    </div>
    <h2>Month-on-Month Changes</h2>
    {mom_html}
    <h2>Cohort Breakdown (Totals Only)</h2>
    <table>
      <thead><tr><th>Cohort</th><th>Country</th><th>Sector</th><th class="num">Listed</th><th class="num">Clear</th><th class="num">Val</th><th class="num">No DS</th><th class="num">Not Signed</th><th class="num">% Listed</th></tr></thead>
      <tbody>{"".join(rows_html)}</tbody>
    </table>
    <p style="font-size:0.84rem;color:var(--muted);margin-top:1.5rem;"><strong>Scope &amp; disclosure:</strong> &ldquo;Not signed&rdquo; means only that DNSKEY/DS records were not observed at check time; it says nothing about other security controls. Methodology aligns with <code>draft-secchi-dg-dts-00</code> (Individual Informational working draft &mdash; not an RFC or certification). Corrections: support@dexmond.com.</p>
  </main>
  <footer>Dexmond Technologies Ltd (CRO 821095) &middot; Republic of Ireland</footer>
</body>
</html>
"""


def validate_generated_report(report_html: str, agg: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    lower = report_html.lower()
    for word in NON_NEUTRAL_WORDS:
        if re.search(r"\b" + re.escape(word) + r"\b", lower):
            errs.append(f"non_neutral_word:{word}")
    if any(bad in report_html for bad in (".innerHTML", ".outerHTML", "document.write(", "<script")):
        errs.append("unsafe_script_or_dom_sink")
    u = agg["deduplicated_union"]
    recalc = round((u["validating"] / u["unique_domains"]) * 100.0, 1) if u["unique_domains"] else 0.0
    if recalc != u["validating_pct_listed"]:
        errs.append(f"pct_mismatch:{recalc}!={u['validating_pct_listed']}")
    if f"{recalc:.1f}%" not in report_html:
        errs.append("report_missing_headline_pct")
    return errs


def run_cycle(
    *,
    month: str,
    registry_path: pathlib.Path,
    base_dir: pathlib.Path,
    archive_root: pathlib.Path,
    alerts_path: pathlib.Path,
    mode: str,
    prev_month: str | None = None,
    runner_dir: pathlib.Path | None = None,
) -> int:
    if month == "auto":
        month = utc_current_month()
    if prev_month == "auto":
        prev_month = previous_month(month)
    if not re.fullmatch(r"\d{4}-\d{2}", month):
        emit_alert(alerts_path, "INVALID_MONTH", month, "Month must be YYYY-MM")
        return 2

    month_dir = archive_root / month
    if (month_dir / "PUBLISHED.lock").is_file():
        emit_alert(alerts_path, "OVERWRITE_REFUSED", month, "Refusing to overwrite published archive month")
        return 3

    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    active = [c for c in registry["cohorts"] if c.get("is_active", True)]
    if not active:
        emit_alert(alerts_path, "EMPTY_REGISTRY", month, "No active cohorts in registry")
        return 4

    scan_start_utc = utc_now_iso()
    out_overrides: dict[str, pathlib.Path] = {}
    if mode == "scan":
        if runner_dir is None:
            emit_alert(alerts_path, "RUNNER_MISSING", month, "--runner-dir is required in scan mode")
            return 5
        sums = runner_dir / "SHA256SUMS.txt"
        runner_script = runner_dir / "dnssec_v4_runner.py"
        if not sums.is_file() or not runner_script.is_file():
            emit_alert(alerts_path, "RUNNER_MISSING", month, "runner script or SHA256SUMS.txt missing")
            return 5
        if subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS.txt"], cwd=str(runner_dir)).returncode != 0:
            emit_alert(alerts_path, "RUNNER_CHECKSUM_FAIL", month, "Runner package integrity check failed")
            return 5
        run_out_root = month_dir / "raw_runs"
        run_out_root.mkdir(parents=True, exist_ok=True)
        for idx, c in enumerate(active, 1):
            slug = c["slug"]
            prep = base_dir / c["prep_dir"]
            slot = f"S-M{month.replace('-', '')}{idx:02d}"
            # Runner refuses existing --out-dir: give every retry a fresh attempt directory.
            rc = 1
            chosen_out: pathlib.Path | None = None
            for attempt in range(1, 3):
                attempt_out = run_out_root / slug / f"attempt_{attempt}" / "out"
                if attempt_out.exists():
                    continue
                chosen_out = attempt_out
                cmd = [
                    "python3", "-B", str(runner_script),
                    "--settings", str(prep / c["settings_file"]),
                    "--slot", slot,
                    "--domains", str(prep / c["domain_file"]),
                    "--out-dir", str(attempt_out),
                ]
                rc = subprocess.run(cmd).returncode
                if rc == 0:
                    break
            if chosen_out is not None:
                out_overrides[slug] = chosen_out
            if rc != 0:
                emit_alert(alerts_path, "SCAN_INCOMPLETE", month, f"Cohort {slug} failed after retry (rc={rc})")

    results = [verify_and_summarize_cohort(c, base_dir, out_overrides.get(c["slug"])) for c in active]
    failed = [r for r in results if not r.get("ok")]
    passed = [r for r in results if r.get("ok")]

    review_reasons: list[str] = []
    if failed:
        review_reasons.append(f"incomplete_cohorts:{len(failed)}/{len(active)}")
        emit_alert(alerts_path, "SCAN_INCOMPLETE", month, "One or more cohorts incomplete", {"failed": [f["slug"] for f in failed]})

    rule_stacks = sorted({r["rule_stack"] for r in passed if r.get("rule_stack")})
    if len(rule_stacks) > 1:
        review_reasons.append("mixed_rule_stacks")
    total_differs = sum(r["passes_differ_count"] for r in passed)
    if total_differs > ANOMALY_MAX_DIFFERS:
        review_reasons.append(f"high_pass_differs:{total_differs}")

    union_summary, curr_union_map, conflicts = compute_dedup_union(passed)
    if conflicts > 0:
        review_reasons.append(f"cross_cohort_conflicts:{conflicts}")

    mom_delta = None
    if prev_month:
        pm_dir = archive_root / prev_month
        pm_agg_p = pm_dir / "aggregate.json"
        pm_map_p = pm_dir / "hashed_observations.json"
        if pm_agg_p.is_file() and pm_map_p.is_file():
            pm_agg = json.loads(pm_agg_p.read_text(encoding="utf-8"))
            pm_map = json.loads(pm_map_p.read_text(encoding="utf-8"))
            prev_cohorts = {c["slug"]: c for c in pm_agg.get("cohorts", [])}
            prev_rule_stacks = pm_agg.get("rule_stacks", [])
            if prev_rule_stacks and rule_stacks and prev_rule_stacks != rule_stacks:
                review_reasons.append("methodology_rule_stack_changed")
            mom_delta, anom_flags = compute_mom_delta(curr_union_map, pm_map, passed, prev_cohorts)
            review_reasons.extend(anom_flags)

    completeness = "COMPLETE" if not failed else "INCOMPLETE"
    requires_review = bool(review_reasons)
    public_cohorts = [{k: v for k, v in r.items() if k != "_hashed_map"} for r in passed]
    country_summary = _group_breakdown(public_cohorts, "country")
    sector_summary = _group_breakdown(public_cohorts, "sector")

    agg = {
        "schema_version": SCHEMA_VERSION,
        "month": month,
        "generated_utc": utc_now_iso(),
        "scan_start_utc": scan_start_utc,
        "methodology_version": METHODOLOGY_VERSION,
        "rule_stacks": rule_stacks,
        "completeness_status": completeness,
        "expected_cohorts": len(active),
        "verified_cohorts": len(passed),
        "failed_cohorts": [{"slug": f["slug"], "error": f.get("error")} for f in failed],
        "deduplicated_union": union_summary,
        "country_summary": country_summary,
        "sector_summary": sector_summary,
        "mom_delta": mom_delta,
        "requires_human_review": requires_review,
        "review_reasons": review_reasons,
        "cohorts": public_cohorts,
    }

    report_html = render_report_html(agg)
    val_errs = validate_generated_report(report_html, agg)
    if val_errs:
        emit_alert(alerts_path, "VALIDATION_FAILED", month, "Generated report failed quality gate", {"errors": val_errs})
        return 6

    month_dir.mkdir(parents=True, exist_ok=True)
    agg_path = month_dir / "aggregate.json"
    map_path = month_dir / "hashed_observations.json"
    csv_path = month_dir / "aggregate.csv"
    rep_path = month_dir / "report.html"

    agg_path.write_text(json.dumps(agg, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    map_path.write_text(json.dumps(curr_union_map, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(map_path, 0o600)

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["slug", "label", "country", "sector", "listed", "clear", "validating", "signed_no_ds", "not_signed", "nxdomain", "other", "validating_pct_listed", "validating_pct_clear", "summary_sha256"])
    for c in public_cohorts:
        w.writerow([c["slug"], c["label"], c["country"], c["sector"], c["listed"], c["clear"], c["validating"], c["signed_no_ds"], c["not_signed"], c["nxdomain"], c["other"], c["validating_pct_listed"], c["validating_pct_clear"], c["summary_sha256"]])
    csv_path.write_text(buf.getvalue(), encoding="utf-8")
    rep_path.write_text(report_html, encoding="utf-8")

    manifest_lines = [f"{sha256_file(p)}  {p.name}" for p in (agg_path, csv_path, rep_path, map_path)]
    manifest_path = month_dir / "manifest.sha256"
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    # Central website pointer advances ONLY when COMPLETE and clean (never overwrites prior complete month!)
    if completeness == "COMPLETE" and not requires_review:
        latest_path = archive_root / "latest_verified.json"
        latest_payload = {
            "schema_version": SCHEMA_VERSION,
            "latest_verified_month": month,
            "generated_utc": agg["generated_utc"],
            "methodology_version": METHODOLOGY_VERSION,
            "deduplicated_union": union_summary,
            "verified_cohorts": len(passed),
            "aggregate_sha256": sha256_file(agg_path),
            "manifest_sha256": sha256_file(manifest_path),
            "report_relpath": f"{month}/report.html",
        }
        latest_path.write_text(json.dumps(latest_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        emit_alert(alerts_path, "ANOMALY_FLAGGED", month, "Monthly archive staged; latest_verified.json NOT updated pending human review", {"reasons": review_reasons})

    print(json.dumps({
        "ok": True,
        "month": month,
        "completeness": completeness,
        "verified_cohorts": len(passed),
        "failed_cohorts": len(failed),
        "unique_domains": union_summary["unique_domains"],
        "validating": union_summary["validating"],
        "validating_pct_listed": union_summary["validating_pct_listed"],
        "requires_human_review": requires_review,
        "review_reasons": review_reasons,
        "archive_dir": str(month_dir),
    }))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="DG-DTS Monthly Global DNS Trust Report Orchestrator")
    ap.add_argument("--mode", choices=["dry-run", "scan"], required=True)
    ap.add_argument("--month", default="auto", help="Reporting month YYYY-MM (UTC) or 'auto'")
    ap.add_argument("--prev-month", default="auto", help="Previous month YYYY-MM, 'auto', or 'none'")
    ap.add_argument("--registry", required=True)
    ap.add_argument("--base-dir", required=True, help="Root directory containing cohort prep directories")
    ap.add_argument("--runner-dir", default=None, help="Directory with dnssec_v4_runner.py and SHA256SUMS.txt (required for scan mode)")
    ap.add_argument("--archive-root", required=True)
    ap.add_argument("--alerts-log", required=True)
    args = ap.parse_args()
    prev = None if args.prev_month.lower() == "none" else args.prev_month
    return run_cycle(
        month=args.month,
        registry_path=pathlib.Path(args.registry),
        base_dir=pathlib.Path(args.base_dir),
        archive_root=pathlib.Path(args.archive_root),
        alerts_path=pathlib.Path(args.alerts_log),
        mode=args.mode,
        prev_month=prev,
        runner_dir=pathlib.Path(args.runner_dir) if args.runner_dir else None,
    )


if __name__ == "__main__":
    raise SystemExit(main())
