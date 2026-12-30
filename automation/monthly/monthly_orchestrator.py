#!/usr/bin/env python3
"""
DG-DTS (GT-DTS) Automated Monthly Global DNS Trust Report Orchestrator.

Pipeline:
  SCAN -> VALIDATE -> COMPARE (MoM) -> ANALYSE -> GENERATE REPORT -> STAGE BUNDLE -> VERIFY

Security & integrity invariants (hardened post-adversarial audit):
- Reuses an existing runner script (--runner-dir + SHA256SUMS.txt verifying runner entry).
- Exclusive flock lock prevents concurrent/duplicate monthly runs.
- Strict allowlist validation of month, prev_month, slug, duplicate slugs, and all paths
  (no absolute paths, no '..', no symlinks, containment verified via resolve().is_relative_to()).
- Never falls back to prep_dir/out in scan mode when retry attempts fail or already exist.
- Fails closed on missing domains_sha256/domain_file, missing raw_body_b64/raw_body_sha256,
  empty/malformed sidecars, corrupt JSON/base64, non-zero runner exit codes, slot mismatch,
  unverified prev_month, incomplete runs (returns exit code 7), or validation failures.
- SSRF-hardened alerting: unwraps IPv4-mapped IPv6, requires ip.is_global, ignores ambient
  proxies, pins resolved IP on HTTPSConnection (preserving TLS SNI & Host header), no redirects,
  optional HMAC-SHA256 signing (DG_DTS_ALERT_WEBHOOK_SECRET).
- Atomic temp+fsync+os.replace writes with 0600 O_NOFOLLOW creation for private files.
- Keyed HMAC-SHA256 domain hashes (DG_DTS_DOMAIN_HASH_KEY) — never unsalted SHA-256.
- Deterministic conflict handling ('CONFLICT' regardless of cohort ordering).
- Separate public_manifest.sha256 (excludes private hashed_observations.json).
- Pure Python 3 stdlib (zero external dependencies).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import collections
import csv
import datetime
import fcntl
import hashlib
import hmac
import html
import http.client
import io
import ipaddress
import json
import os
import pathlib
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
from typing import Any

METHODOLOGY_VERSION = "rule-v4"
SCHEMA_VERSION = "monthly-1.2"
ANOMALY_PCT_SWING_PP = 10.0
ANOMALY_MIN_N = 15
ANOMALY_CHURN_RATIO = 0.10
ANOMALY_ADD_RATIO = 0.25
ANOMALY_MAX_DIFFERS = 5
RUNNER_TIMEOUT_SECONDS = 3600
MAX_WEBHOOK_RESPONSE_BYTES = 4096

_MONTH_RE = re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])\Z", re.ASCII)
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z", re.ASCII)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_TAG_RE = re.compile(r"<[^>]+>")
_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_UNSAFE_HTML_RE = re.compile(r"(?:\.innerhtml|\.outerhtml|document\.write\s*\(|<script\b|<iframe\b|javascript:|\bon[a-z]+\s*=)", re.IGNORECASE)

NON_NEUTRAL_PATTERNS = (
    r"\binsecure\b",
    r"\bunsafe\b",
    r"\buntrustworthy\b",
    r"\bat[\s-]+risk\b",
    r"\bvulnerab(?:le|ility|ilities)\b",
    r"\bweak(?:ness|nesses)?\b",
    r"\bdangerous\b",
    r"\bexposed\b",
)


def utc_now_iso() -> str:
    return datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_current_month() -> str:
    return datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m")


def is_valid_month(ym: str) -> bool:
    return isinstance(ym, str) and bool(_MONTH_RE.fullmatch(ym))


def previous_month(ym: str) -> str:
    if not is_valid_month(ym):
        raise ValueError(f"invalid month YYYY-MM: {ym!r}")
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


def _atomic_write_bytes(path: pathlib.Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"refusing to write through symlink: {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if fd >= 0:
            os.close(fd)
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _atomic_write_text(path: pathlib.Path, text: str, mode: int = 0o644) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def _safe_child_path(root: pathlib.Path, rel_str: Any, label: str, *, must_exist: bool = False) -> pathlib.Path:
    if not isinstance(rel_str, str) or not rel_str or "\x00" in rel_str:
        raise ValueError(f"invalid {label}")
    rel = pathlib.PurePosixPath(rel_str)
    if rel.is_absolute() or ".." in rel.parts or "\\" in rel_str:
        raise ValueError(f"unsafe {label}: {rel_str!r}")
    root_resolved = root.resolve()
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"symlink rejected in {label}: {rel_str!r}")
    resolved = cur.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise ValueError(f"path escapes root in {label}: {rel_str!r}")
    if must_exist and not resolved.exists():
        raise ValueError(f"missing {label}: {rel_str!r}")
    return resolved


def _csv_safe(val: Any) -> str:
    s = str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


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


def _resolve_pinned_global_ip(url: str) -> tuple[str, int, str, str] | None:
    """Validate HTTPS port-443 webhook URL and return (host, port, path_and_query, pinned_ip) or None."""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return None
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return None
    if parsed.port not in (None, 443):
        return None
    host = parsed.hostname.lower().rstrip(".")
    if host in ("localhost",) or host.endswith((".local", ".internal", ".arpa", ".test", ".example")):
        return None
    # Reject bare IP unless strictly global
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return None
    if not infos:
        return None
    pinned_ip: str | None = None
    for info in infos:
        raw_ip = info[4][0]
        try:
            ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            return None
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            return None
        if pinned_ip is None:
            pinned_ip = raw_ip
    if pinned_ip is None:
        return None
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return host, 443, path, pinned_ip


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects directly to validated IP while preserving TLS SNI & hostname verification."""

    def __init__(self, hostname: str, pinned_ip: str, port: int = 443, timeout: float = 8.0) -> None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        super().__init__(hostname, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


def _append_jsonl_0600(path: pathlib.Path, obj: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(obj, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(line)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
    finally:
        os.close(fd)


def emit_alert(alerts_path: pathlib.Path, code: str, month: str, message: str, details: dict[str, Any] | None = None) -> None:
    rec = {
        "ts_utc": utc_now_iso(),
        "code": code,
        "month": month,
        "message": message,
        "details": details or {},
    }
    _append_jsonl_0600(alerts_path, rec)
    hook = os.environ.get("DG_DTS_ALERT_WEBHOOK_URL", "").strip()
    if not hook:
        return
    target = _resolve_pinned_global_ip(hook)
    if target is None:
        _append_jsonl_0600(alerts_path, {"ts_utc": utc_now_iso(), "code": "ALERT_WEBHOOK_REJECTED", "month": month, "message": "Webhook URL failed SSRF policy"})
        return
    host, port, path, pinned_ip = target
    body = (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8")
    ts = str(int(datetime.datetime.now(tz=datetime.timezone.utc).timestamp()))
    host_hdr = f"[{host}]" if ":" in host else host
    headers = {
        "Host": host_hdr,
        "Content-Type": "application/json",
        "User-Agent": "DG-DTS-Monthly/1.2",
        "X-DG-DTS-Timestamp": ts,
    }
    secret = os.environ.get("DG_DTS_ALERT_WEBHOOK_SECRET", "").strip()
    if secret:
        sig = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
        headers["X-DG-DTS-Signature-256"] = f"sha256={sig}"
    conn = _PinnedHTTPSConnection(host, pinned_ip, port=port, timeout=8.0)
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        resp.read(MAX_WEBHOOK_RESPONSE_BYTES)
        if not (200 <= resp.status < 300):
            _append_jsonl_0600(alerts_path, {"ts_utc": utc_now_iso(), "code": "ALERT_WEBHOOK_HTTP_ERROR", "month": month, "message": f"HTTP {resp.status}"})
    except Exception as exc:
        _append_jsonl_0600(alerts_path, {"ts_utc": utc_now_iso(), "code": "ALERT_WEBHOOK_FAILED", "month": month, "message": type(exc).__name__})
    finally:
        conn.close()


def _parse_sidecar_hash(sidecar_path: pathlib.Path, expected_filename: str) -> str | None:
    try:
        raw = sidecar_path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw:
        return None
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    if len(lines) != 1:
        return None
    parts = lines[0].split(None, 1)
    if not parts or not _HEX64_RE.fullmatch(parts[0].lower()):
        return None
    if len(parts) == 2:
        fn = parts[1].lstrip("*").strip()
        if pathlib.PurePosixPath(fn).name != expected_filename:
            return None
    return parts[0].lower()


def _domain_hmac(domain: str, hash_key: bytes) -> str:
    return hmac.new(hash_key, domain.encode("utf-8"), hashlib.sha256).hexdigest()


def _group_breakdown(cohorts: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, Any]] = {}
    for c in cohorts:
        k = str(c.get(key) or "UNKNOWN")
        b = buckets.setdefault(k, {
            key: k, "cohorts": 0, "listed": 0, "clear": 0,
            "validating": 0, "signed_no_ds": 0, "not_signed": 0, "nxdomain": 0, "other": 0,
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


def _validate_registry_entries(active: list[dict[str, Any]], base_dir: pathlib.Path, *, require_settings: bool = False) -> tuple[bool, str | None]:
    seen_slugs: set[str] = set()
    for c in active:
        slug = c.get("slug")
        if not isinstance(slug, str) or not _SLUG_RE.fullmatch(slug):
            return False, f"invalid_slug:{slug!r}"
        if slug in seen_slugs:
            return False, f"duplicate_slug:{slug}"
        seen_slugs.add(slug)
        try:
            prep_dir = _safe_child_path(base_dir, c.get("prep_dir"), f"prep_dir:{slug}")
            _safe_child_path(prep_dir, c.get("domain_file"), f"domain_file:{slug}")
            if require_settings or c.get("settings_file") is not None:
                _safe_child_path(prep_dir, c.get("settings_file"), f"settings_file:{slug}")
        except ValueError as exc:
            return False, str(exc)
    return True, None


def verify_and_summarize_cohort(
    entry: dict[str, Any],
    base_dir: pathlib.Path,
    out_override: pathlib.Path | None = None,
    *,
    hash_key: bytes | None = None,
    expected_slot: str | None = None,
    require_month: str | None = None,
) -> dict[str, Any]:
    """Verify sidecars + raw DoH base64 SHA-256 + domains_sha256 and emit totals-only metrics."""
    slug = entry.get("slug", "")
    if not isinstance(slug, str) or not _SLUG_RE.fullmatch(slug):
        return {"slug": str(slug), "ok": False, "error": "invalid_slug"}
    try:
        prep_dir = _safe_child_path(base_dir, entry.get("prep_dir"), "prep_dir")
        dom_path = _safe_child_path(prep_dir, entry.get("domain_file"), "domain_file")
        out_dir = out_override if out_override is not None else _safe_child_path(prep_dir, "out", "out_dir")
    except ValueError as exc:
        return {"slug": slug, "ok": False, "error": f"unsafe_path:{exc}"}

    if hash_key is None:
        hash_key = secrets.token_bytes(32)

    if not dom_path.is_file():
        return {"slug": slug, "ok": False, "error": "missing_domain_file"}

    summary_path = out_dir / "summary.json"
    if not summary_path.is_file():
        return {"slug": slug, "ok": False, "error": "missing_summary_json"}

    sc_ok = 0
    for fn in ("declaration.json", "raw_pass1.jsonl", "raw_pass2.jsonl", "summary.json"):
        fp = out_dir / fn
        sfp = out_dir / f"{fn}.sha256"
        if not fp.is_file() or fp.is_symlink() or not sfp.is_file() or sfp.is_symlink():
            return {"slug": slug, "ok": False, "error": f"missing_{fn}_or_sidecar"}
        exp = _parse_sidecar_hash(sfp, fn)
        if exp is None:
            return {"slug": slug, "ok": False, "error": f"malformed_sidecar_{fn}"}
        if sha256_file(fp) != exp:
            return {"slug": slug, "ok": False, "error": f"sidecar_mismatch_{fn}"}
        sc_ok += 1

    # Scope __pycache__ check strictly to out_dir itself
    if any(out_dir.rglob("__pycache__")):
        return {"slug": slug, "ok": False, "error": "pycache_present"}

    try:
        decl = json.loads((out_dir / "declaration.json").read_text(encoding="utf-8"))
        s = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {"slug": slug, "ok": False, "error": "corrupt_summary_or_declaration_json"}
    if not isinstance(s, dict) or not isinstance(decl, dict):
        return {"slug": slug, "ok": False, "error": "invalid_summary_or_declaration_type"}

    if expected_slot is not None:
        if decl.get("slot") != expected_slot or s.get("slot") != expected_slot:
            return {"slug": slug, "ok": False, "error": "slot_mismatch"}

    if not s.get("domains_sha256") or sha256_file(dom_path) != s.get("domains_sha256"):
        return {"slug": slug, "ok": False, "error": "domains_sha256_mismatch"}

    http_total = http_200 = b64_ok = b64_bad = b64_missing = 0
    ts_min: str | None = None
    ts_max: str | None = None
    for raw_fn in ("raw_pass1.jsonl", "raw_pass2.jsonl"):
        try:
            with (out_dir / raw_fn).open("r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        return {"slug": slug, "ok": False, "error": f"invalid_row_{raw_fn}"}
                    http_total += 1
                    st = row.get("http_status")
                    rb = row.get("raw_body_b64")
                    rs = row.get("raw_body_sha256")
                    if st == 200:
                        http_200 += 1
                        if not isinstance(rb, str) or not isinstance(rs, str) or not _HEX64_RE.fullmatch(rs.lower()):
                            b64_missing += 1
                            continue
                    if isinstance(rb, str) and isinstance(rs, str):
                        try:
                            raw_bytes = base64.b64decode(rb, validate=True)
                        except (binascii.Error, ValueError):
                            b64_bad += 1
                            continue
                        if hashlib.sha256(raw_bytes).hexdigest() == rs.lower():
                            b64_ok += 1
                        else:
                            b64_bad += 1
                    qa = row.get("queried_at")
                    if isinstance(qa, str) and qa:
                        if require_month and not qa.startswith(require_month):
                            return {"slug": slug, "ok": False, "error": "observation_month_mismatch"}
                        ts_min = qa if ts_min is None else min(ts_min, qa)
                        ts_max = qa if ts_max is None else max(ts_max, qa)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return {"slug": slug, "ok": False, "error": f"corrupt_{raw_fn}"}

    if http_total == 0:
        return {"slug": slug, "ok": False, "error": "empty_raw_observations"}
    if b64_bad > 0:
        return {"slug": slug, "ok": False, "error": f"raw_b64_bad_{b64_bad}"}
    if b64_missing > 0 or b64_ok < http_200:
        return {"slug": slug, "ok": False, "error": f"raw_b64_missing_{b64_missing}"}

    per_domain = s.get("per_domain")
    if not isinstance(per_domain, dict) or not per_domain:
        return {"slug": slug, "ok": False, "error": "empty_per_domain"}

    counts: collections.Counter[str] = collections.Counter()
    private_class_map: dict[str, str] = {}
    plaintext_domains: set[str] = set()
    for d_raw, info in per_domain.items():
        if not isinstance(d_raw, str) or not isinstance(info, dict):
            return {"slug": slug, "ok": False, "error": "invalid_per_domain_entry"}
        d = d_raw.rstrip(".").lower()
        plaintext_domains.add(d)
        nc = norm_class(str(info.get("class") or "OTHER"))
        counts[nc] += 1
        private_class_map[_domain_hmac(d, hash_key)] = nc

    listed = len(per_domain)
    val = counts["VALIDATING"]
    snds = counts["SIGNED_NO_DS"]
    nd = counts["NOT_SIGNED"]
    nx = counts["NXDOMAIN"]
    oth = counts["OTHER"]
    clear = val + snds + nd
    pct_listed = round((val / listed) * 100.0, 1) if listed else 0.0
    pct_clear = round((val / clear) * 100.0, 1) if clear else 0.0

    raw_differs = s.get("passes_differ_count")
    if raw_differs is None:
        differs_count = 0
    elif isinstance(raw_differs, bool) or not isinstance(raw_differs, int) or raw_differs < 0:
        return {"slug": slug, "ok": False, "error": "invalid_passes_differ_count"}
    else:
        differs_count = raw_differs

    return {
        "slug": slug,
        "label": str(entry.get("label", slug)),
        "country": str(entry.get("country", "MULTI")),
        "sector": str(entry.get("sector", "banking")),
        "source_register": str(entry.get("source_register", "")),
        "slot": s.get("slot"),
        "ok": True,
        "rule_stack": str(s.get("rule_stack", "")),
        "sidecars_ok": sc_ok,
        "passes_differ_count": differs_count,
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
        "_plaintext_domains": plaintext_domains,
    }


def compute_dedup_union(cohorts: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, str], int]:
    """Order-independent domain deduplication via keyed HMAC hashes (conflicts -> 'CONFLICT')."""
    union: dict[str, str] = {}
    conflict_keys: set[str] = set()
    for c in cohorts:
        if not c.get("ok"):
            continue
        for dh, nc in c["_hashed_map"].items():
            if dh in union and union[dh] != nc:
                conflict_keys.add(dh)
                union[dh] = "CONFLICT"
            elif dh not in union:
                union[dh] = nc
    conflicts = len(conflict_keys)
    cnt = collections.Counter(union.values())
    n = len(union)
    val = cnt["VALIDATING"]
    snds = cnt["SIGNED_NO_DS"]
    nd = cnt["NOT_SIGNED"]
    nx = cnt["NXDOMAIN"]
    oth = cnt["OTHER"] + cnt["CONFLICT"]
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
    if prev_union and added > len(prev_union) * ANOMALY_ADD_RATIO:
        flags.append(f"domain_addition_ratio_exceeded:{added}/{len(prev_union)}")

    curr_slugs = {c["slug"] for c in curr_cohorts if c.get("ok")}
    for old_slug in sorted(set(prev_cohorts_by_slug) - curr_slugs):
        flags.append(f"dropped_prev_cohort:{old_slug}")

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

    return {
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
    }, flags


def render_report_html(agg: dict[str, Any]) -> str:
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

    mom_html = "<p>Baseline monthly snapshot — no prior verified month for month-on-month comparison.</p>"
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
      <div class="kpi" id="kpi-validating"><div class="kpi-v">{u['validating']} ({u['validating_pct_listed']:.1f}%)</div><div class="kpi-l">Validating ({u['validating_pct_clear']:.1f}% of {u['clear_domains']} clear)</div></div>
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


def _normalize_for_word_scan(text: str) -> str:
    unesc = html.unescape(text)
    return _ZW_RE.sub("", _TAG_RE.sub(" ", unesc)).lower() + " " + _ZW_RE.sub("", _TAG_RE.sub("", unesc)).lower()


def validate_generated_report(
    report_html: str,
    agg: dict[str, Any],
    *,
    agg_json_text: str = "",
    csv_text: str = "",
    plaintext_domains: set[str] | None = None,
) -> list[str]:
    errs: list[str] = []
    if _UNSAFE_HTML_RE.search(report_html):
        errs.append("unsafe_script_or_dom_sink")
    for surface, raw in (("html", report_html), ("json", agg_json_text), ("csv", csv_text)):
        if not raw:
            continue
        cleaned = _normalize_for_word_scan(raw) if surface == "html" else _ZW_RE.sub("", raw).lower()
        for pat in NON_NEUTRAL_PATTERNS:
            if re.search(pat, cleaned):
                errs.append(f"non_neutral_word:{surface}:{pat}")
        if plaintext_domains:
            for d in plaintext_domains:
                if d and d in raw.lower():
                    errs.append(f"plaintext_domain_leak:{surface}")
                    break
    u = agg["deduplicated_union"]
    recalc = round((u["validating"] / u["unique_domains"]) * 100.0, 1) if u["unique_domains"] else 0.0
    if recalc != u["validating_pct_listed"]:
        errs.append(f"pct_mismatch:{recalc}!={u['validating_pct_listed']}")
    if u["clear_domains"] != (u["validating"] + u["signed_no_ds"] + u["not_signed"]):
        errs.append("clear_sum_mismatch")
    kpi_m = re.search(r'id="kpi-validating">[^<]*<div class="kpi-v">[^<]*\(([0-9.]+)%\)', report_html)
    if not kpi_m or kpi_m.group(1) != f"{recalc:.1f}":
        errs.append("report_missing_or_mismatched_kpi_pct")
    return errs


def _verify_runner_dir(runner_dir: pathlib.Path) -> tuple[bool, str | None]:
    sums = runner_dir / "SHA256SUMS.txt"
    runner_script = runner_dir / "dnssec_v4_runner.py"
    if not sums.is_file() or sums.is_symlink() or not runner_script.is_file() or runner_script.is_symlink():
        return False, "runner_or_sums_missing"
    expected_map: dict[str, str] = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not _HEX64_RE.fullmatch(parts[0].lower()):
            return False, "malformed_sha256sums"
        rel = parts[1].lstrip("*").strip()
        try:
            fp = _safe_child_path(runner_dir, rel, "sha256sums_entry", must_exist=True)
        except ValueError:
            return False, f"unsafe_sha256sums_entry:{rel}"
        expected_map[rel] = parts[0].lower()
        if sha256_file(fp) != parts[0].lower():
            return False, f"runner_checksum_mismatch:{rel}"
    if "dnssec_v4_runner.py" not in expected_map and "./dnssec_v4_runner.py" not in expected_map:
        return False, "runner_entry_missing_from_sha256sums"
    return True, None


def _verify_prev_month_manifest(pm_dir: pathlib.Path) -> bool:
    """Verify required public manifest entries AND private manifest hash for hashed_observations.json."""
    required_pub = {"aggregate.json", "aggregate.csv", "report.html"}
    pub_m = pm_dir / "public_manifest.sha256"
    if not pub_m.is_file() or pub_m.is_symlink():
        return False
    seen_pub: set[str] = set()
    try:
        pub_lines = pub_m.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for line in pub_lines:
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not _HEX64_RE.fullmatch(parts[0].lower()):
            return False
        rel = parts[1].lstrip("*").strip()
        try:
            fp = _safe_child_path(pm_dir, rel, "prev_manifest_entry", must_exist=True)
        except ValueError:
            return False
        if sha256_file(fp) != parts[0].lower():
            return False
        seen_pub.add(rel)
    if not required_pub.issubset(seen_pub):
        return False
    int_m = pm_dir / "manifest.sha256"
    if not int_m.is_file() or int_m.is_symlink():
        return False
    seen_int: set[str] = set()
    try:
        int_lines = int_m.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for line in int_lines:
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not _HEX64_RE.fullmatch(parts[0].lower()):
            return False
        rel = parts[1].lstrip("*").strip()
        try:
            fp = _safe_child_path(pm_dir, rel, "prev_int_manifest_entry", must_exist=True)
        except ValueError:
            return False
        if sha256_file(fp) != parts[0].lower():
            return False
        seen_int.add(rel)
    return (required_pub | {"hashed_observations.json"}).issubset(seen_int)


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
    force_restage: bool = False,
) -> int:
    if month == "auto":
        month = utc_current_month()
    if not is_valid_month(month):
        emit_alert(alerts_path, "INVALID_MONTH", str(month), "Month must be valid YYYY-MM (01-12)")
        return 2
    if prev_month == "auto":
        prev_month = previous_month(month)
    if prev_month is not None and not is_valid_month(prev_month):
        emit_alert(alerts_path, "INVALID_PREV_MONTH", month, "prev_month must be valid YYYY-MM (01-12)")
        return 2

    archive_root.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(str(archive_root / ".monthly.lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            emit_alert(alerts_path, "CONCURRENT_RUN_REFUSED", month, "Another monthly orchestrator instance holds the lock")
            return 8

        month_dir = _safe_child_path(archive_root, month, "month_dir")
        if (month_dir / "PUBLISHED.lock").is_file():
            emit_alert(alerts_path, "OVERWRITE_REFUSED", month, "Refusing to overwrite locked archive month")
            return 3
        if (month_dir / "aggregate.json").is_file() and not force_restage:
            emit_alert(alerts_path, "DUPLICATE_RUN_REFUSED", month, "Archive month already staged; pass --force-restage to rebuild unlocked month")
            return 3

        try:
            registry = json.loads(registry_path.read_text(encoding="utf-8"))
            active = [c for c in registry["cohorts"] if c.get("is_active", True)]
        except (OSError, json.JSONDecodeError, KeyError, TypeError):
            emit_alert(alerts_path, "INVALID_REGISTRY", month, "Registry unreadable or malformed")
            return 4
        if not active:
            emit_alert(alerts_path, "EMPTY_REGISTRY", month, "No active cohorts in registry")
            return 4
        reg_ok, reg_err = _validate_registry_entries(active, base_dir, require_settings=(mode == "scan"))
        if not reg_ok:
            emit_alert(alerts_path, "INVALID_REGISTRY", month, str(reg_err))
            return 4

        env_hash_key = os.environ.get("DG_DTS_DOMAIN_HASH_KEY", "").strip()
        if env_hash_key:
            hash_key = hashlib.sha256(env_hash_key.encode("utf-8")).digest()
        else:
            hash_key = secrets.token_bytes(32)

        scan_start_utc = utc_now_iso()
        out_overrides: dict[str, pathlib.Path] = {}
        scan_failures: dict[str, str] = {}
        expected_slots: dict[str, str] = {}

        if mode == "scan":
            if runner_dir is None:
                emit_alert(alerts_path, "RUNNER_MISSING", month, "--runner-dir is required in scan mode")
                return 5
            rok, rerr = _verify_runner_dir(runner_dir)
            if not rok:
                emit_alert(alerts_path, "RUNNER_CHECKSUM_FAIL", month, str(rerr))
                return 5
            runner_script = runner_dir / "dnssec_v4_runner.py"
            run_out_root = month_dir / "raw_runs"
            run_out_root.mkdir(parents=True, exist_ok=True)
            for idx, c in enumerate(active, 1):
                slug = c["slug"]
                prep = _safe_child_path(base_dir, c["prep_dir"], "prep_dir")
                dom_file = _safe_child_path(prep, c["domain_file"], "domain_file")
                set_file = _safe_child_path(prep, c["settings_file"], "settings_file")
                slot = f"S-M{month.replace('-', '')}{idx:02d}"
                expected_slots[slug] = slot
                rc = 1
                succeeded_out: pathlib.Path | None = None
                attempts_run = 0
                for attempt in range(1, 3):
                    attempt_out = _safe_child_path(run_out_root, f"{slug}/attempt_{attempt}/out", "attempt_out")
                    if attempt_out.exists():
                        continue
                    attempts_run += 1
                    cmd = [
                        sys.executable, "-B", str(runner_script),
                        "--settings", str(set_file),
                        "--slot", slot,
                        "--domains", str(dom_file),
                        "--out-dir", str(attempt_out),
                    ]
                    try:
                        rc = subprocess.run(cmd, timeout=RUNNER_TIMEOUT_SECONDS).returncode
                    except subprocess.TimeoutExpired:
                        rc = 124
                    if rc == 0:
                        succeeded_out = attempt_out
                        break
                if succeeded_out is not None:
                    out_overrides[slug] = succeeded_out
                else:
                    scan_failures[slug] = "scan_attempts_exhausted" if attempts_run == 0 else f"runner_failed_rc_{rc}"
                    emit_alert(alerts_path, "SCAN_INCOMPLETE", month, f"Cohort {slug} failed ({scan_failures[slug]})")

        results: list[dict[str, Any]] = []
        for c in active:
            slug = c["slug"]
            if mode == "scan" and slug in scan_failures:
                results.append({"slug": slug, "ok": False, "error": scan_failures[slug]})
                continue
            results.append(
                verify_and_summarize_cohort(
                    c,
                    base_dir,
                    out_overrides.get(slug),
                    hash_key=hash_key,
                    expected_slot=expected_slots.get(slug) if mode == "scan" else None,
                    require_month=month if mode == "scan" else None,
                )
            )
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
            try:
                pm_dir = _safe_child_path(archive_root, prev_month, "prev_month_dir")
            except ValueError:
                emit_alert(alerts_path, "INVALID_PREV_MONTH", month, "Unsafe prev_month path")
                return 2
            pm_agg_p = pm_dir / "aggregate.json"
            pm_map_p = pm_dir / "hashed_observations.json"
            if pm_agg_p.is_file() and pm_map_p.is_file() and not pm_agg_p.is_symlink() and not pm_map_p.is_symlink():
                if not _verify_prev_month_manifest(pm_dir):
                    review_reasons.append("prev_month_manifest_invalid")
                else:
                    try:
                        pm_agg = json.loads(pm_agg_p.read_text(encoding="utf-8"))
                        pm_map = json.loads(pm_map_p.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                        review_reasons.append("prev_month_manifest_invalid")
                    else:
                        if pm_agg.get("completeness_status") != "COMPLETE" or pm_agg.get("requires_human_review"):
                            review_reasons.append("prev_month_unverified_skipped")
                        else:
                            prev_cohorts = {c["slug"]: c for c in pm_agg.get("cohorts", [])}
                            prev_rule_stacks = pm_agg.get("rule_stacks", [])
                            if prev_rule_stacks and rule_stacks and prev_rule_stacks != rule_stacks:
                                review_reasons.append("methodology_rule_stack_changed")
                            mom_delta, anom_flags = compute_mom_delta(curr_union_map, pm_map, passed, prev_cohorts)
                            review_reasons.extend(anom_flags)

        completeness = "COMPLETE" if not failed else "INCOMPLETE"
        requires_review = bool(review_reasons)
        public_cohorts = [{k: v for k, v in r.items() if not k.startswith("_")} for r in passed]
        all_plaintext: set[str] = set()
        for r in passed:
            all_plaintext.update(r.get("_plaintext_domains", set()))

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
            "country_summary": _group_breakdown(public_cohorts, "country"),
            "sector_summary": _group_breakdown(public_cohorts, "sector"),
            "mom_delta": mom_delta,
            "requires_human_review": requires_review,
            "review_reasons": review_reasons,
            "cohorts": public_cohorts,
        }

        agg_json_text = json.dumps(agg, indent=2, sort_keys=True) + "\n"
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["slug", "label", "country", "sector", "listed", "clear", "validating", "signed_no_ds", "not_signed", "nxdomain", "other", "validating_pct_listed", "validating_pct_clear", "summary_sha256"])
        for c in public_cohorts:
            w.writerow([
                _csv_safe(c["slug"]), _csv_safe(c["label"]), _csv_safe(c["country"]), _csv_safe(c["sector"]),
                c["listed"], c["clear"], c["validating"], c["signed_no_ds"], c["not_signed"], c["nxdomain"], c["other"],
                c["validating_pct_listed"], c["validating_pct_clear"], _csv_safe(c["summary_sha256"]),
            ])
        csv_text = buf.getvalue()
        report_html = render_report_html(agg)

        val_errs = validate_generated_report(
            report_html, agg, agg_json_text=agg_json_text, csv_text=csv_text, plaintext_domains=all_plaintext
        )
        if val_errs:
            emit_alert(alerts_path, "VALIDATION_FAILED", month, "Generated report failed quality gate", {"errors": val_errs})
            return 6

        # Re-check PUBLISHED.lock immediately before committing atomically
        if os.path.lexists(month_dir / "PUBLISHED.lock"):
            emit_alert(alerts_path, "OVERWRITE_REFUSED", month, "Month locked while run was in progress")
            return 3

        month_dir.mkdir(parents=True, exist_ok=True)
        agg_path = month_dir / "aggregate.json"
        map_path = month_dir / "hashed_observations.json"
        csv_path = month_dir / "aggregate.csv"
        rep_path = month_dir / "report.html"
        pub_manifest_path = month_dir / "public_manifest.sha256"
        int_manifest_path = month_dir / "manifest.sha256"

        _atomic_write_text(agg_path, agg_json_text, mode=0o644)
        _atomic_write_text(map_path, json.dumps(curr_union_map, sort_keys=True) + "\n", mode=0o600)
        _atomic_write_text(csv_path, csv_text, mode=0o644)
        _atomic_write_text(rep_path, report_html, mode=0o644)

        pub_lines = [f"{sha256_file(p)}  {p.name}" for p in (agg_path, csv_path, rep_path)]
        int_lines = pub_lines + [f"{sha256_file(map_path)}  {map_path.name}"]
        _atomic_write_text(pub_manifest_path, "\n".join(pub_lines) + "\n", mode=0o644)
        _atomic_write_text(int_manifest_path, "\n".join(int_lines) + "\n", mode=0o600)

        if completeness == "COMPLETE" and not requires_review:
            latest_payload = {
                "schema_version": SCHEMA_VERSION,
                "latest_verified_month": month,
                "generated_utc": agg["generated_utc"],
                "methodology_version": METHODOLOGY_VERSION,
                "deduplicated_union": union_summary,
                "verified_cohorts": len(passed),
                "aggregate_sha256": sha256_file(agg_path),
                "public_manifest_sha256": sha256_file(pub_manifest_path),
                "report_relpath": f"{month}/report.html",
            }
            _atomic_write_text(archive_root / "latest_verified.json", json.dumps(latest_payload, indent=2, sort_keys=True) + "\n", mode=0o644)
        else:
            emit_alert(alerts_path, "ANOMALY_FLAGGED", month, "Monthly archive staged; latest_verified.json NOT updated pending human review", {"reasons": review_reasons})

        print(json.dumps({
            "ok": completeness == "COMPLETE",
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
        return 0 if completeness == "COMPLETE" else 7
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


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
    ap.add_argument("--force-restage", action="store_true", help="Allow restaging an unlocked month")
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
        force_restage=args.force_restage,
    )


if __name__ == "__main__":
    raise SystemExit(main())
