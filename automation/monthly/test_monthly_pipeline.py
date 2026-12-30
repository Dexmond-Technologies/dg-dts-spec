#!/usr/bin/env python3
"""Controlled end-to-end tests for monthly_orchestrator.py (baseline -> MoM -> anomaly -> incomplete -> lock -> latest pointer)."""
from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import monthly_orchestrator as mo  # noqa: E402


def _write_sidecar(path: pathlib.Path) -> None:
    h = hashlib.sha256(path.read_bytes()).hexdigest()
    (path.parent / f"{path.name}.sha256").write_text(f"{h}  {path.name}\n", encoding="utf-8")


def _make_cohort(base: pathlib.Path, slug: str, domains_classes: dict[str, str], slot: str = "S-T1", differs: int = 0) -> dict:
    prep = base / f"{slug}-scan-prep"
    out = prep / "out"
    out.mkdir(parents=True, exist_ok=True)
    dom_file = prep / f"{slug}_domains.txt"
    dom_file.write_text("\n".join(sorted(domains_classes)) + "\n", encoding="utf-8")
    dom_sha = hashlib.sha256(dom_file.read_bytes()).hexdigest()

    decl = out / "declaration.json"
    decl.write_text(json.dumps({"slot": slot}), encoding="utf-8")
    _write_sidecar(decl)

    raw_rows = []
    for i, d in enumerate(sorted(domains_classes)):
        body = json.dumps({"Status": 0, "Answer": [{"name": d + ".", "type": 6, "data": "ns"}]}).encode("utf-8")
        raw_rows.append(json.dumps({
            "name": d, "type": "SOA", "resolver": "cloudflare", "http_status": 200,
            "raw_body_b64": base64.b64encode(body).decode("ascii"),
            "raw_body_sha256": hashlib.sha256(body).hexdigest(),
            "queried_at": f"2026-12-30T10:{i:02d}:00Z",
        }))
    for fn in ("raw_pass1.jsonl", "raw_pass2.jsonl"):
        rp = out / fn
        rp.write_text("\n".join(raw_rows) + "\n", encoding="utf-8")
        _write_sidecar(rp)

    summ = out / "summary.json"
    summ.write_text(json.dumps({
        "slot": slot,
        "rule_stack": "v4(test)",
        "domains_sha256": dom_sha,
        "passes_differ_count": differs,
        "per_domain": {d: {"class": c} for d, c in domains_classes.items()},
    }), encoding="utf-8")
    _write_sidecar(summ)

    return {
        "slug": slug, "label": f"Synthetic {slug}", "country": "ZZ", "sector": "banking",
        "prep_dir": f"{slug}-scan-prep", "domain_file": f"{slug}_domains.txt",
        "settings_file": f"{slug}_settings.json", "source_register": "synthetic.example",
        "is_active": True,
    }


class MonthlyPipelineTests(unittest.TestCase):
    def test_previous_month_rollover(self) -> None:
        self.assertEqual(mo.previous_month("2027-01"), "2026-12")
        self.assertEqual(mo.previous_month("2026-12"), "2026-11")

    def test_webhook_ssrf_guard(self) -> None:
        self.assertFalse(mo._is_safe_https_webhook("http://example.com/hook"))
        self.assertFalse(mo._is_safe_https_webhook("https://127.0.0.1/hook"))
        self.assertFalse(mo._is_safe_https_webhook("https://localhost/hook"))
        self.assertFalse(mo._is_safe_https_webhook("https://169.254.169.254/latest"))
        self.assertFalse(mo._is_safe_https_webhook("https://user:pass@example.com/hook"))
        self.assertFalse(mo._is_safe_https_webhook("https://example.com:8443/hook"))

    def test_full_cycle_baseline_mom_anomaly_incomplete_lock_and_latest_pointer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            base_m1 = root / "m1"
            arch = root / "archive"
            alerts = root / "alerts.jsonl"

            m1_map = {f"bank{i:02d}.example": ("VALIDATING_PROTECTED" if i < 4 else "NOT_DEPLOYED") for i in range(20)}
            c1 = _make_cohort(base_m1, "zz-test", m1_map, "S-T1")
            reg = root / "registry.json"
            reg.write_text(json.dumps({"cohorts": [c1]}), encoding="utf-8")

            rc1 = mo.run_cycle(month="2026-12", registry_path=reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month="auto")
            self.assertEqual(rc1, 0)
            agg1 = json.loads((arch / "2026-12" / "aggregate.json").read_text())
            self.assertEqual(agg1["completeness_status"], "COMPLETE")
            self.assertEqual(agg1["deduplicated_union"]["validating"], 4)
            self.assertEqual(agg1["deduplicated_union"]["validating_pct_listed"], 20.0)
            self.assertEqual(agg1["country_summary"][0]["country"], "ZZ")
            self.assertEqual(agg1["sector_summary"][0]["sector"], "banking")
            self.assertFalse(agg1["requires_human_review"])

            latest = json.loads((arch / "latest_verified.json").read_text())
            self.assertEqual(latest["latest_verified_month"], "2026-12")

            # Verify zero plaintext domain leak in archive outputs
            for fn in ("aggregate.json", "aggregate.csv", "report.html", "hashed_observations.json"):
                txt = (arch / "2026-12" / fn).read_text(encoding="utf-8")
                self.assertNotIn("bank00.example", txt, fn)

            # Lock prevents overwrite
            (arch / "2026-12" / "PUBLISHED.lock").write_text("locked\n", encoding="utf-8")
            self.assertEqual(mo.run_cycle(month="2026-12", registry_path=reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run"), 3)

            # Month 2: large swing (+15.0 pp) flags human review AND does NOT advance latest_verified.json!
            base_m2 = root / "m2"
            m2_map = {f"bank{i:02d}.example": ("VALIDATING_PROTECTED" if i < 7 else "NOT_DEPLOYED") for i in range(20)}
            m2_map["bank00.example"] = "NOT_DEPLOYED"
            m2_map["bank07.example"] = "VALIDATING_PROTECTED"
            _make_cohort(base_m2, "zz-test", m2_map, "S-T2")
            rc2 = mo.run_cycle(month="2027-01", registry_path=reg, base_dir=base_m2, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month="auto")
            self.assertEqual(rc2, 0)
            agg2 = json.loads((arch / "2027-01" / "aggregate.json").read_text())
            self.assertTrue(agg2["requires_human_review"])
            self.assertEqual(agg2["mom_delta"]["newly_protected"], 4)
            self.assertEqual(agg2["mom_delta"]["newly_exposed"], 1)
            self.assertTrue(any("large_pct_swing" in r for r in agg2["review_reasons"]))
            self.assertEqual(json.loads((arch / "latest_verified.json").read_text())["latest_verified_month"], "2026-12")

            # Month 3: missing second cohort -> INCOMPLETE + alert + latest_verified.json preserved
            c2 = {"slug": "zz-missing", "label": "Missing", "country": "ZZ", "sector": "banking",
                  "prep_dir": "zz-missing-scan-prep", "domain_file": "zz-missing_domains.txt",
                  "settings_file": "zz-missing_settings.json", "is_active": True}
            reg3 = root / "registry3.json"
            reg3.write_text(json.dumps({"cohorts": [c1, c2]}), encoding="utf-8")
            rc3 = mo.run_cycle(month="2027-02", registry_path=reg3, base_dir=base_m2, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month="2027-01")
            self.assertEqual(rc3, 0)
            agg3 = json.loads((arch / "2027-02" / "aggregate.json").read_text())
            self.assertEqual(agg3["completeness_status"], "INCOMPLETE")
            self.assertTrue(agg3["requires_human_review"])
            self.assertTrue(alerts.is_file() and "SCAN_INCOMPLETE" in alerts.read_text())
            self.assertEqual(json.loads((arch / "latest_verified.json").read_text())["latest_verified_month"], "2026-12")

            # Empty raw observation file must fail closed
            (base_m2 / "zz-test-scan-prep" / "out" / "raw_pass1.jsonl").write_text("", encoding="utf-8")
            _write_sidecar(base_m2 / "zz-test-scan-prep" / "out" / "raw_pass1.jsonl")
            (base_m2 / "zz-test-scan-prep" / "out" / "raw_pass2.jsonl").write_text("", encoding="utf-8")
            _write_sidecar(base_m2 / "zz-test-scan-prep" / "out" / "raw_pass2.jsonl")
            self.assertEqual(mo.verify_and_summarize_cohort(c1, base_m2)["error"], "empty_raw_observations")

            # Tampered sidecar must fail cohort validation
            (base_m2 / "zz-test-scan-prep" / "out" / "raw_pass1.jsonl.sha256").write_text("0" * 64 + "  raw_pass1.jsonl\n", encoding="utf-8")
            res_bad = mo.verify_and_summarize_cohort(c1, base_m2)
            self.assertFalse(res_bad["ok"])
            self.assertEqual(res_bad["error"], "sidecar_mismatch_raw_pass1.jsonl")


if __name__ == "__main__":
    unittest.main()
