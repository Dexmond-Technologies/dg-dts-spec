#!/usr/bin/env python3
"""Controlled end-to-end & adversarial negative tests for monthly_orchestrator.py."""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import pathlib
import stat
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
    def test_month_and_prev_month_validation(self) -> None:
        self.assertEqual(mo.previous_month("2027-01"), "2026-12")
        self.assertEqual(mo.previous_month("2026-12"), "2026-11")
        for bad in ("bad", "2026-00", "2026-13", "2026-99", "../etc"):
            self.assertFalse(mo.is_valid_month(bad), bad)
            with self.assertRaises(ValueError):
                mo.previous_month(bad)

    def test_ssrf_blocks_cgnat_loopback_mapped_and_proxies(self) -> None:
        for bad in (
            "http://example.com/hook",
            "https://127.0.0.1/hook",
            "https://localhost/hook",
            "https://169.254.169.254/latest",
            "https://100.64.0.1/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::ffff:100.64.0.1]/hook",
            "https://user:pass@example.com/hook",
            "https://example.com:8443/hook",
        ):
            self.assertIsNone(mo._resolve_pinned_global_ip(bad), bad)

    def test_csv_formula_neutralization_and_html_entity_non_neutral_block(self) -> None:
        self.assertEqual(mo._csv_safe("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(mo._csv_safe("+1"), "'+1")
        self.assertEqual(mo._csv_safe("@sum"), "'@sum")
        agg = {
            "deduplicated_union": {"unique_domains": 1, "clear_domains": 1, "validating": 1, "signed_no_ds": 0, "not_signed": 0, "nxdomain": 0, "other": 0, "validating_pct_listed": 100.0, "validating_pct_clear": 100.0, "conflicts": 0}
        }
        evasive = '<div id="kpi-validating"><div class="kpi-v">1 (100.0%)</div></div> &#105;n<span>secure</span>'
        errs = mo.validate_generated_report(evasive, agg, plaintext_domains={"secretbank.example"})
        self.assertTrue(any("non_neutral_word" in e for e in errs))
        leak_errs = mo.validate_generated_report('<div id="kpi-validating"><div class="kpi-v">1 (100.0%)</div></div> secretbank.example', agg, plaintext_domains={"secretbank.example"})
        self.assertTrue(any("plaintext_domain_leak" in e for e in leak_errs))
        script_errs = mo.validate_generated_report('<div id="kpi-validating"><div class="kpi-v">1 (100.0%)</div></div> <SCRIPT>x</SCRIPT>', agg)
        self.assertIn("unsafe_script_or_dom_sink", script_errs)

    def test_order_independent_conflict_handling(self) -> None:
        a = {"ok": True, "_hashed_map": {"h1": "VALIDATING"}}
        b = {"ok": True, "_hashed_map": {"h1": "NOT_SIGNED"}}
        u1, m1, c1 = mo.compute_dedup_union([a, b])
        u2, m2, c2 = mo.compute_dedup_union([b, a])
        self.assertEqual(u1, u2)
        self.assertEqual(m1, m2)
        self.assertEqual(c1, 1)
        self.assertEqual(c2, 1)
        self.assertEqual(m1["h1"], "CONFLICT")

    def test_adversarial_orchestrator_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            base_m1 = root / "m1"
            arch = root / "archive"
            alerts = root / "alerts.jsonl"

            m1_map = {f"bank{i:02d}.example": ("VALIDATING_PROTECTED" if i < 4 else "NOT_DEPLOYED") for i in range(20)}
            c1 = _make_cohort(base_m1, "zz-test", m1_map, "S-T1")
            reg = root / "registry.json"
            reg.write_text(json.dumps({"cohorts": [c1]}), encoding="utf-8")

            # Invalid month / prev_month fail cleanly with rc=2 (never crash!)
            self.assertEqual(mo.run_cycle(month="bad", registry_path=reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month="auto"), 2)
            self.assertEqual(mo.run_cycle(month="2026-00", registry_path=reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month=None), 2)
            self.assertEqual(mo.run_cycle(month="2026-12", registry_path=reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month="../etc"), 2)

            # Path traversal & duplicate slug rejected in registry
            for bad_c in (
                dict(c1, prep_dir="../outside"),
                dict(c1, prep_dir="/etc"),
                dict(c1, slug="../escape"),
                dict(c1, domain_file="../../etc/passwd"),
            ):
                bad_reg = root / "bad_reg.json"
                bad_reg.write_text(json.dumps({"cohorts": [bad_c]}), encoding="utf-8")
                self.assertEqual(mo.run_cycle(month="2026-12", registry_path=bad_reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month=None), 4)
            dup_reg = root / "dup_reg.json"
            dup_reg.write_text(json.dumps({"cohorts": [c1, c1]}), encoding="utf-8")
            self.assertEqual(mo.run_cycle(month="2026-12", registry_path=dup_reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month=None), 4)

            # Baseline complete month
            os.environ["DG_DTS_DOMAIN_HASH_KEY"] = "test-secret-hmac-key"
            try:
                rc1 = mo.run_cycle(month="2026-12", registry_path=reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month="auto")
                self.assertEqual(rc1, 0)
                # hashed_observations.json must be strictly 0600 and NOT in public_manifest.sha256
                m_mode = stat.S_IMODE((arch / "2026-12" / "hashed_observations.json").stat().st_mode)
                self.assertEqual(m_mode, 0o600)
                pub_m = (arch / "2026-12" / "public_manifest.sha256").read_text(encoding="utf-8")
                self.assertNotIn("hashed_observations.json", pub_m)
                # Zero plaintext domain leaks across ALL 20 domains
                for fn in ("aggregate.json", "aggregate.csv", "report.html", "hashed_observations.json"):
                    txt = (arch / "2026-12" / fn).read_text(encoding="utf-8").lower()
                    for d in m1_map:
                        self.assertNotIn(d, txt, f"{d} leaked in {fn}")

                # Duplicate unlocked run refused without --force-restage!
                self.assertEqual(mo.run_cycle(month="2026-12", registry_path=reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month=None), 3)

                # Lock prevents overwrite even with --force-restage
                (arch / "2026-12" / "PUBLISHED.lock").write_text("locked\n", encoding="utf-8")
                self.assertEqual(mo.run_cycle(month="2026-12", registry_path=reg, base_dir=base_m1, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month=None, force_restage=True), 3)

                # Month 2: large swing flags human review & leaves latest_verified.json at 2026-12
                base_m2 = root / "m2"
                m2_map = {f"bank{i:02d}.example": ("VALIDATING_PROTECTED" if i < 7 else "NOT_DEPLOYED") for i in range(20)}
                m2_map["bank00.example"] = "NOT_DEPLOYED"
                m2_map["bank07.example"] = "VALIDATING_PROTECTED"
                _make_cohort(base_m2, "zz-test", m2_map, "S-T2")
                self.assertEqual(mo.run_cycle(month="2027-01", registry_path=reg, base_dir=base_m2, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month="auto"), 0)
                agg2 = json.loads((arch / "2027-01" / "aggregate.json").read_text())
                self.assertTrue(agg2["requires_human_review"])
                self.assertEqual(agg2["mom_delta"]["newly_protected"], 4)
                self.assertEqual(agg2["mom_delta"]["newly_exposed"], 1)
                self.assertEqual(json.loads((arch / "latest_verified.json").read_text())["latest_verified_month"], "2026-12")

                # Month 3: missing second cohort -> rc=7 (non-zero INCOMPLETE!) + latest untouched
                c2 = {"slug": "zz-missing", "label": "Missing", "country": "ZZ", "sector": "banking",
                      "prep_dir": "zz-missing-scan-prep", "domain_file": "zz-missing_domains.txt",
                      "settings_file": "zz-missing_settings.json", "is_active": True}
                reg3 = root / "registry3.json"
                reg3.write_text(json.dumps({"cohorts": [c1, c2]}), encoding="utf-8")
                rc3 = mo.run_cycle(month="2027-02", registry_path=reg3, base_dir=base_m2, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month="2026-12")
                self.assertEqual(rc3, 7)
                self.assertEqual(json.loads((arch / "latest_verified.json").read_text())["latest_verified_month"], "2026-12")

                # Concurrent flock refusal (rc=8)
                lfd = os.open(str(arch / ".monthly.lock"), os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self.assertEqual(mo.run_cycle(month="2027-03", registry_path=reg, base_dir=base_m2, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month=None), 8)
                finally:
                    fcntl.flock(lfd, fcntl.LOCK_UN)
                    os.close(lfd)

                # Tampered prev_month manifest flagged!
                (arch / "2026-12" / "report.html").write_text("tampered", encoding="utf-8")
                self.assertEqual(mo.run_cycle(month="2027-04", registry_path=reg, base_dir=base_m2, archive_root=arch, alerts_path=alerts, mode="dry-run", prev_month="2026-12"), 0)
                agg4 = json.loads((arch / "2027-04" / "aggregate.json").read_text())
                self.assertIn("prev_month_manifest_invalid", agg4["review_reasons"])

                # Scan mode: exhausted attempt dirs NEVER fall back to stale prep_dir/out!
                rdir = root / "runner"
                rdir.mkdir()
                (rdir / "dnssec_v4_runner.py").write_text("raise SystemExit(1)\n", encoding="utf-8")
                _write_sidecar(rdir / "dnssec_v4_runner.py")
                rhash = hashlib.sha256((rdir / "dnssec_v4_runner.py").read_bytes()).hexdigest()
                (rdir / "SHA256SUMS.txt").write_text(f"{rhash}  dnssec_v4_runner.py\n", encoding="utf-8")
                (base_m2 / "zz-test-scan-prep" / "zz-test_settings.json").write_text("{}", encoding="utf-8")
                for a in (1, 2):
                    (arch / "2027-05" / "raw_runs" / "zz-test" / f"attempt_{a}" / "out").mkdir(parents=True, exist_ok=True)
                rc_ex = mo.run_cycle(month="2027-05", registry_path=reg, base_dir=base_m2, archive_root=arch, alerts_path=alerts, mode="scan", prev_month=None, runner_dir=rdir)
                self.assertEqual(rc_ex, 7)
                agg5 = json.loads((arch / "2027-05" / "aggregate.json").read_text())
                self.assertEqual(agg5["failed_cohorts"][0]["error"], "scan_attempts_exhausted")

                # Missing runner entry in SHA256SUMS.txt rejected (rc=5)
                (rdir / "SHA256SUMS.txt").write_text("", encoding="utf-8")
                self.assertEqual(mo.run_cycle(month="2027-06", registry_path=reg, base_dir=base_m2, archive_root=arch, alerts_path=alerts, mode="scan", prev_month=None, runner_dir=rdir), 5)

                # Cohort integrity failures return ok=False (never crash!)
                (base_m2 / "zz-test-scan-prep" / "out" / "raw_pass1.jsonl").write_text(json.dumps({"http_status": 200, "queried_at": "2026-12-30T00:00:00Z"}) + "\n", encoding="utf-8")
                _write_sidecar(base_m2 / "zz-test-scan-prep" / "out" / "raw_pass1.jsonl")
                self.assertTrue(mo.verify_and_summarize_cohort(c1, base_m2)["error"].startswith("raw_b64_missing"))

                (base_m2 / "zz-test-scan-prep" / "out" / "declaration.json.sha256").write_text("", encoding="utf-8")
                self.assertEqual(mo.verify_and_summarize_cohort(c1, base_m2)["error"], "malformed_sidecar_declaration.json")

                (base_m2 / "zz-test-scan-prep" / "out" / "summary.json").write_text("{BAD", encoding="utf-8")
                _write_sidecar(base_m2 / "zz-test-scan-prep" / "out" / "summary.json")
                _write_sidecar(base_m2 / "zz-test-scan-prep" / "out" / "declaration.json")
                self.assertEqual(mo.verify_and_summarize_cohort(c1, base_m2)["error"], "corrupt_summary_or_declaration_json")

                (base_m2 / "zz-test-scan-prep" / "zz-test_domains.txt").unlink()
                self.assertEqual(mo.verify_and_summarize_cohort(c1, base_m2)["error"], "missing_domain_file")
            finally:
                os.environ.pop("DG_DTS_DOMAIN_HASH_KEY", None)


if __name__ == "__main__":
    unittest.main()
