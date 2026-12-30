#!/usr/bin/env python3
"""Unit & adversarial tests for dnssec_crypto_ref.py and extended vectors V23-V30."""
from __future__ import annotations

import base64
import datetime
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import dnssec_crypto_ref as cr  # noqa: E402
import dg_dts_verifier as ver  # noqa: E402


class DnssecCryptoRefTests(unittest.TestCase):
    def test_owner_wire_canonical(self) -> None:
        self.assertEqual(cr.encode_owner_name_wire("EXAMPLE.COM."), b"\x07example\x03com\x00")
        with self.assertRaises(ValueError):
            cr.encode_owner_name_wire("bad..example")
        with self.assertRaises(ValueError):
            cr.encode_owner_name_wire("a" * 64 + ".example")

    def test_rfc4034_key_tag_and_ds_sha256_sha384(self) -> None:
        # Synthetic deterministic 64-byte ECDSA P-256 public key
        pub_b64 = base64.b64encode(bytes(range(64))).decode("ascii")
        dk = cr.parse_dnskey_rdata(f"257 3 13 {pub_b64}")
        self.assertTrue(dk["isZoneKey"])
        self.assertTrue(dk["isSep"])
        self.assertFalse(dk["isRevoked"])
        self.assertEqual(dk["role"], "KSK")

        d256 = cr.compute_ds_digest("bank.example", dk, 2)
        d384 = cr.compute_ds_digest("bank.example", dk, 4)
        self.assertEqual(len(d256), 64)
        self.assertEqual(len(d384), 96)

        ds256 = cr.parse_ds_rdata(f"{dk['keyTag']} 13 2 {d256}")
        self.assertTrue(cr.match_ds_to_dnskeys("bank.example", ds256, [dk])["matched"])
        # Wrong domain must fail digest match
        self.assertFalse(cr.match_ds_to_dnskeys("other.example", ds256, [dk])["matched"])

        # Flip 1 nibble of digest -> fail
        tampered = ("0" if d256[0] != "0" else "1") + d256[1:]
        ds_bad = cr.parse_ds_rdata(f"{dk['keyTag']} 13 2 {tampered}")
        self.assertFalse(cr.match_ds_to_dnskeys("bank.example", ds_bad, [dk])["matched"])

    def test_rfc4034_appendix_b1_rsamd5_key_tag(self) -> None:
        wire = bytes([0x01, 0x01, 0x03, 0x01, 0xAA, 0x12, 0x34, 0x56])
        self.assertEqual(cr.compute_key_tag(wire, 1), 0x1234)

    def test_revoked_nonzone_and_proto2_rejected(self) -> None:
        pub_b64 = base64.b64encode(bytes(range(64))).decode("ascii")
        # Revoked bit (257 | 128 = 385)
        dk_rev = cr.parse_dnskey_rdata(f"385 3 13 {pub_b64}")
        self.assertTrue(dk_rev["isRevoked"])
        d256 = cr.compute_ds_digest("rev.example", dk_rev, 2)
        ds = cr.parse_ds_rdata(f"{dk_rev['keyTag']} 13 2 {d256}")
        self.assertFalse(cr.match_ds_to_dnskeys("rev.example", ds, [dk_rev])["matched"])

        # Non-ZONE key (flags=0)
        dk_nz = cr.parse_dnskey_rdata(f"0 3 13 {pub_b64}")
        self.assertFalse(dk_nz["isZoneKey"])
        self.assertEqual(dk_nz["role"], "OTHER")
        self.assertFalse(cr.match_ds_to_dnskeys("nz.example", ds, [dk_nz])["matched"])

        # Protocol != 3 rejected
        with self.assertRaises(ValueError):
            cr.parse_dnskey_rdata(f"257 2 13 {pub_b64}")

        # Bad base64 rejected
        with self.assertRaises(ValueError):
            cr.parse_dnskey_rdata("257 3 13 !!!notbase64!!!")

    def test_ds_gost_and_bad_lengths_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            cr.parse_ds_rdata("12345 13 2 DEADBEEF")  # too short for SHA-256
        gost = cr.parse_ds_rdata("12345 12 3 " + "AB" * 32)
        self.assertEqual(gost["digestStatus"], "deprecated")
        self.assertFalse(cr.match_ds_to_dnskeys("g.example", gost, [])["matched"])

    def test_rrsig_expiry_and_future_inception(self) -> None:
        now_ms = int(datetime.datetime(2026, 12, 30, 12, 0, tzinfo=datetime.timezone.utc).timestamp() * 1000)
        exp = cr.parse_rrsig_rdata("SOA 13 2 3600 20261229120000 20261220120000 12345 bank.example. AAAA==", now_ms)
        self.assertTrue(exp["isExpired"])
        self.assertFalse(exp["isNotYetValid"])

        fut = cr.parse_rrsig_rdata("SOA 13 2 3600 20270110120000 20270102120000 12345 bank.example. AAAA==", now_ms)
        self.assertTrue(fut["isNotYetValid"])
        self.assertFalse(fut["isExpired"])

        inv = cr.parse_rrsig_rdata("SOA 13 2 3600 20261220120000 20261229120000 12345 bank.example. AAAA==", now_ms)
        self.assertTrue(inv["invalidWindow"])

    def test_nsec3param_optout_and_rfc9276(self) -> None:
        p0 = cr.parse_nsec3param_rdata("1 0 0 -")
        self.assertFalse(p0["optOut"])
        self.assertFalse(p0["rfc9276HighIterations"])
        p1 = cr.parse_nsec3param_rdata("1 1 12 AABBCC")
        self.assertTrue(p1["optOut"])
        self.assertTrue(p1["rfc9276HighIterations"])
        self.assertEqual(p1["salt"], "AABBCC")
        with self.assertRaises(ValueError):
            cr.parse_nsec3param_rdata("1 0 0 ABC")  # odd-length hex salt

    def test_owner_filter_blocks_cname_contamination(self) -> None:
        answers = [
            {"name": "target.other.example.", "type": 48, "data": "257 3 13 AAAA"},
            {"name": "bank.example.", "type": 48, "data": "257 3 13 BBBB"},
        ]
        self.assertEqual(cr.filter_owner_rrs(answers, "bank.example", 48), ["257 3 13 BBBB"])

    def test_extended_vectors_v23_to_v30(self) -> None:
        root = HERE.parent.parent
        vec_path = root / "conformance" / "vectors-extended-v1.1.json"
        schema = json.loads((root / "schema" / "dg-dts-assessment.schema.json").read_text(encoding="utf-8"))
        suite = json.loads(vec_path.read_text(encoding="utf-8"))
        now_ms = ver.parse_iso_ms(suite["now_iso"])
        assert now_ms is not None
        self.assertEqual(len(suite["vectors"]), 8)
        for v in suite["vectors"]:
            out = ver.evaluate_dns_trust_score(v["input"], now_ms=now_ms)
            errs = ver.validate_json_schema(schema, schema, out)
            self.assertEqual(errs, [], f"{v['id']} schema errors: {errs}")
            exp = v["expect"]
            self.assertEqual(out["classification"], exp["classification"], v["id"])
            self.assertEqual(out["assuranceLevel"]["code"], exp["assuranceLevelCode"], v["id"])
            self.assertEqual(out["assuranceLevel"]["level"], exp["assuranceLevel"], v["id"])
            self.assertIs(out["isRegulatoryCertification"], False, v["id"])
            if "overallMax" in exp:
                self.assertLessEqual(out["scores"]["overallAssurance"], exp["overallMax"], v["id"])
            if "recursiveValidationState" in exp:
                self.assertEqual(out["recursiveValidation"]["state"], exp["recursiveValidationState"], v["id"])

        # Explicit extra assertion checks for V25/V26/V27 fine-grained fields
        by_id = {v["id"]: ver.evaluate_dns_trust_score(v["input"], now_ms=now_ms) for v in suite["vectors"]}
        self.assertEqual(by_id["V24_RRSIG_EXPIRING_IMMINENT_BLOCKS_L4"]["dimensions"]["technical"]["signatureLifecycle"], 20)
        self.assertEqual(by_id["V25_RRSIG_EXPIRING_SOON_BLOCKS_L4"]["dimensions"]["technical"]["signatureLifecycle"], 60)
        self.assertEqual(by_id["V26_STALE_EXTRA_DS_PENALIZED"]["dimensions"]["technical"]["chainOfTrust"], 80)
        self.assertLessEqual(by_id["V27_UNKNOWN_DS_DIGEST99_FAIL_CLOSED"]["dimensions"]["technical"]["algorithmHygiene"], 40)


if __name__ == "__main__":
    unittest.main()
