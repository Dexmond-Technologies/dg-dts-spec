#!/usr/bin/env python3
"""Unit & adversarial negative tests for dnssec_crypto_ref.py and extended vectors V23-V30."""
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
    def test_owner_wire_canonical_and_root_and_rejections(self) -> None:
        self.assertEqual(cr.encode_owner_name_wire("EXAMPLE.COM."), b"\x07example\x03com\x00")
        self.assertEqual(cr.encode_owner_name_wire("."), b"\x00")
        self.assertEqual(cr.normalize_domain("."), ".")
        with self.assertRaises(ValueError):
            cr.encode_owner_name_wire("bad..example")
        with self.assertRaises(ValueError):
            cr.encode_owner_name_wire("a" * 64 + ".example")
        with self.assertRaises(ValueError):
            cr.normalize_domain("bank.example..")
        with self.assertRaises(ValueError):
            cr.normalize_domain("bank.example\n")
        with self.assertRaises(ValueError):
            cr.normalize_domain("bank.example\x00")

    def test_rfc4034_key_tag_and_ds_sha256_sha384(self) -> None:
        pub_b64 = base64.b64encode(bytes(range(64))).decode("ascii")
        dk = cr.parse_dnskey_rdata(f"257 3 13 {pub_b64}")
        self.assertTrue(dk["isZoneKey"])
        self.assertTrue(dk["isSep"])
        self.assertFalse(dk["isRevoked"])
        self.assertEqual(dk["role"], "KSK")

        # Root zone DS computation succeeds
        d_root = cr.compute_ds_digest(".", dk, 2)
        self.assertEqual(len(d_root), 64)

        d256 = cr.compute_ds_digest("bank.example", dk, 2)
        d384 = cr.compute_ds_digest("bank.example", dk, 4)
        self.assertEqual(len(d256), 64)
        self.assertEqual(len(d384), 96)

        ds256 = cr.parse_ds_rdata(f"{dk['keyTag']} 13 2 {d256}")
        self.assertTrue(cr.match_ds_to_dnskeys("bank.example", ds256, [dk])["matched"])
        # Direct lowercase digest dict also matches (LOW-2)
        ds_lower = dict(ds256, digest=d256.lower())
        self.assertTrue(cr.match_ds_to_dnskeys("bank.example", ds_lower, [dk])["matched"])
        # Missing rdataWire does not raise KeyError; bool keyTag/alg rejected (F08)
        self.assertFalse(cr.match_ds_to_dnskeys("bank.example", ds256, [{"isZoneKey": True, "protocol": 3}])["matched"])
        self.assertFalse(cr.match_ds_to_dnskeys("bank.example", dict(ds256, keyTag=1, algorithm=1), [dict(dk, keyTag=True, algorithm=True)])["matched"])
        # Wrong domain fails
        self.assertFalse(cr.match_ds_to_dnskeys("other.example", ds256, [dk])["matched"])
        # Flip 1 nibble -> fail
        tampered = ("0" if d256[0] != "0" else "1") + d256[1:]
        ds_bad = cr.parse_ds_rdata(f"{dk['keyTag']} 13 2 {tampered}")
        self.assertFalse(cr.match_ds_to_dnskeys("bank.example", ds_bad, [dk])["matched"])

    def test_rfc6840_alg1_key_tag_and_truncation_rejected(self) -> None:
        # >= 9 bytes per RFC 3110
        wire = bytes([0x01, 0x01, 0x03, 0x01, 0x01, 0x03, 0xAA, 0x12, 0x34, 0x56])
        self.assertEqual(cr.compute_key_tag(wire, 1), 0x1234)
        with self.assertRaises(ValueError):
            cr.compute_key_tag(bytes([0x01, 0x01, 0x03]))
        with self.assertRaises(ValueError):
            cr.compute_key_tag(bytes([0x01, 0x01, 0x03, 0x01, 0xAA, 0x12, 0x34, 0x56]), 1)

    def test_algorithm_grades_match_verifier(self) -> None:
        for alg in (1, 3, 6, 7, 12):
            self.assertEqual(cr.get_algorithm_info(alg)["grade"], "critical", f"alg={alg}")
        self.assertEqual(cr.get_algorithm_info(5)["status"], "deprecated")
        self.assertEqual(cr.get_algorithm_info(13)["grade"], "ok")

    def test_revoked_nonzone_proto_base64_keylen_and_unicode_rejected(self) -> None:
        pub_b64 = base64.b64encode(bytes(range(64))).decode("ascii")
        dk_rev = cr.parse_dnskey_rdata(f"385 3 13 {pub_b64}")
        self.assertTrue(dk_rev["isRevoked"])
        d256 = cr.compute_ds_digest("rev.example", dk_rev, 2)
        ds = cr.parse_ds_rdata(f"{dk_rev['keyTag']} 13 2 {d256}")
        self.assertFalse(cr.match_ds_to_dnskeys("rev.example", ds, [dk_rev])["matched"])

        dk_nz = cr.parse_dnskey_rdata(f"0 3 13 {pub_b64}")
        self.assertFalse(dk_nz["isZoneKey"])
        self.assertEqual(dk_nz["role"], "OTHER")
        self.assertFalse(cr.match_ds_to_dnskeys("nz.example", ds, [dk_nz])["matched"])

        # Fixed lengths for algs 13-16
        self.assertEqual(cr.parse_dnskey_rdata("257 3 15 " + base64.b64encode(bytes(32)).decode("ascii"))["publicKeyBytes"], 32)
        with self.assertRaises(ValueError):
            cr.parse_dnskey_rdata("257 3 13 AAAA")  # 3B != 64B
        with self.assertRaises(ValueError):
            cr.parse_dnskey_rdata("257 3 13 AB==")  # non-canonical trailing pad bit
        with self.assertRaises(ValueError):
            cr.parse_dnskey_rdata(f"257 2 13 {pub_b64}")  # proto != 3
        with self.assertRaises(ValueError):
            cr.parse_dnskey_rdata("257 3 13 !!!notbase64!!!")
        with self.assertRaises(ValueError):
            cr.parse_dnskey_rdata(f"٢٥٧ ٣ ١٣ {pub_b64}")  # Arabic-Indic digits (MED-2)
        self.assertIsNone(cr._LABEL_RE.fullmatch("bank\n"))
        self.assertIsNone(cr._HEX_RE.fullmatch("AA\n"))
        self.assertIsNone(cr._B64_RE.fullmatch("AAAA\n"))

    def test_ds_gost_bad_lengths_and_unicode_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            cr.parse_ds_rdata("12345 13 2 DEADBEEF")
        with self.assertRaises(ValueError):
            cr.parse_ds_rdata("12345 13 99 ABC")  # odd-length unknown digest (LOW-2)
        with self.assertRaises(ValueError):
            cr.parse_ds_rdata("١٢٣٤٥ ١٣ ٢ " + "AA" * 32)  # Arabic-Indic digits
        gost = cr.parse_ds_rdata("12345 12 3 " + "AB" * 32)
        self.assertEqual(gost["digestStatus"], "deprecated")
        self.assertFalse(cr.match_ds_to_dnskeys("g.example", gost, [])["matched"])

    def test_rrsig_fields_expiry_root_and_rejections(self) -> None:
        # Valid 64-byte ECDSA P-256 signature (RFC 6605 §4)
        sig64 = base64.b64encode(bytes(range(64))).decode("ascii")
        now_ms = int(datetime.datetime(2026, 12, 30, 12, 0, tzinfo=datetime.timezone.utc).timestamp() * 1000)
        exp = cr.parse_rrsig_rdata(f"SOA 13 2 3600 20261229120000 20261220120000 12345 bank.example. {sig64}", now_ms)
        self.assertTrue(exp["isExpired"])
        self.assertFalse(exp["isNotYetValid"])
        # Root signer '.' supported (MED-3); alg 8 variable RSA sig
        root_sig = cr.parse_rrsig_rdata("DNSKEY 8 0 172800 20270110120000 20261220120000 20326 . AAAA", now_ms)
        self.assertEqual(root_sig["signerName"], ".")
        # labels=127 valid per RFC 1035/4034 (F08)
        lbl127 = cr.parse_rrsig_rdata(f"SOA 13 127 3600 20270110120000 20261220120000 12345 bank.example. {sig64}", now_ms)
        self.assertEqual(lbl127["labels"], 127)
        fut = cr.parse_rrsig_rdata(f"SOA 13 2 3600 20270110120000 20270102120000 12345 bank.example. {sig64}", now_ms)
        self.assertTrue(fut["isNotYetValid"])
        inv = cr.parse_rrsig_rdata(f"SOA 13 2 3600 20261220120000 20261229120000 12345 bank.example. {sig64}", now_ms)
        self.assertTrue(inv["invalidWindow"])
        eq_inv = cr.parse_rrsig_rdata(f"SOA 13 2 3600 20261229120000 20261229120000 12345 bank.example. {sig64}", now_ms)
        self.assertTrue(eq_inv["invalidWindow"])

        # MED-1 & F08 negative checks
        for bad in (
            f"SOA -1 2 3600 20270101000000 20260101000000 12345 bank.example. {sig64}",
            f"SOA 13 not_int 3600 20270101000000 20260101000000 12345 bank.example. {sig64}",
            f"SOA 13 128 3600 20270101000000 20260101000000 12345 bank.example. {sig64}",
            f"TYPE99999 13 2 3600 20270101000000 20260101000000 12345 bank.example. {sig64}",
            f"SOA 13 2 3600 20270101000000 20260101000000 999999 bank.example. {sig64}",
            "SOA 13 2 3600 20270101000000 20260101000000 12345 bank.example. not!base64",
            "SOA 13 2 3600 20270101000000 20260101000000 12345 bank.example. AAAA",  # 3B != 64B for alg 13
            f"SOA 13 2 3600 99999999999 20260101000000 12345 bank.example. {sig64}",
            f"SOA 13 2 3600 ٢٠٢٦١٢٣٠١٢٠٠٠٠ 20260101000000 12345 bank.example. {sig64}",
            f"SOA 13 2 3600 ١٧٦٧٢٢٥٦٠٠ 20260101000000 12345 bank.example. {sig64}",
            "SOA 13 2 3600 20270101000000 20260101000000 12345 bank.example. AB==",
            "SOA 13 2 3600 20270101000000 20260101000000 12345 bank.example. AAAA==",
        ):
            with self.assertRaises(ValueError, msg=bad):
                cr.parse_rrsig_rdata(bad, now_ms)
        with self.assertRaises(ValueError):
            cr.parse_rrsig_rdata(f"SOA 13 2 3600 20270101000000 20260101000000 12345 bank.example. {sig64}", True)  # bool now_ms

    def test_nsec3param_rfc5155_and_nsec3_flags(self) -> None:
        # RFC 5155 §4.1.2: Flags MUST be 0 on NSEC3PARAM; non-zero -> mustIgnore=True (no optOut field!)
        p0 = cr.parse_nsec3param_rdata("1 0 0 -")
        self.assertFalse(p0["mustIgnore"])
        self.assertFalse(p0["rfc9276HighIterations"])
        self.assertFalse(p0["rfc9276HasSalt"])
        self.assertNotIn("optOut", p0)

        p1 = cr.parse_nsec3param_rdata("1 1 12 AABBCC")
        self.assertTrue(p1["mustIgnore"])
        self.assertTrue(p1["rfc9276HighIterations"])
        self.assertTrue(p1["rfc9276HasSalt"])
        self.assertEqual(p1["salt"], "AABBCC")
        self.assertNotIn("optOut", p1)

        # NSEC3 (RR type 50, §3.1.2) owns Opt-Out
        self.assertTrue(cr.parse_nsec3_flags(1)["optOut"])
        self.assertFalse(cr.parse_nsec3_flags(1)["reservedFlagsSet"])
        self.assertTrue(cr.parse_nsec3_flags(2)["reservedFlagsSet"])
        with self.assertRaises(ValueError):
            cr.parse_nsec3_flags(256)

        for bad in (
            "1 0 0 ABC",             # odd-length hex salt
            "999 0 0 -",             # hashAlg > 255
            "1 256 0 -",             # flags > 255
            "1 0 65536 -",           # iterations > 65535
            "1 0 0 " + "AA" * 256,   # salt > 255 bytes
            "١ ٠ ٠ -",               # Arabic-Indic digits
        ):
            with self.assertRaises(ValueError, msg=bad):
                cr.parse_nsec3param_rdata(bad)

    def test_owner_filter_strict_types_and_dots(self) -> None:
        answers = [
            {"name": "target.other.example.", "type": 48, "data": "257 3 13 AAAA"},
            {"name": "bank.example.", "type": True, "data": "bool-type-spoof"},  # True == 1 must NOT match
            {"name": "bank.example...", "type": 48, "data": "multi-dot-spoof"},
            {"name": 12345, "type": 48, "data": "non-string-name"},
            {"name": "bank.example.", "type": 48, "data": "257 3 13 BBBB"},
        ]
        self.assertEqual(cr.filter_owner_rrs(answers, "bank.example", 48), ["257 3 13 BBBB"])
        self.assertEqual(cr.filter_owner_rrs(answers, "bank.example", 1), [])
        with self.assertRaises(ValueError):
            cr.filter_owner_rrs(answers, "bank.example", True)  # type: ignore[arg-type]

    def test_extended_vectors_v23_to_v30_via_check_expectations(self) -> None:
        root = HERE.parent.parent
        vec_path = root / "conformance" / "vectors-extended-v1.1.json"
        schema = json.loads((root / "schema" / "dg-dts-assessment.schema.json").read_text(encoding="utf-8"))
        suite = json.loads(vec_path.read_text(encoding="utf-8"))
        now_ms = ver.parse_iso_ms(suite["now_iso"])
        assert now_ms is not None
        self.assertEqual(len(suite["vectors"]), 8)
        by_id = {}
        for v in suite["vectors"]:
            out = ver.evaluate_dns_trust_score(v["input"], now_ms=now_ms)
            errs = ver.check_expectations(out, v["expect"], schema)
            self.assertEqual(errs, [], f"{v['id']} failed: {errs}")
            by_id[v["id"]] = out

        # Extra assertions beyond vector expect schema keys
        v30 = by_id["V30_NEGATIVE_RESOLVER_COUNT_FAIL_CLOSED"]["recursiveValidation"]
        self.assertEqual(v30["validatedResolvers"], 0)
        self.assertEqual(v30["totalResolversChecked"], 0)
        self.assertEqual(by_id["V26_STALE_EXTRA_DS_PENALIZED"]["dimensions"]["technical"]["keyManagement"], 65)
        self.assertEqual(by_id["V26_STALE_EXTRA_DS_PENALIZED"]["dimensions"]["technical"]["delegationConsistency"], 75)

    def test_verifier_f05_subdomain_bool_and_missing_iszonekey(self) -> None:
        now_ms = ver.parse_iso_ms("2026-12-30T12:00:00Z")
        sub = ver.evaluate_dns_trust_score({
            "checkReport": {
                "domain": "www.bank.example", "status": "PROTECTED",
                "nameservers": ["ns1.bank.example", "ns2.bank.example"],
                "findings": [{"code": "NOT_ZONE_APEX", "severity": "INFO"}],
                "dnssec": {"dsCount": 0, "matchedDsCount": 0, "dnskeyCount": 0, "validatedByResolvers": 2, "totalResolversChecked": 2},
            }
        }, now_ms=now_ms)
        self.assertNotEqual(sub["classification"], "UNSIGNED")
        self.assertEqual(sub["classification"], "INDETERMINATE")

        bool_cnt = ver.evaluate_dns_trust_score({
            "checkReport": {
                "domain": "bool.example", "status": "PROTECTED",
                "nameservers": ["ns1.bool.example", "ns2.bool.example"],
                "findings": [],
                "dnssec": {"dsCount": 1, "matchedDsCount": 1, "dnskeyCount": 1, "validatedByResolvers": True, "totalResolversChecked": 2},
            }
        }, now_ms=now_ms)
        self.assertEqual(bool_cnt["classification"], "INDETERMINATE")
        self.assertLessEqual(bool_cnt["scores"]["overallAssurance"], 20)


if __name__ == "__main__":
    unittest.main()
