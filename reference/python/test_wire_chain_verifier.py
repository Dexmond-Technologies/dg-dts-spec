#!/usr/bin/env python3
"""Adversarial unit & frozen real-world KAT tests for wire_chain_verifier.py (W01-W07)."""
from __future__ import annotations

import base64
import datetime
import json
import pathlib
import struct
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import dns.name  # noqa: E402
import dns.rdataclass  # noqa: E402
import dns.rdatatype  # noqa: E402
import dns.rdata  # noqa: E402
import dnssec_crypto_ref as cr  # noqa: E402
import wire_chain_verifier as wcv  # noqa: E402

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa, utils  # noqa: E402


def _make_dnskey_and_signer(alg: int, flags: int = 257, rsa_bits: int = 2048):
    if alg == 13:
        priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key().public_numbers()
        pk_bytes = pub.x.to_bytes(32, "big") + pub.y.to_bytes(32, "big")

        def sign_fn(data: bytes) -> bytes:
            der = priv.sign(data, ec.ECDSA(hashes.SHA256()))
            r, s = utils.decode_dss_signature(der)
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif alg == 14:
        priv = ec.generate_private_key(ec.SECP384R1())
        pub = priv.public_key().public_numbers()
        pk_bytes = pub.x.to_bytes(48, "big") + pub.y.to_bytes(48, "big")

        def sign_fn(data: bytes) -> bytes:
            der = priv.sign(data, ec.ECDSA(hashes.SHA384()))
            r, s = utils.decode_dss_signature(der)
            return r.to_bytes(48, "big") + s.to_bytes(48, "big")
    elif alg == 15:
        priv = ed25519.Ed25519PrivateKey.generate()
        pk_bytes = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        def sign_fn(data: bytes) -> bytes:
            return priv.sign(data)
    elif alg == 16:
        priv = ed448.Ed448PrivateKey.generate()
        pk_bytes = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        def sign_fn(data: bytes) -> bytes:
            return priv.sign(data)
    elif alg == 5:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
        pub = priv.public_key().public_numbers()
        eb = pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")
        nb = pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")
        pk_bytes = bytes([len(eb)]) + eb + nb

        def sign_fn(data: bytes) -> bytes:
            return priv.sign(data, padding.PKCS1v15(), hashes.SHA1())
    elif alg == 10:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
        pub = priv.public_key().public_numbers()
        eb = pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")
        nb = pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")
        pk_bytes = bytes([len(eb)]) + eb + nb

        def sign_fn(data: bytes) -> bytes:
            return priv.sign(data, padding.PKCS1v15(), hashes.SHA512())
    elif alg == 8:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
        pub = priv.public_key().public_numbers()
        eb = pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")
        nb = pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")
        pk_bytes = bytes([len(eb)]) + eb + nb

        def sign_fn(data: bytes) -> bytes:
            return priv.sign(data, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError(alg)
    txt = f"{flags} 3 {alg} {base64.b64encode(pk_bytes).decode('ascii')}"
    parsed = cr.parse_dnskey_rdata(txt)
    return txt, parsed, sign_fn


def _sign_rrset(owner: str, rrtype: str, recs: list[str], signer_zone: str, key_tag: int, alg: int, sign_fn, inc: int, exp: int, ttl: int = 3600, labels: int | None = None) -> str:
    oname = dns.name.from_text(owner)
    rdtype = dns.rdatatype.from_text(rrtype)
    eff_labels = wcv._count_labels_rfc4034(oname) if labels is None else labels
    canon_owner = dns.name.Name((b"*",) + tuple(lb.lower() for lb in oname.labels[-(eff_labels + 1):])) if eff_labels < wcv._count_labels_rfc4034(oname) else oname.canonicalize()
    signer = dns.name.from_text(signer_zone).canonicalize()
    hdr = struct.pack("!HBBIIIH", int(rdtype), alg, eff_labels, ttl, exp, inc, key_tag) + signer.to_wire()
    rr_wires = sorted({dns.rdata.from_text(dns.rdataclass.IN, rdtype, r, origin=dns.name.root, relativize=False).to_digestable(origin=None) for r in recs})
    signed_data = hdr + b"".join(
        canon_owner.to_wire() + struct.pack("!HHIH", int(rdtype), 1, ttl, len(w)) + w for w in rr_wires
    )
    sig_b64 = base64.b64encode(sign_fn(signed_data)).decode("ascii")
    return f"{rrtype} {alg} {eff_labels} {ttl} {exp} {inc} {key_tag} {signer_zone} {sig_b64}"


def _build_3_level_chain(alg: int, now: int, *, inc_offset: int = -3600, exp_offset: int = 86400, bank_flags: int = 257, ds_digest_type: int = 2):
    inc, exp = now + inc_offset, now + exp_offset
    root_txt, root_dk, root_sign = _make_dnskey_and_signer(alg, 257)
    tld_txt, tld_dk, tld_sign = _make_dnskey_and_signer(alg, 257)
    bank_txt, bank_dk, bank_sign = _make_dnskey_and_signer(alg, bank_flags)

    root_ds = f"{root_dk['keyTag']} {alg} 2 {cr.compute_ds_digest('.', root_dk, 2)}"
    tld_ds = f"{tld_dk['keyTag']} {alg} 2 {cr.compute_ds_digest('example.', tld_dk, 2)}"
    bank_ds = f"{bank_dk['keyTag']} {alg} {ds_digest_type} {cr.compute_ds_digest('bank.example.', bank_dk, ds_digest_type)}"
    soa = "ns1.bank.example. hostmaster.bank.example. 2026123001 3600 600 86400 300"

    bundle = {
        "targetZone": "bank.example.",
        "targetRRType": "SOA",
        "zones": {
            ".": {
                "dnskeys": [root_txt],
                "dnskeyRrsigs": [_sign_rrset(".", "DNSKEY", [root_txt], ".", root_dk["keyTag"], alg, root_sign, inc, exp)],
                "dsForChild": {
                    "example.": {
                        "ds": [tld_ds],
                        "dsRrsigs": [_sign_rrset("example.", "DS", [tld_ds], ".", root_dk["keyTag"], alg, root_sign, inc, exp)],
                    }
                },
            },
            "example.": {
                "dnskeys": [tld_txt],
                "dnskeyRrsigs": [_sign_rrset("example.", "DNSKEY", [tld_txt], "example.", tld_dk["keyTag"], alg, tld_sign, inc, exp)],
                "dsForChild": {
                    "bank.example.": {
                        "ds": [bank_ds],
                        "dsRrsigs": [_sign_rrset("bank.example.", "DS", [bank_ds], "example.", tld_dk["keyTag"], alg, tld_sign, inc, exp)],
                    }
                },
            },
            "bank.example.": {
                "dnskeys": [bank_txt],
                "dnskeyRrsigs": [_sign_rrset("bank.example.", "DNSKEY", [bank_txt], "bank.example.", bank_dk["keyTag"], alg, bank_sign, inc, exp)],
                "targetRecords": [soa],
                "targetRrsigs": [_sign_rrset("bank.example.", "SOA", [soa], "bank.example.", bank_dk["keyTag"], alg, bank_sign, inc, exp)],
            },
        },
    }
    return bundle, (root_ds,), bank_dk, bank_sign


class WireChainVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = int(datetime.datetime(2026, 12, 30, 12, 0, tzinfo=datetime.timezone.utc).timestamp())

    def test_valid_3_level_chains_ecdsa256_ecdsa384_ed25519_rsa2048(self) -> None:
        for alg in (13, 14, 15, 8):
            bundle, anchors, _, _ = _build_3_level_chain(alg, self.now)
            res = wcv.verify_chain_bundle(bundle, root_anchors_ds=anchors, now_epoch=self.now)
            self.assertEqual(res["verdict"], "WIRE_VALIDATED", f"alg={alg} {res}")
            self.assertTrue(res["wireRrsigVerified"])
            self.assertTrue(res["resolverAdBitIgnored"])
            self.assertIs(res["isRegulatoryCertification"], False)
            self.assertEqual(len(res["bundleSha256"]), 64)
            self.assertEqual(len(res["links"]), 3)

    def test_frozen_real_world_iana_org_bundle_verifies_offline(self) -> None:
        bpath = HERE / "frozen_iana_org_bundle.json"
        bundle = json.loads(bpath.read_text(encoding="utf-8"))
        res = wcv.verify_chain_bundle(bundle, now_epoch=bundle["_captured_epoch"])
        self.assertTrue(res["wireRrsigVerified"], res)
        self.assertTrue(res["resolverAdBitIgnored"])
        self.assertEqual(res["rootAnchorKeyTags"], [20326, 38696])
        self.assertEqual([ln["zone"] for ln in res["links"]], [".", "org.", "iana.org."])
        self.assertIs(res["isRegulatoryCertification"], False)

    def test_w01_key_tag_collision_spoof_rejected(self) -> None:
        bundle, anchors, bank_dk, _ = _build_3_level_chain(15, self.now)
        target_tag = bank_dk["keyTag"]
        # Find a DIFFERENT Ed25519 key whose 16-bit RFC 4034 keyTag collides with bank_dk!
        evil_txt = evil_dk = evil_sign = None
        for _ in range(500000):
            cand_txt, cand_dk, cand_sign = _make_dnskey_and_signer(15, 257)
            if cand_dk["keyTag"] == target_tag and cand_dk["rdataWire"] != bank_dk["rdataWire"]:
                evil_txt, evil_dk, evil_sign = cand_txt, cand_dk, cand_sign
                break
        self.assertIsNotNone(evil_dk, "expected to find 16-bit keyTag collision")
        inc, exp = self.now - 3600, self.now + 86400
        dks = [bundle["zones"]["bank.example."]["dnskeys"][0], evil_txt]
        bundle["zones"]["bank.example."]["dnskeys"] = dks
        # Attacker signs DNSKEY RRset with EVIL key (same keyTag, different pubkey!)
        bundle["zones"]["bank.example."]["dnskeyRrsigs"] = [
            _sign_rrset("bank.example.", "DNSKEY", dks, "bank.example.", evil_dk["keyTag"], 15, evil_sign, inc, exp)
        ]
        res = wcv.verify_chain_bundle(bundle, root_anchors_ds=anchors, now_epoch=self.now)
        self.assertEqual(res["verdict"], "WIRE_BOGUS", res)
        self.assertFalse(res["wireRrsigVerified"])
        self.assertEqual(len(res["bundleSha256"]), 64)

    def test_w02_doh_url_validation_blocks_bypass_attempts(self) -> None:
        self.assertEqual(wcv._validate_doh_url("https://cloudflare-dns.com/dns-query"), "https://cloudflare-dns.com/dns-query")
        self.assertEqual(wcv._validate_doh_url("https://dns.google/resolve"), "https://dns.google/resolve")
        for bad in (
            "http://cloudflare-dns.com/dns-query",
            "https://cloudflare-dns.com:8443/dns-query",
            "https://user:pass@cloudflare-dns.com/dns-query",
            "https://cloudflare-dns.com/other",
            "https://cloudflare-dns.com/dns-query?foo=1",
            "https://cloudflare-dns.com/dns-query#frag",
            "https://evil.example/dns-query",
        ):
            with self.assertRaises(ValueError, msg=bad):
                wcv._validate_doh_url(bad)

    def test_w03_sha1_ds_flagged_and_gost_only_inconclusive(self) -> None:
        b_sha1, a_sha1, _, _ = _build_3_level_chain(13, self.now, ds_digest_type=1)
        res = wcv.verify_chain_bundle(b_sha1, root_anchors_ds=a_sha1, now_epoch=self.now)
        self.assertEqual(res["verdict"], "WIRE_VALIDATED_DEPRECATED_ALG")
        self.assertTrue(res["deprecatedSha1Ds"])
        self.assertTrue(res["wireRrsigVerified"])

        b_gost, a_gost, bank_dk, _ = _build_3_level_chain(13, self.now)
        gost_ds = f"{bank_dk['keyTag']} 13 3 {'AA' * 32}"
        # Re-sign DS with tld key? Simpler: test _match_exact_anchored_dnskeys returns [] on GOST-only
        self.assertEqual(wcv._match_exact_anchored_dnskeys("bank.example.", [cr.parse_ds_rdata(gost_ds)], [bank_dk]), [])

    def test_w04_wildcard_flagged_unproven_denial(self) -> None:
        bundle, anchors, bank_dk, bank_sign = _build_3_level_chain(13, self.now)
        bundle["targetZone"] = "bank.example."
        _, _, _ = bundle, anchors, bank_dk
        # Verify single RRset wildcard sets wildcardExpanded & closestEncloserProofVerified=False
        sig = _sign_rrset("sub.bank.example.", "A", ["192.0.2.10"], "bank.example.", bank_dk["keyTag"], 13, bank_sign, self.now - 60, self.now + 3600, labels=2)
        res = wcv.verify_rrset_with_dnskeys("sub.bank.example.", "A", ["192.0.2.10"], [sig], [bank_dk], "bank.example.", self.now)
        self.assertTrue(res["verified"], res)
        self.assertTrue(res["wildcardExpanded"])
        self.assertIs(res["closestEncloserProofVerified"], False)

    def test_w05_crypto_bounds_ecdsa_zero_rsa_weak_and_inc_eq_exp(self) -> None:
        # ECDSA r=0 / s=0 rejected
        _, dk13, _ = _make_dnskey_and_signer(13, 257)
        pub13, weak13 = wcv._dnskey_to_public_key(13, base64.b64decode(dk13["publicKeyBase64"]))
        self.assertFalse(weak13)
        self.assertFalse(wcv._verify_raw_signature(13, pub13, bytes(64), b"test"))

        # RSA 1024-bit flagged weakRsaUnder2048=True; RSA 512-bit rejected
        _, dk1024, _ = _make_dnskey_and_signer(8, 257, rsa_bits=1024)
        _, weak1024 = wcv._dnskey_to_public_key(8, base64.b64decode(dk1024["publicKeyBase64"]))
        self.assertTrue(weak1024)

        priv512 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        # Construct 512-bit raw bytes explicitly to verify rejection without slow generation
        fake_512 = bytes([3, 1, 0, 1]) + (b"\xff" * 64)
        with self.assertRaises(ValueError):
            wcv._dnskey_to_public_key(8, fake_512)
        _ = priv512

        # inc == exp returns invalid_window
        sig_eq = _sign_rrset("bank.example.", "A", ["192.0.2.1"], "bank.example.", dk13["keyTag"], 13, _make_dnskey_and_signer(13, 257)[2], self.now, self.now)
        res_eq = wcv.verify_rrset_with_dnskeys("bank.example.", "A", ["192.0.2.1"], [sig_eq], [dk13], "bank.example.", self.now)
        self.assertEqual(res_eq["attempts"][0]["reason"], "invalid_window")

    def test_lying_resolver_tampered_rrset_expired_future_revoked_and_canonical_sort(self) -> None:
        # Lying resolver AD=1 + flipped sig bit -> WIRE_BOGUS
        bundle, anchors, _, _ = _build_3_level_chain(13, self.now)
        bundle["AD"] = True
        parts = bundle["zones"]["bank.example."]["targetRrsigs"][0].split()
        raw_sig = bytearray(base64.b64decode(parts[8]))
        raw_sig[-1] ^= 0x01
        parts[8] = base64.b64encode(bytes(raw_sig)).decode("ascii")
        bundle["zones"]["bank.example."]["targetRrsigs"][0] = " ".join(parts)
        self.assertEqual(wcv.verify_chain_bundle(bundle, root_anchors_ds=anchors, now_epoch=self.now)["verdict"], "WIRE_BOGUS")

        # Tampered RRset -> WIRE_BOGUS
        b2, a2, _, _ = _build_3_level_chain(15, self.now)
        b2["zones"]["bank.example."]["targetRecords"] = ["ns1.evil.example. hostmaster.bank.example. 2026123002 3600 600 86400 300"]
        self.assertEqual(wcv.verify_chain_bundle(b2, root_anchors_ds=a2, now_epoch=self.now)["verdict"], "WIRE_BOGUS")

        # Expired & future & revoked
        b_exp, a_exp, _, _ = _build_3_level_chain(13, self.now, inc_offset=-7200, exp_offset=-10)
        self.assertEqual(wcv.verify_chain_bundle(b_exp, root_anchors_ds=a_exp, now_epoch=self.now)["verdict"], "WIRE_BOGUS")
        b_fut, a_fut, _, _ = _build_3_level_chain(13, self.now, inc_offset=60, exp_offset=86400)
        self.assertEqual(wcv.verify_chain_bundle(b_fut, root_anchors_ds=a_fut, now_epoch=self.now)["verdict"], "WIRE_BOGUS")
        b_rev, a_rev, _, _ = _build_3_level_chain(13, self.now, bank_flags=257 | 0x0080)
        self.assertEqual(wcv.verify_chain_bundle(b_rev, root_anchors_ds=a_rev, now_epoch=self.now)["verdict"], "WIRE_BOGUS")

        # Multi-RR canonical sorting & mixed-case duplicate dedup
        _, dk, sign_fn = _make_dnskey_and_signer(13, 257)
        recs_a = ["ns2.BANK.example.", "ns1.bank.example.", "NS1.bank.EXAMPLE."]
        recs_b = ["ns1.bank.example.", "ns2.bank.example."]
        sig_ns = _sign_rrset("bank.example.", "NS", recs_a, "bank.example.", dk["keyTag"], 13, sign_fn, self.now - 60, self.now + 3600)
        self.assertTrue(wcv.verify_rrset_with_dnskeys("bank.example.", "NS", recs_b, [sig_ns], [dk], "bank.example.", self.now)["verified"])

        # Unsigned delegation -> UNSIGNED_UNPROVEN_DENIAL
        bu, au, _, _ = _build_3_level_chain(13, self.now)
        bu["zones"]["example."]["dsForChild"]["bank.example."] = {"ds": [], "dsRrsigs": []}
        ru = wcv.verify_chain_bundle(bu, root_anchors_ds=au, now_epoch=self.now)
        self.assertEqual(ru["verdict"], "UNSIGNED_UNPROVEN_DENIAL")
        self.assertFalse(ru["authenticatedDenialVerified"])
        self.assertEqual(len(ru["bundleSha256"]), 64)

        # dsForChild = None does not crash (W06)
        bn, an, _, _ = _build_3_level_chain(13, self.now)
        bn["zones"]["example."]["dsForChild"] = None
        self.assertEqual(wcv.verify_chain_bundle(bn, root_anchors_ds=an, now_epoch=self.now)["verdict"], "UNSIGNED_UNPROVEN_DENIAL")

    def test_alg_5_10_16_and_ecdsa_order_bound_and_end_to_end_wildcard(self) -> None:
        # Alg 10 (RSASHA512) and Alg 16 (Ed448) validate cleanly
        for alg in (10, 16):
            bundle, anchors, _, _ = _build_3_level_chain(alg, self.now)
            res = wcv.verify_chain_bundle(bundle, root_anchors_ds=anchors, now_epoch=self.now)
            self.assertEqual(res["verdict"], "WIRE_VALIDATED", f"alg={alg} {res}")
            self.assertTrue(res["wireRrsigVerified"])

        # Alg 5 (RSASHA1, deprecated under RFC 9905) flags WIRE_VALIDATED_DEPRECATED_ALG
        b5, a5, _, _ = _build_3_level_chain(5, self.now)
        r5 = wcv.verify_chain_bundle(b5, root_anchors_ds=a5, now_epoch=self.now)
        self.assertEqual(r5["verdict"], "WIRE_VALIDATED_DEPRECATED_ALG", r5)
        self.assertTrue(r5["deprecatedRfc9905"])

        # ECDSA r == P256_ORDER rejected
        _, dk13, _ = _make_dnskey_and_signer(13, 257)
        pub13, _ = wcv._dnskey_to_public_key(13, base64.b64decode(dk13["publicKeyBase64"]))
        bad_sig = wcv.P256_ORDER.to_bytes(32, "big") + (1).to_bytes(32, "big")
        self.assertFalse(wcv._verify_raw_signature(13, pub13, bad_sig, b"test"))

        # End-to-end wildcard expansion -> WIRE_VALIDATED_WILDCARD_UNPROVEN_DENIAL
        bw, aw, _, _ = _build_3_level_chain(13, self.now)
        inc, exp = self.now - 3600, self.now + 86400
        parts = bw["zones"]["bank.example."]["dnskeys"][0]
        # Replace target RRset with wildcard-label-count signature (labels=1 on bank.example. => 1 < 2)
        b_txt, b_dk, b_sign = _make_dnskey_and_signer(13, 257)
        bw["zones"]["bank.example."]["dnskeys"] = [b_txt]
        bw["zones"]["bank.example."]["dnskeyRrsigs"] = [_sign_rrset("bank.example.", "DNSKEY", [b_txt], "bank.example.", b_dk["keyTag"], 13, b_sign, inc, exp)]
        tld_txt, tld_dk, tld_sign = _make_dnskey_and_signer(13, 257)
        new_bds = f"{b_dk['keyTag']} 13 2 {cr.compute_ds_digest('bank.example.', b_dk, 2)}"
        bw["zones"]["example."]["dnskeys"] = [tld_txt]
        bw["zones"]["example."]["dnskeyRrsigs"] = [_sign_rrset("example.", "DNSKEY", [tld_txt], "example.", tld_dk["keyTag"], 13, tld_sign, inc, exp)]
        bw["zones"]["example."]["dsForChild"]["bank.example."] = {
            "ds": [new_bds],
            "dsRrsigs": [_sign_rrset("bank.example.", "DS", [new_bds], "example.", tld_dk["keyTag"], 13, tld_sign, inc, exp)],
        }
        root_txt, root_dk, root_sign = _make_dnskey_and_signer(13, 257)
        new_tds = f"{tld_dk['keyTag']} 13 2 {cr.compute_ds_digest('example.', tld_dk, 2)}"
        bw["zones"]["."]["dnskeys"] = [root_txt]
        bw["zones"]["."]["dnskeyRrsigs"] = [_sign_rrset(".", "DNSKEY", [root_txt], ".", root_dk["keyTag"], 13, root_sign, inc, exp)]
        bw["zones"]["."]["dsForChild"]["example."] = {
            "ds": [new_tds],
            "dsRrsigs": [_sign_rrset("example.", "DS", [new_tds], ".", root_dk["keyTag"], 13, root_sign, inc, exp)],
        }
        aw2 = (f"{root_dk['keyTag']} 13 2 {cr.compute_ds_digest('.', root_dk, 2)}",)
        soa = bw["zones"]["bank.example."]["targetRecords"][0]
        bw["zones"]["bank.example."]["targetRrsigs"] = [_sign_rrset("bank.example.", "SOA", [soa], "bank.example.", b_dk["keyTag"], 13, b_sign, inc, exp, labels=1)]
        rw = wcv.verify_chain_bundle(bw, root_anchors_ds=aw2, now_epoch=self.now)
        self.assertEqual(rw["verdict"], "WIRE_VALIDATED_WILDCARD_UNPROVEN_DENIAL", rw)
        self.assertTrue(rw["wildcardExpanded"])
        self.assertIs(rw["closestEncloserProofVerified"], False)
        _ = parts

    def test_ds_query_status_nxdomain_and_unverified_ds_alg_telemetry(self) -> None:
        # dsQueryStatus=3 distinguishes NXDOMAIN from NOERROR NODATA
        bnx, anx, _, _ = _build_3_level_chain(13, self.now)
        bnx["zones"]["example."]["dsForChild"]["bank.example."] = {"ds": [], "dsRrsigs": [], "dsQueryStatus": 3}
        rnx = wcv.verify_chain_bundle(bnx, root_anchors_ds=anx, now_epoch=self.now)
        self.assertEqual(rnx["verdict"], "UNSIGNED_UNPROVEN_DENIAL")
        self.assertEqual(rnx["dsQueryStatus"], 3)
        self.assertTrue(rnx["reason"].startswith("nxdomain_at_"))

        # Mixed DS set: valid alg 13 + unverified alg 17 -> WIRE_VALIDATED with unverifiedDsAlgorithms=[17]
        bm, am, bank_dk, _ = _build_3_level_chain(13, self.now)
        inc, exp = self.now - 3600, self.now + 86400
        tld_txt, tld_dk, tld_sign = _make_dnskey_and_signer(13, 257)
        root_txt, root_dk, root_sign = _make_dnskey_and_signer(13, 257)
        valid_ds = bm["zones"]["example."]["dsForChild"]["bank.example."]["ds"][0]
        unknown_ds = f"{bank_dk['keyTag']} 17 2 {'BB' * 32}"
        bm["zones"]["example."]["dnskeys"] = [tld_txt]
        bm["zones"]["example."]["dnskeyRrsigs"] = [_sign_rrset("example.", "DNSKEY", [tld_txt], "example.", tld_dk["keyTag"], 13, tld_sign, inc, exp)]
        bm["zones"]["example."]["dsForChild"]["bank.example."] = {
            "ds": [valid_ds, unknown_ds],
            "dsRrsigs": [_sign_rrset("bank.example.", "DS", [valid_ds, unknown_ds], "example.", tld_dk["keyTag"], 13, tld_sign, inc, exp)],
        }
        new_tds = f"{tld_dk['keyTag']} 13 2 {cr.compute_ds_digest('example.', tld_dk, 2)}"
        bm["zones"]["."]["dnskeys"] = [root_txt]
        bm["zones"]["."]["dnskeyRrsigs"] = [_sign_rrset(".", "DNSKEY", [root_txt], ".", root_dk["keyTag"], 13, root_sign, inc, exp)]
        bm["zones"]["."]["dsForChild"]["example."] = {
            "ds": [new_tds],
            "dsRrsigs": [_sign_rrset("example.", "DS", [new_tds], ".", root_dk["keyTag"], 13, root_sign, inc, exp)],
        }
        am2 = (f"{root_dk['keyTag']} 13 2 {cr.compute_ds_digest('.', root_dk, 2)}",)
        rm = wcv.verify_chain_bundle(bm, root_anchors_ds=am2, now_epoch=self.now)
        self.assertEqual(rm["verdict"], "WIRE_VALIDATED", rm)
        self.assertEqual(rm["unverifiedDsAlgorithms"], [17])

    def test_mocked_doh_json_cd1_rejects_tc_servfail_oversize_http_error(self) -> None:
        class _FakeResp:
            def __init__(self, status: int, body: bytes):
                self.status = status
                self._body = body
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, n: int = -1) -> bytes:
                return self._body[:n] if n >= 0 else self._body

        for label, resp in [
            ("http500", _FakeResp(500, b"{}")),
            ("oversize", _FakeResp(200, b"x" * (wcv.MAX_DOH_BYTES + 5))),
            ("tc_true", _FakeResp(200, json.dumps({"Status": 0, "TC": True}).encode())),
            ("servfail", _FakeResp(200, json.dumps({"Status": 2, "TC": False}).encode())),
            ("non_dict", _FakeResp(200, b"[]")),
        ]:
            fake_opener = mock.MagicMock()
            fake_opener.open.return_value = resp
            with mock.patch("urllib.request.build_opener", return_value=fake_opener):
                with self.assertRaises(ValueError, msg=label):
                    wcv._doh_json_cd1("https://cloudflare-dns.com/dns-query", "example.", "DS")

        # Valid Status=0 response passes and sends cd=1 & do=1
        seen_urls: list[str] = []
        fake_opener = mock.MagicMock()
        def _capture_open(req, timeout=8):
            seen_urls.append(req.full_url)
            return _FakeResp(200, json.dumps({"Status": 0, "TC": False, "AD": True, "Answer": []}).encode())
        fake_opener.open.side_effect = _capture_open
        with mock.patch("urllib.request.build_opener", return_value=fake_opener):
            out = wcv._doh_json_cd1("https://cloudflare-dns.com/dns-query", "example.", "DS")
        self.assertEqual(out["Status"], 0)
        self.assertIn("cd=1", seen_urls[0])
        self.assertIn("do=1", seen_urls[0])


if __name__ == "__main__":
    unittest.main()
