#!/usr/bin/env python3
"""Adversarial unit tests for wire_chain_verifier.py (proves zero AD=1 blind trust!)."""
from __future__ import annotations

import base64
import datetime
import pathlib
import struct
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import dns.name  # noqa: E402
import dns.rdataclass  # noqa: E402
import dns.rdatatype  # noqa: E402
import dns.rdata  # noqa: E402
import dnssec_crypto_ref as cr  # noqa: E402
import wire_chain_verifier as wcv  # noqa: E402

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils  # noqa: E402


def _make_dnskey_and_signer(alg: int, flags: int = 257):
    if alg == 13:
        priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key().public_numbers()
        pk_bytes = pub.x.to_bytes(32, "big") + pub.y.to_bytes(32, "big")

        def sign_fn(data: bytes) -> bytes:
            der = priv.sign(data, ec.ECDSA(hashes.SHA256()))
            r, s = utils.decode_dss_signature(der)
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif alg == 15:
        priv = ed25519.Ed25519PrivateKey.generate()
        pk_bytes = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        def sign_fn(data: bytes) -> bytes:
            return priv.sign(data)
    elif alg == 8:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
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


def _build_3_level_chain(alg: int, now: int, *, inc_offset: int = -3600, exp_offset: int = 86400, bank_flags: int = 257):
    inc, exp = now + inc_offset, now + exp_offset
    root_txt, root_dk, root_sign = _make_dnskey_and_signer(alg, 257)
    tld_txt, tld_dk, tld_sign = _make_dnskey_and_signer(alg, 257)
    bank_txt, bank_dk, bank_sign = _make_dnskey_and_signer(alg, bank_flags)

    root_ds = f"{root_dk['keyTag']} {alg} 2 {cr.compute_ds_digest('.', root_dk, 2)}"
    tld_ds = f"{tld_dk['keyTag']} {alg} 2 {cr.compute_ds_digest('example.', tld_dk, 2)}"
    bank_ds = f"{bank_dk['keyTag']} {alg} 2 {cr.compute_ds_digest('bank.example.', bank_dk, 2)}"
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

    def test_valid_3_level_chains_ecdsa_ed25519_rsa(self) -> None:
        for alg in (13, 15, 8):
            bundle, anchors, _, _ = _build_3_level_chain(alg, self.now)
            res = wcv.verify_chain_bundle(bundle, root_anchors_ds=anchors, now_epoch=self.now)
            self.assertEqual(res["verdict"], "WIRE_VALIDATED", f"alg={alg} {res}")
            self.assertTrue(res["wireRrsigVerified"])
            self.assertTrue(res["resolverAdBitIgnored"])
            self.assertIs(res["isRegulatoryCertification"], False)
            self.assertEqual(len(res["links"]), 3)

    def test_lying_resolver_forged_ad_with_flipped_sig_bit_rejected(self) -> None:
        bundle, anchors, _, _ = _build_3_level_chain(13, self.now)
        # Flip 1 byte inside base64 signature of bank SOA RRSIG (AD=1 claim injected to prove ignored!)
        bundle["AD"] = True
        parts = bundle["zones"]["bank.example."]["targetRrsigs"][0].split()
        raw_sig = bytearray(base64.b64decode(parts[8]))
        raw_sig[-1] ^= 0x01
        parts[8] = base64.b64encode(bytes(raw_sig)).decode("ascii")
        bundle["zones"]["bank.example."]["targetRrsigs"][0] = " ".join(parts)
        res = wcv.verify_chain_bundle(bundle, root_anchors_ds=anchors, now_epoch=self.now)
        self.assertEqual(res["verdict"], "WIRE_BOGUS")
        self.assertFalse(res["wireRrsigVerified"])

    def test_tampered_rrset_with_valid_old_rrsig_rejected(self) -> None:
        bundle, anchors, _, _ = _build_3_level_chain(15, self.now)
        bundle["zones"]["bank.example."]["targetRecords"] = ["ns1.evil.example. hostmaster.bank.example. 2026123002 3600 600 86400 300"]
        res = wcv.verify_chain_bundle(bundle, root_anchors_ds=anchors, now_epoch=self.now)
        self.assertEqual(res["verdict"], "WIRE_BOGUS")

    def test_expired_and_future_rrsig_rejected(self) -> None:
        b_exp, a_exp, _, _ = _build_3_level_chain(13, self.now, inc_offset=-7200, exp_offset=-10)
        self.assertEqual(wcv.verify_chain_bundle(b_exp, root_anchors_ds=a_exp, now_epoch=self.now)["verdict"], "WIRE_BOGUS")
        b_fut, a_fut, _, _ = _build_3_level_chain(13, self.now, inc_offset=60, exp_offset=86400)
        self.assertEqual(wcv.verify_chain_bundle(b_fut, root_anchors_ds=a_fut, now_epoch=self.now)["verdict"], "WIRE_BOGUS")

    def test_revoked_ksk_and_mismatched_ds_rejected(self) -> None:
        b_rev, a_rev, _, _ = _build_3_level_chain(13, self.now, bank_flags=257 | 0x0080)
        self.assertEqual(wcv.verify_chain_bundle(b_rev, root_anchors_ds=a_rev, now_epoch=self.now)["verdict"], "WIRE_BOGUS")

        bundle, anchors, _, _ = _build_3_level_chain(13, self.now)
        bundle["zones"]["example."]["dsForChild"]["bank.example."]["ds"] = [f"12345 13 2 {'00' * 32}"]
        self.assertEqual(wcv.verify_chain_bundle(bundle, root_anchors_ds=anchors, now_epoch=self.now)["verdict"], "WIRE_BOGUS")

    def test_unsigned_delegation_reports_unproven_denial(self) -> None:
        bundle, anchors, _, _ = _build_3_level_chain(13, self.now)
        bundle["zones"]["example."]["dsForChild"]["bank.example."] = {"ds": [], "dsRrsigs": []}
        res = wcv.verify_chain_bundle(bundle, root_anchors_ds=anchors, now_epoch=self.now)
        self.assertEqual(res["verdict"], "UNSIGNED_UNPROVEN_DENIAL")
        self.assertFalse(res["wireRrsigVerified"])
        self.assertFalse(res["authenticatedDenialVerified"])

    def test_wildcard_owner_rrset_verification(self) -> None:
        _, dk, sign_fn = _make_dnskey_and_signer(13, 257)
        sig = _sign_rrset("sub.bank.example.", "A", ["192.0.2.10"], "bank.example.", dk["keyTag"], 13, sign_fn, self.now - 60, self.now + 3600, labels=2)
        res = wcv.verify_rrset_with_dnskeys("sub.bank.example.", "A", ["192.0.2.10"], [sig], [dk], "bank.example.", self.now)
        self.assertTrue(res["verified"], res)


if __name__ == "__main__":
    unittest.main()
