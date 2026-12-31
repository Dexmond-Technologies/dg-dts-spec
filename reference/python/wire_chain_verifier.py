#!/usr/bin/env python3
"""
DG-DTS Zero-Trust Wire-Level DNSSEC Chain-of-Trust Verifier (Hardened per W01-W07).

Independently verifies Root -> TLD -> ... -> Target Zone DNSSEC chains directly
from raw wire/presentation RRsets and RRSIG signatures, anchored strictly to
pinned IANA Root Trust Anchors (KSK-2017 tag 20326 + KSK-2024 tag 38696).

CRITICAL SECURITY PROPERTIES:
- NEVER reads or trusts any upstream resolver's AD (Authenticated Data) bit!
- Sets CD=1 (Checking Disabled) when fetching live RRsets over pinned DoH endpoints
  (no redirects, strict scheme/host/path/port/query/fragment allowlist, Status & TC checks).
- Binds DS -> DNSKEY trust strictly by exact cryptographic digest equality (constant-time),
  NEVER by 16-bit keyTag alone (prevents W01 key-tag collision bypass!).
- Supports offline air-gapped verification from a saved JSON evidence bundle (--bundle).
- Reports deprecated RFC 9905 algorithms (5, 7), SHA-1 DS (digestType 1), GOST/unknown DS,
  and unverified wildcard closest-encloser denial explicitly — never hides caveats.
- Honest limits: Does NOT yet verify RFC 5155 NSEC/NSEC3 authenticated denial of existence
  (unsigned delegations -> UNSIGNED_UNPROVEN_DENIAL; wildcard expansion ->
  WIRE_VALIDATED_WILDCARD_UNPROVEN_DENIAL).

Requires optional dependencies: dnspython (>=2.4) and cryptography (>=41).
Core stdlib-only reference scripts (dg_dts_verifier.py, dnssec_crypto_ref.py)
remain zero-dependency.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import json
import pathlib
import re
import ssl
import struct
import sys
import urllib.parse
import urllib.request
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import dnssec_crypto_ref as cr  # noqa: E402

try:
    import dns.name
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa, utils
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "wire_chain_verifier.py requires 'dnspython' and 'cryptography' "
        "(e.g., python3 -m pip install dnspython cryptography)."
    ) from exc

# Verified verbatim from /usr/share/dns/root.ds (IANA root-anchors.xml)
IANA_ROOT_ANCHORS_DS: tuple[str, ...] = (
    "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
)

SUPPORTED_VERIFY_ALGS = frozenset({5, 7, 8, 10, 13, 14, 15, 16})
DEPRECATED_RFC9905_ALGS = frozenset({5, 7})
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
MIN_RSA_BITS = 1024
MAX_RSA_BITS = 4096
MAX_RSA_EXP = (1 << 33) - 1

ALLOWED_DOH_ENDPOINTS = frozenset({
    ("cloudflare-dns.com", "/dns-query"),
    ("dns.google", "/resolve"),
})
DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query"
MAX_DOH_BYTES = 262144
_WS_SPLIT_RE = re.compile(r"\s+")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return None


def _bundle_sha256(bundle: Any) -> str:
    try:
        return hashlib.sha256(
            json.dumps(bundle, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        ).hexdigest()
    except (TypeError, ValueError):
        return ""


def _canonical_zone(name: str) -> str:
    n = cr.normalize_domain(name)
    return "." if n == "." else n + "."


def _count_labels_rfc4034(dns_name: dns.name.Name) -> int:
    """RFC 4034 §3.1.3 label count excluding root empty label and leading '*'."""
    labels = list(dns_name.labels[:-1])
    if labels and labels[0] == b"*":
        labels = labels[1:]
    return len(labels)


def _dnskey_to_public_key(alg: int, pk_bytes: bytes) -> tuple[Any, bool]:
    """Return (public_key, is_weak_rsa_under_2048)."""
    if alg in (5, 7, 8, 10):
        if len(pk_bytes) < 3:
            raise ValueError("RSA DNSKEY too short")
        exp_len = pk_bytes[0]
        off = 1
        if exp_len == 0:
            if len(pk_bytes) < 3:
                raise ValueError("RSA DNSKEY extended exp_len truncated")
            exp_len = struct.unpack("!H", pk_bytes[1:3])[0]
            off = 3
        if exp_len == 0 or off + exp_len >= len(pk_bytes):
            raise ValueError("RSA DNSKEY exponent out of bounds")
        e = int.from_bytes(pk_bytes[off:off + exp_len], "big")
        n = int.from_bytes(pk_bytes[off + exp_len:], "big")
        nbits = n.bit_length()
        if e < 3 or e > MAX_RSA_EXP or (e & 1) == 0:
            raise ValueError("RSA DNSKEY exponent invalid")
        if (n & 1) == 0 or nbits < MIN_RSA_BITS or nbits > MAX_RSA_BITS:
            raise ValueError(f"RSA DNSKEY modulus bits out of policy bounds: {nbits}")
        return rsa.RSAPublicNumbers(e, n).public_key(), nbits < 2048
    if alg == 13:
        if len(pk_bytes) != 64:
            raise ValueError("ECDSA P-256 DNSKEY must be 64 bytes")
        x = int.from_bytes(pk_bytes[:32], "big")
        y = int.from_bytes(pk_bytes[32:], "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key(), False
    if alg == 14:
        if len(pk_bytes) != 96:
            raise ValueError("ECDSA P-384 DNSKEY must be 96 bytes")
        x = int.from_bytes(pk_bytes[:48], "big")
        y = int.from_bytes(pk_bytes[48:], "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP384R1()).public_key(), False
    if alg == 15:
        if len(pk_bytes) != 32:
            raise ValueError("ED25519 DNSKEY must be 32 bytes")
        return ed25519.Ed25519PublicKey.from_public_bytes(pk_bytes), False
    if alg == 16:
        if len(pk_bytes) != 57:
            raise ValueError("ED448 DNSKEY must be 57 bytes")
        return ed448.Ed448PublicKey.from_public_bytes(pk_bytes), False
    raise ValueError(f"unsupported verification algorithm: {alg}")


def _verify_raw_signature(alg: int, pub_key: Any, sig_bytes: bytes, signed_data: bytes) -> bool:
    try:
        if alg in (5, 7):
            pub_key.verify(sig_bytes, signed_data, padding.PKCS1v15(), hashes.SHA1())
            return True
        if alg == 8:
            pub_key.verify(sig_bytes, signed_data, padding.PKCS1v15(), hashes.SHA256())
            return True
        if alg == 10:
            pub_key.verify(sig_bytes, signed_data, padding.PKCS1v15(), hashes.SHA512())
            return True
        if alg == 13:
            if len(sig_bytes) != 64:
                return False
            r = int.from_bytes(sig_bytes[:32], "big")
            s = int.from_bytes(sig_bytes[32:], "big")
            if not (1 <= r < P256_ORDER and 1 <= s < P256_ORDER):
                return False
            pub_key.verify(utils.encode_dss_signature(r, s), signed_data, ec.ECDSA(hashes.SHA256()))
            return True
        if alg == 14:
            if len(sig_bytes) != 96:
                return False
            r = int.from_bytes(sig_bytes[:48], "big")
            s = int.from_bytes(sig_bytes[48:], "big")
            if not (1 <= r < P384_ORDER and 1 <= s < P384_ORDER):
                return False
            pub_key.verify(utils.encode_dss_signature(r, s), signed_data, ec.ECDSA(hashes.SHA384()))
            return True
        if alg == 15:
            if len(sig_bytes) != 64:
                return False
            pub_key.verify(sig_bytes, signed_data)
            return True
        if alg == 16:
            if len(sig_bytes) != 114:
                return False
            pub_key.verify(sig_bytes, signed_data)
            return True
        return False
    except (InvalidSignature, ValueError):
        return False


def build_rrsig_signed_data(
    owner_fqdn: str,
    rrtype_str: str,
    rdata_texts: list[str],
    rrsig_rdata_text: str,
) -> tuple[bytes, dict[str, Any]]:
    """Construct exact RFC 4034 §3.1.3 / §3.1.8.1 / §6.2 / §6.3 canonical signed octets."""
    owner_name = dns.name.from_text(_canonical_zone(owner_fqdn))
    rdtype = dns.rdatatype.from_text(rrtype_str.upper())
    rrsig_rd = dns.rdata.from_text(
        dns.rdataclass.IN, dns.rdatatype.RRSIG, rrsig_rdata_text, origin=dns.name.root, relativize=False
    )
    if rrsig_rd.type_covered != rdtype:
        raise ValueError(f"RRSIG type_covered {rrsig_rd.type_covered} != {rdtype}")

    owner_labels = _count_labels_rfc4034(owner_name)
    if rrsig_rd.labels > owner_labels:
        raise ValueError(f"RRSIG labels ({rrsig_rd.labels}) > owner labels ({owner_labels})")

    wildcard_expanded = rrsig_rd.labels < owner_labels
    if wildcard_expanded:
        tail = owner_name.labels[-(rrsig_rd.labels + 1):]
        canon_owner = dns.name.Name((b"*",) + tuple(lb.lower() for lb in tail))
    else:
        canon_owner = owner_name.canonicalize()

    hdr = struct.pack(
        "!HBBIIIH",
        int(rrsig_rd.type_covered),
        int(rrsig_rd.algorithm),
        int(rrsig_rd.labels),
        int(rrsig_rd.original_ttl),
        int(rrsig_rd.expiration),
        int(rrsig_rd.inception),
        int(rrsig_rd.key_tag),
    ) + rrsig_rd.signer.canonicalize().to_wire()

    rr_wires: list[bytes] = []
    for txt in rdata_texts:
        rd = dns.rdata.from_text(dns.rdataclass.IN, rdtype, txt, origin=dns.name.root, relativize=False)
        rr_wires.append(rd.to_digestable(origin=None))
    rr_wires = sorted(set(rr_wires))
    if not rr_wires:
        raise ValueError("empty RRset cannot be verified")

    owner_wire = canon_owner.to_wire()
    parts = [hdr]
    for rd_wire in rr_wires:
        parts.append(
            owner_wire
            + struct.pack("!HHIH", int(rdtype), int(dns.rdataclass.IN), int(rrsig_rd.original_ttl), len(rd_wire))
            + rd_wire
        )
    meta = {
        "typeCovered": rrtype_str.upper(),
        "algorithm": int(rrsig_rd.algorithm),
        "labels": int(rrsig_rd.labels),
        "originalTTL": int(rrsig_rd.original_ttl),
        "inception": int(rrsig_rd.inception),
        "expiration": int(rrsig_rd.expiration),
        "keyTag": int(rrsig_rd.key_tag),
        "signerName": _canonical_zone(rrsig_rd.signer.to_text()),
        "signature": bytes(rrsig_rd.signature),
        "wildcardExpanded": wildcard_expanded,
    }
    return b"".join(parts), meta


def verify_rrset_with_dnskeys(
    owner_fqdn: str,
    rrtype_str: str,
    rdata_texts: list[str],
    rrsig_texts: list[str],
    trusted_dnskeys: list[dict[str, Any]],
    expected_signer_zone: str,
    now_epoch: int,
) -> dict[str, Any]:
    """Cryptographically verify an RRset against already-trusted DNSKEY records."""
    want_signer = _canonical_zone(expected_signer_zone)
    attempts: list[dict[str, Any]] = []
    if not rdata_texts:
        return {"verified": False, "reason": "empty_rrset", "attempts": attempts}
    if not rrsig_texts:
        return {"verified": False, "reason": "missing_rrsig", "attempts": attempts}

    for sig_txt in rrsig_texts:
        try:
            signed_data, meta = build_rrsig_signed_data(owner_fqdn, rrtype_str, rdata_texts, sig_txt)
        except Exception as exc:
            attempts.append({"ok": False, "reason": f"rrsig_parse_error:{type(exc).__name__}"})
            continue
        if meta["signerName"] != want_signer:
            attempts.append({"ok": False, "keyTag": meta["keyTag"], "reason": "signer_mismatch"})
            continue
        if meta["inception"] >= meta["expiration"]:
            attempts.append({"ok": False, "keyTag": meta["keyTag"], "reason": "invalid_window"})
            continue
        if meta["expiration"] <= now_epoch:
            attempts.append({"ok": False, "keyTag": meta["keyTag"], "reason": "rrsig_expired"})
            continue
        if meta["inception"] > now_epoch:
            attempts.append({"ok": False, "keyTag": meta["keyTag"], "reason": "rrsig_not_yet_valid"})
            continue
        alg = meta["algorithm"]
        if alg not in SUPPORTED_VERIFY_ALGS:
            attempts.append({"ok": False, "keyTag": meta["keyTag"], "alg": alg, "reason": "unsupported_algorithm"})
            continue
        matched_key = False
        for dk in trusted_dnskeys:
            if not dk.get("isZoneKey") or dk.get("isRevoked") or dk.get("protocol") != 3:
                continue
            if dk.get("keyTag") != meta["keyTag"] or dk.get("algorithm") != alg:
                continue
            matched_key = True
            try:
                pk_bytes = base64.b64decode(dk["publicKeyBase64"], validate=True)
                pub_key, weak_rsa = _dnskey_to_public_key(alg, pk_bytes)
            except Exception as exc:
                attempts.append({"ok": False, "keyTag": meta["keyTag"], "alg": alg, "reason": f"pubkey_error:{type(exc).__name__}"})
                continue
            if _verify_raw_signature(alg, pub_key, meta["signature"], signed_data):
                return {
                    "verified": True,
                    "reason": "ok",
                    "keyTag": meta["keyTag"],
                    "algorithm": alg,
                    "deprecatedRfc9905": alg in DEPRECATED_RFC9905_ALGS,
                    "weakRsaUnder2048": weak_rsa,
                    "signedBySep": bool(dk.get("isSep")),
                    "wildcardExpanded": bool(meta["wildcardExpanded"]),
                    "closestEncloserProofVerified": False if meta["wildcardExpanded"] else None,
                    "signerName": meta["signerName"],
                    "inception": meta["inception"],
                    "expiration": meta["expiration"],
                    "attempts": attempts,
                }
            attempts.append({"ok": False, "keyTag": meta["keyTag"], "alg": alg, "reason": "signature_invalid"})
        if not matched_key:
            attempts.append({"ok": False, "keyTag": meta["keyTag"], "alg": alg, "reason": "no_matching_trusted_dnskey"})
    return {"verified": False, "reason": "no_valid_rrsig", "attempts": attempts}


def _zone_ancestry(target_zone: str) -> list[str]:
    norm = cr.normalize_domain(target_zone)
    if norm == ".":
        return ["."]
    labels = norm.split(".")
    chain = ["."]
    for i in range(len(labels) - 1, -1, -1):
        chain.append(".".join(labels[i:]) + ".")
    return chain


def _match_exact_anchored_dnskeys(zone: str, ds_records: list[dict[str, Any]], dnskeys: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """W01 fix: match strictly by exact constant-time DS digest equality (NEVER by keyTag alone!)."""
    anchored: list[dict[str, Any]] = []
    seen_wire: set[bytes] = set()
    for ds_rec in ds_records:
        dt = ds_rec.get("digestType")
        raw_digest = ds_rec.get("digest")
        meta = cr.DS_DIGEST_TYPES.get(dt) if type(dt) is int else None
        if not meta or not meta.get("hash_alg") or not isinstance(raw_digest, str):
            continue
        want_digest = raw_digest.upper()
        for dk in dnskeys:
            if not dk.get("isZoneKey") or dk.get("isRevoked") or dk.get("protocol") != 3:
                continue
            if type(dk.get("keyTag")) is not int or type(dk.get("algorithm")) is not int:
                continue
            if dk["keyTag"] != ds_rec.get("keyTag") or dk["algorithm"] != ds_rec.get("algorithm"):
                continue
            wire = dk.get("rdataWire")
            if not isinstance(wire, (bytes, bytearray)):
                continue
            computed = cr.compute_ds_digest(zone, dk, dt)
            if hmac.compare_digest(computed, want_digest):
                wb = bytes(wire)
                if wb not in seen_wire:
                    seen_wire.add(wb)
                    anchored.append(dk)
    return anchored


def _fail_result(verdict: str, reason: str, bundle_sha: str, links: list[dict[str, Any]], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "verdict": verdict,
        "reason": reason,
        "wireRrsigVerified": False,
        "resolverAdBitIgnored": True,
        "bundleSha256": bundle_sha,
        "isRegulatoryCertification": False,
        "links": links,
    }
    if extra:
        out.update(extra)
    return out


def verify_chain_bundle(
    bundle: dict[str, Any],
    *,
    root_anchors_ds: tuple[str, ...] = IANA_ROOT_ANCHORS_DS,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Verify a complete offline chain bundle from pinned Root Trust Anchors down to target RRset."""
    if now_epoch is None:
        now_epoch = int(datetime.datetime.now(tz=datetime.timezone.utc).timestamp())
    bundle_sha = _bundle_sha256(bundle)
    if not isinstance(bundle, dict) or not isinstance(bundle.get("targetZone"), str):
        return _fail_result("WIRE_INCONCLUSIVE", "invalid_bundle", bundle_sha, [])
    target_rrtype = str(bundle.get("targetRRType") or "SOA").upper()
    if target_rrtype in ("DS", "RRSIG"):
        return _fail_result("WIRE_INCONCLUSIVE", f"unsupported_target_rrtype:{target_rrtype}", bundle_sha, [])
    try:
        target_zone = _canonical_zone(bundle["targetZone"])
    except ValueError:
        return _fail_result("WIRE_INCONCLUSIVE", "invalid_target_zone", bundle_sha, [])

    zones_data = bundle.get("zones")
    if not isinstance(zones_data, dict):
        return _fail_result("WIRE_INCONCLUSIVE", "missing_zones_map", bundle_sha, [])

    chain = _zone_ancestry(target_zone)
    parsed_anchors = [cr.parse_ds_rdata(a) for a in root_anchors_ds]

    links: list[dict[str, Any]] = []
    deprecated_algs_seen = False
    deprecated_sha1_ds_seen = False
    unsupported_ds_digests: list[int] = []
    unverified_ds_algs: list[int] = []
    weak_rsa_seen = False
    current_trusted_keys: list[dict[str, Any]] = []

    for idx, zone in enumerate(chain):
        zdata = zones_data.get(zone)
        if not isinstance(zdata, dict):
            return _fail_result("WIRE_INCONCLUSIVE", f"missing_zone_data:{zone}", bundle_sha, links)
        raw_dks = zdata.get("dnskeys") or []
        dk_rrsigs = zdata.get("dnskeyRrsigs") or []
        parsed_dks: list[dict[str, Any]] = []
        for s in raw_dks:
            try:
                parsed_dks.append(cr.parse_dnskey_rdata(s))
            except ValueError:
                return _fail_result("WIRE_BOGUS", f"malformed_dnskey:{zone}", bundle_sha, links)

        if zone == ".":
            parent_ds_list = parsed_anchors
            ds_sig_ok = True
            ds_sig_meta: dict[str, Any] = {"reason": "pinned_root_trust_anchor"}
        else:
            parent_zone = chain[idx - 1]
            parent_data = zones_data.get(parent_zone) or {}
            ds_for_child = parent_data.get("dsForChild") if isinstance(parent_data.get("dsForChild"), dict) else {}
            child_ds_obj = ds_for_child.get(zone) if isinstance(ds_for_child.get(zone), dict) else {}
            raw_ds_list = child_ds_obj.get("ds") or []
            ds_rrsigs = child_ds_obj.get("dsRrsigs") or []
            ds_q_status = child_ds_obj.get("dsQueryStatus")
            if not raw_ds_list:
                is_nx = (type(ds_q_status) is int and ds_q_status == 3)
                return _fail_result(
                    "UNSIGNED_UNPROVEN_DENIAL",
                    f"nxdomain_at_{parent_zone}_for_{zone}" if is_nx else f"no_ds_at_{parent_zone}_for_{zone}",
                    bundle_sha,
                    links,
                    {
                        "authenticatedDenialVerified": False,
                        "dsQueryStatus": ds_q_status if type(ds_q_status) is int else None,
                    },
                )
            ds_ver = verify_rrset_with_dnskeys(zone, "DS", raw_ds_list, ds_rrsigs, current_trusted_keys, parent_zone, now_epoch)
            if not ds_ver["verified"]:
                links.append({"zone": zone, "stage": "parent_ds_rrsig", "ok": False, "detail": ds_ver})
                return _fail_result("WIRE_BOGUS", f"parent_ds_rrsig_failed:{zone}", bundle_sha, links)
            deprecated_algs_seen = deprecated_algs_seen or bool(ds_ver.get("deprecatedRfc9905"))
            weak_rsa_seen = weak_rsa_seen or bool(ds_ver.get("weakRsaUnder2048"))
            parent_ds_list = []
            for ds_txt in raw_ds_list:
                try:
                    parsed_ds = cr.parse_ds_rdata(ds_txt)
                    parent_ds_list.append(parsed_ds)
                    if parsed_ds["algorithm"] not in SUPPORTED_VERIFY_ALGS:
                        unverified_ds_algs.append(parsed_ds["algorithm"])
                    if parsed_ds["digestType"] == 1:
                        deprecated_sha1_ds_seen = True
                    elif parsed_ds["digestType"] not in (2, 4):
                        unsupported_ds_digests.append(parsed_ds["digestType"])
                except ValueError:
                    return _fail_result("WIRE_BOGUS", f"malformed_ds:{zone}", bundle_sha, links)
            ds_sig_ok = True
            ds_sig_meta = ds_ver

        # W01 FIX: strictly bind anchored keys via constant-time digest equality (never keyTag alone!)
        anchored_keys = _match_exact_anchored_dnskeys(zone, parent_ds_list, parsed_dks)
        if not anchored_keys:
            only_unsupported = bool(parent_ds_list) and all(
                (cr.DS_DIGEST_TYPES.get(d["digestType"]) or {}).get("hash_alg") is None for d in parent_ds_list
            )
            links.append({"zone": zone, "stage": "ds_dnskey_match", "ok": False})
            return _fail_result(
                "WIRE_INCONCLUSIVE" if only_unsupported else "WIRE_BOGUS",
                f"unsupported_ds_digest_only:{zone}" if only_unsupported else f"ds_dnskey_mismatch:{zone}",
                bundle_sha,
                links,
                {
                    "unsupportedDsDigests": sorted(set(unsupported_ds_digests)),
                    "unverifiedDsAlgorithms": sorted(set(unverified_ds_algs)),
                },
            )

        dk_ver = verify_rrset_with_dnskeys(zone, "DNSKEY", raw_dks, dk_rrsigs, anchored_keys, zone, now_epoch)
        if not dk_ver["verified"]:
            links.append({"zone": zone, "stage": "dnskey_rrsig", "ok": False, "detail": dk_ver})
            return _fail_result("WIRE_BOGUS", f"dnskey_rrsig_failed:{zone}", bundle_sha, links)
        deprecated_algs_seen = deprecated_algs_seen or bool(dk_ver.get("deprecatedRfc9905"))
        weak_rsa_seen = weak_rsa_seen or bool(dk_ver.get("weakRsaUnder2048"))
        current_trusted_keys = [k for k in parsed_dks if k["isZoneKey"] and not k["isRevoked"] and k["protocol"] == 3]
        links.append({
            "zone": zone,
            "ok": True,
            "dsSigVerified": ds_sig_ok,
            "dsSigKeyTag": ds_sig_meta.get("keyTag"),
            "anchoredKeyTags": sorted(k["keyTag"] for k in anchored_keys),
            "dnskeySigKeyTag": dk_ver["keyTag"],
            "dnskeySigAlg": dk_ver["algorithm"],
            "signedBySep": dk_ver["signedBySep"],
            "dnskeyRrsigExpiration": dk_ver["expiration"],
        })

    tgt = zones_data[target_zone]
    tgt_recs = tgt.get("targetRecords") or []
    tgt_sigs = tgt.get("targetRrsigs") or []
    tgt_ver = verify_rrset_with_dnskeys(target_zone, target_rrtype, tgt_recs, tgt_sigs, current_trusted_keys, target_zone, now_epoch)
    if not tgt_ver["verified"]:
        links.append({"zone": target_zone, "stage": f"target_{target_rrtype}_rrsig", "ok": False, "detail": tgt_ver})
        return _fail_result("WIRE_BOGUS", f"target_rrsig_failed:{target_rrtype}", bundle_sha, links)

    deprecated_algs_seen = deprecated_algs_seen or bool(tgt_ver.get("deprecatedRfc9905"))
    weak_rsa_seen = weak_rsa_seen or bool(tgt_ver.get("weakRsaUnder2048"))
    wildcard_expanded = bool(tgt_ver.get("wildcardExpanded"))

    if wildcard_expanded:
        verdict = "WIRE_VALIDATED_WILDCARD_UNPROVEN_DENIAL"
    elif deprecated_algs_seen or deprecated_sha1_ds_seen or weak_rsa_seen:
        verdict = "WIRE_VALIDATED_DEPRECATED_ALG"
    else:
        verdict = "WIRE_VALIDATED"

    return {
        "verdict": verdict,
        "reason": "ok",
        "targetZone": target_zone,
        "targetRRType": target_rrtype,
        "wireRrsigVerified": True,
        "resolverAdBitIgnored": True,
        "deprecatedRfc9905": deprecated_algs_seen,
        "deprecatedSha1Ds": deprecated_sha1_ds_seen,
        "unsupportedDsDigests": sorted(set(unsupported_ds_digests)),
        "unverifiedDsAlgorithms": sorted(set(unverified_ds_algs)),
        "weakRsaUnder2048": weak_rsa_seen,
        "wildcardExpanded": wildcard_expanded,
        "closestEncloserProofVerified": False if wildcard_expanded else None,
        "rootAnchorKeyTags": [cr.parse_ds_rdata(a)["keyTag"] for a in root_anchors_ds],
        "targetSigKeyTag": tgt_ver["keyTag"],
        "targetSigAlg": tgt_ver["algorithm"],
        "targetSigExpiration": tgt_ver["expiration"],
        "bundleSha256": bundle_sha,
        "isRegulatoryCertification": False,
        "links": links,
    }


def _validate_doh_url(doh_url: str) -> str:
    parsed = urllib.parse.urlparse(doh_url)
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in (None, 443)
        or parsed.query != ""
        or parsed.fragment != ""
        or (parsed.hostname, parsed.path) not in ALLOWED_DOH_ENDPOINTS
    ):
        raise ValueError(f"disallowed DoH endpoint: {doh_url}")
    return f"https://{parsed.hostname}{parsed.path}"


def _doh_json_cd1(doh_url: str, name: str, rrtype: str) -> dict[str, Any]:
    clean_url = _validate_doh_url(doh_url)
    qs = urllib.parse.urlencode({"name": name, "type": rrtype, "do": "1", "cd": "1"})
    req = urllib.request.Request(f"{clean_url}?{qs}", headers={"Accept": "application/dns-json", "User-Agent": "DG-DTS-WireVerifier/1.1"})
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    )
    with opener.open(req, timeout=8) as resp:
        if resp.status != 200:
            raise ValueError(f"DoH HTTP {resp.status}")
        raw = resp.read(MAX_DOH_BYTES + 1)
    if len(raw) > MAX_DOH_BYTES:
        raise ValueError("DoH response exceeded cap")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("DoH JSON response is not an object")
    if data.get("TC") is True:
        raise ValueError("DoH response truncated (TC=1)")
    status = data.get("Status")
    if type(status) is not int or status not in (0, 3):
        raise ValueError(f"DoH DNS RCODE failure: {status}")
    return data


def _extract_typed(resp: dict[str, Any], expected_owner: str, want_type: int) -> list[str]:
    want = _canonical_zone(expected_owner)
    answers = resp.get("Answer")
    if not isinstance(answers, list):
        return []
    out: list[str] = []
    for rr in answers:
        if not isinstance(rr, dict) or type(rr.get("type")) is not int or rr.get("type") != want_type:
            continue
        rname = rr.get("name")
        if not isinstance(rname, str):
            continue
        if rname == "" and want == ".":
            pass
        else:
            try:
                if _canonical_zone(rname) != want:
                    continue
            except ValueError:
                continue
        data = rr.get("data")
        if isinstance(data, str) and data.strip():
            out.append(data.strip())
    return out


def _extract_rrsigs(resp: dict[str, Any], expected_owner: str, type_covered: str) -> list[str]:
    want = _canonical_zone(expected_owner)
    want_cov = type_covered.upper()
    answers = resp.get("Answer")
    if not isinstance(answers, list):
        return []
    out: list[str] = []
    for rr in answers:
        if not isinstance(rr, dict) or type(rr.get("type")) is not int or rr.get("type") != 46:
            continue
        rname = rr.get("name")
        if not isinstance(rname, str):
            continue
        if rname == "" and want == ".":
            pass
        else:
            try:
                if _canonical_zone(rname) != want:
                    continue
            except ValueError:
                continue
        data = rr.get("data")
        if isinstance(data, str):
            toks = _WS_SPLIT_RE.split(data.strip(), maxsplit=1)
            if toks and toks[0].upper() == want_cov:
                out.append(data.strip())
    return out


def fetch_chain_bundle_live(target_zone: str, target_rrtype: str = "SOA", doh_url: str = DEFAULT_DOH_URL) -> dict[str, Any]:
    """Fetch untrusted raw RRsets + RRSIGs with CD=1 for apex zones (AD bit intentionally never read!)."""
    tgt_type = target_rrtype.upper()
    if tgt_type in ("DS", "RRSIG"):
        raise ValueError(f"unsupported target_rrtype: {tgt_type}")
    chain = _zone_ancestry(target_zone)
    tgt_fqdn = _canonical_zone(target_zone)
    zones: dict[str, Any] = {}
    for idx, zone in enumerate(chain):
        dk_resp = _doh_json_cd1(doh_url, zone, "DNSKEY")
        entry: dict[str, Any] = {
            "dnskeys": _extract_typed(dk_resp, zone, 48),
            "dnskeyRrsigs": _extract_rrsigs(dk_resp, zone, "DNSKEY"),
            "dsForChild": {},
        }
        if idx + 1 < len(chain):
            child = chain[idx + 1]
            ds_resp = _doh_json_cd1(doh_url, child, "DS")
            entry["dsForChild"][child] = {
                "ds": _extract_typed(ds_resp, child, 43),
                "dsRrsigs": _extract_rrsigs(ds_resp, child, "DS"),
                "dsQueryStatus": ds_resp.get("Status"),
            }
        if zone == tgt_fqdn:
            t_code = int(dns.rdatatype.from_text(tgt_type))
            t_resp = _doh_json_cd1(doh_url, zone, tgt_type)
            entry["targetRecords"] = _extract_typed(t_resp, zone, t_code)
            entry["targetRrsigs"] = _extract_rrsigs(t_resp, zone, tgt_type)
        zones[zone] = entry
    return {"targetZone": tgt_fqdn, "targetRRType": tgt_type, "zones": zones}


def main() -> int:
    ap = argparse.ArgumentParser(description="DG-DTS zero-trust wire-level DNSSEC chain-of-trust verifier")
    ap.add_argument("--bundle", type=pathlib.Path, help="Verify an offline JSON chain bundle (zero network)")
    ap.add_argument("--zone", help="Live-fetch chain with CD=1 from allowlisted DoH and verify locally (apex zones)")
    ap.add_argument("--rrtype", default="SOA")
    ap.add_argument("--doh", default=DEFAULT_DOH_URL)
    ap.add_argument("--allow-deprecated", action="store_true", help="Exit 0 on WIRE_VALIDATED_DEPRECATED_ALG")
    args = ap.parse_args()
    if bool(args.bundle) == bool(args.zone):
        ap.error("Specify exactly one of --bundle or --zone")
    try:
        if args.bundle:
            bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
        else:
            bundle = fetch_chain_bundle_live(args.zone, args.rrtype, args.doh)
    except Exception as exc:
        print(json.dumps({"verdict": "WIRE_INCONCLUSIVE", "reason": f"fetch_or_load_error:{type(exc).__name__}", "wireRrsigVerified": False, "isRegulatoryCertification": False}, indent=2))
        return 2
    res = verify_chain_bundle(bundle)
    print(json.dumps(res, indent=2, sort_keys=True))
    if res["verdict"] == "WIRE_VALIDATED":
        return 0
    if args.allow_deprecated and res["verdict"] == "WIRE_VALIDATED_DEPRECATED_ALG":
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
