#!/usr/bin/env python3
"""
DG-DTS (GT-DTS) Clean-Room Python 3 DNSSEC Cryptographic Record Verifier.

Zero external dependencies (Python stdlib only), zero network access, zero telemetry.
Covers RFC 4034 (DNSKEY, DS, Key Tag, RRSIG timestamps), RFC 4509 (SHA-256 DS),
RFC 5011 (REVOKE flag 0x0080), RFC 5155 / RFC 9276 (NSEC3PARAM opt-out & iterations),
and strict owner-name filtering (prevents CNAME contamination).

NOTE: Wire-level asymmetric RRSIG signature verification over canonical RRsets is NOT
performed by this stdlib-only reference helper (no ECDSA/RSA/Ed25519 curve library in
Python stdlib). Pair with validating resolvers (e.g., Unbound/Knot/BIND) for Layer 2.
"""
from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import hmac
import re
from typing import Any

DNSSEC_ALGORITHMS: dict[int, dict[str, str]] = {
    1: {"name": "RSAMD5", "status": "deprecated", "grade": "critical"},
    3: {"name": "DSA", "status": "deprecated", "grade": "critical"},
    5: {"name": "RSASHA1", "status": "deprecated", "grade": "warn"},
    6: {"name": "DSA-NSEC3-SHA1", "status": "deprecated", "grade": "critical"},
    7: {"name": "RSASHA1-NSEC3-SHA1", "status": "deprecated", "grade": "warn"},
    8: {"name": "RSASHA256", "status": "recommended", "grade": "ok"},
    10: {"name": "RSASHA512", "status": "not_recommended", "grade": "warn"},
    12: {"name": "ECC-GOST", "status": "deprecated", "grade": "critical"},
    13: {"name": "ECDSAP256SHA256", "status": "recommended", "grade": "ok"},
    14: {"name": "ECDSAP384SHA384", "status": "recommended", "grade": "ok"},
    15: {"name": "ED25519", "status": "recommended", "grade": "ok"},
    16: {"name": "ED448", "status": "recommended", "grade": "ok"},
}

DS_DIGEST_TYPES: dict[int, dict[str, Any]] = {
    1: {"name": "SHA-1", "hash_alg": "sha1", "status": "deprecated", "hex_len": 40},
    2: {"name": "SHA-256", "hash_alg": "sha256", "status": "recommended", "hex_len": 64},
    3: {"name": "GOST-R-34.11-94", "hash_alg": None, "status": "deprecated", "hex_len": 64},
    4: {"name": "SHA-384", "hash_alg": "sha384", "status": "recommended", "hex_len": 96},
}

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
_B64_RE = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")


def normalize_domain(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("domain must be a string")
    d = raw.strip().lower().rstrip(".")
    if not d or len(d) > 253:
        raise ValueError(f"invalid domain length: {raw!r}")
    labels = d.split(".")
    for lbl in labels:
        if not lbl or len(lbl) > 63 or not _LABEL_RE.match(lbl):
            raise ValueError(f"invalid DNS label {lbl!r} in {raw!r}")
    return d


def encode_owner_name_wire(domain: str) -> bytes:
    """RFC 4034 canonical lowercase uncompressed DNS wire format."""
    norm = normalize_domain(domain)
    parts = [len(lbl).to_bytes(1, "big") + lbl.encode("ascii") for lbl in norm.split(".")]
    return b"".join(parts) + b"\x00"


def get_algorithm_info(alg: int) -> dict[str, str]:
    return DNSSEC_ALGORITHMS.get(alg, {"name": f"UNKNOWN({alg})", "status": "unknown", "grade": "warn"})


def compute_key_tag(rdata_wire: bytes, algorithm: int | None = None) -> int:
    """RFC 4034 Appendix B (and Appendix B.1 special case for Algorithm 1 RSAMD5)."""
    alg = algorithm if algorithm is not None else (rdata_wire[3] if len(rdata_wire) >= 4 else 0)
    if alg == 1 and len(rdata_wire) >= 7:
        return (rdata_wire[-3] << 8) | rdata_wire[-2]
    ac = 0
    for i, b in enumerate(rdata_wire):
        ac += b if (i & 1) == 1 else (b << 8)
    ac += (ac >> 16) & 0xFFFF
    return ac & 0xFFFF


def parse_dnskey_rdata(data: str) -> dict[str, Any]:
    if not isinstance(data, str):
        raise ValueError("DNSKEY rdata must be a string")
    toks = data.strip().split()
    if len(toks) < 4:
        raise ValueError("malformed DNSKEY rdata")
    if not (toks[0].isdigit() and toks[1].isdigit() and toks[2].isdigit()):
        raise ValueError("DNSKEY flags/protocol/algorithm must be unsigned integers")
    flags, proto, alg = int(toks[0]), int(toks[1]), int(toks[2])
    if not (0 <= flags <= 65535):
        raise ValueError(f"invalid DNSKEY flags: {flags}")
    if proto != 3:
        raise ValueError(f"invalid DNSKEY protocol (must be 3): {proto}")
    if not (0 <= alg <= 255):
        raise ValueError(f"invalid DNSKEY algorithm: {alg}")
    pk_b64 = "".join(toks[3:])
    if not pk_b64 or not _B64_RE.match(pk_b64):
        raise ValueError("invalid DNSKEY base64 public key")
    try:
        pk_bytes = base64.b64decode(pk_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid DNSKEY base64 encoding") from exc
    if not pk_bytes:
        raise ValueError("DNSKEY public key cannot be empty")
    rdata_wire = flags.to_bytes(2, "big") + proto.to_bytes(1, "big") + alg.to_bytes(1, "big") + pk_bytes
    key_tag = compute_key_tag(rdata_wire, alg)
    is_zone_key = (flags & 0x0100) != 0
    is_sep = (flags & 0x0001) != 0
    is_revoked = (flags & 0x0080) != 0
    return {
        "flags": flags,
        "protocol": proto,
        "algorithm": alg,
        "algorithmInfo": get_algorithm_info(alg),
        "publicKeyBase64": pk_b64,
        "publicKeyBytes": len(pk_bytes),
        "rdataWire": rdata_wire,
        "keyTag": key_tag,
        "isZoneKey": is_zone_key,
        "isSep": is_sep,
        "isRevoked": is_revoked,
        "role": ("KSK" if is_sep else "ZSK") if is_zone_key else "OTHER",
    }


def compute_ds_digest(domain: str, dnskey: dict[str, Any], digest_type: int = 2) -> str:
    meta = DS_DIGEST_TYPES.get(digest_type)
    if not meta or not meta["hash_alg"]:
        raise ValueError(f"unsupported or non-verifiable DS digest type: {digest_type}")
    h = hashlib.new(meta["hash_alg"])
    h.update(encode_owner_name_wire(domain))
    h.update(dnskey["rdataWire"])
    return h.hexdigest().upper()


def parse_ds_rdata(data: str) -> dict[str, Any]:
    if not isinstance(data, str):
        raise ValueError("DS rdata must be a string")
    toks = data.strip().split()
    if len(toks) < 4:
        raise ValueError("malformed DS rdata")
    if not (toks[0].isdigit() and toks[1].isdigit() and toks[2].isdigit()):
        raise ValueError("DS keyTag/algorithm/digestType must be unsigned integers")
    key_tag, alg, dt = int(toks[0]), int(toks[1]), int(toks[2])
    if not (0 <= key_tag <= 65535 and 0 <= alg <= 255 and 0 <= dt <= 255):
        raise ValueError("DS integer field out of range")
    digest = "".join(toks[3:]).upper()
    if not digest or not _HEX_RE.match(digest):
        raise ValueError("invalid DS digest hex")
    meta = DS_DIGEST_TYPES.get(dt)
    if meta and len(digest) != meta["hex_len"]:
        raise ValueError(f"invalid DS digest length for {meta['name']}: expected {meta['hex_len']}")
    return {
        "keyTag": key_tag,
        "algorithm": alg,
        "digestType": dt,
        "digestTypeName": meta["name"] if meta else f"UNKNOWN({dt})",
        "digestStatus": meta["status"] if meta else "unknown",
        "digest": digest,
    }


def match_ds_to_dnskeys(domain: str, ds_record: dict[str, Any], dnskeys: list[dict[str, Any]]) -> dict[str, Any]:
    """Constant-time RFC 4034/4509/5011 DS <-> DNSKEY match (ignores non-ZONE and REVOKEd keys)."""
    dt = ds_record["digestType"]
    meta = DS_DIGEST_TYPES.get(dt)
    if not meta or not meta["hash_alg"]:
        return {"matched": False, "reason": f"digest_type_unsupported:{dt}", "matchedKeyTag": None}
    for key in dnskeys:
        if not key.get("isZoneKey") or key.get("isRevoked") or key.get("protocol") != 3:
            continue
        if key["keyTag"] != ds_record["keyTag"] or key["algorithm"] != ds_record["algorithm"]:
            continue
        computed = compute_ds_digest(domain, key, dt)
        if hmac.compare_digest(computed, ds_record["digest"]):
            return {"matched": True, "reason": "ok", "matchedKeyTag": key["keyTag"]}
    return {"matched": False, "reason": "no_matching_active_zone_key", "matchedKeyTag": None}


def parse_dnssec_timestamp_ms(raw: str) -> int:
    if not isinstance(raw, str):
        raise ValueError("timestamp must be a string")
    if re.fullmatch(r"\d{14}", raw):
        dt = datetime.datetime(
            int(raw[0:4]), int(raw[4:6]), int(raw[6:8]),
            int(raw[8:10]), int(raw[10:12]), int(raw[12:14]),
            tzinfo=datetime.timezone.utc,
        )
        return int(dt.timestamp() * 1000)
    if re.fullmatch(r"\d{9,11}", raw):
        return int(raw) * 1000
    raise ValueError(f"unrecognized RRSIG timestamp: {raw!r}")


def parse_rrsig_rdata(data: str, now_ms: int) -> dict[str, Any]:
    if not isinstance(data, str):
        raise ValueError("RRSIG rdata must be a string")
    toks = data.strip().split()
    if len(toks) < 9:
        raise ValueError("malformed RRSIG rdata")
    exp_ms = parse_dnssec_timestamp_ms(toks[4])
    inc_ms = parse_dnssec_timestamp_ms(toks[5])
    if inc_ms > exp_ms:
        invalid_window = True
    else:
        invalid_window = False
    hours_remaining = round((exp_ms - now_ms) / 3_600_000.0, 1)
    return {
        "typeCovered": toks[0].upper(),
        "algorithm": int(toks[1]),
        "keyTag": int(toks[6]),
        "signerName": normalize_domain(toks[7]),
        "inceptionMs": inc_ms,
        "expirationMs": exp_ms,
        "hoursRemaining": hours_remaining,
        "isExpired": exp_ms <= now_ms,
        "isNotYetValid": inc_ms > now_ms,
        "invalidWindow": invalid_window,
    }


def parse_nsec3param_rdata(data: str) -> dict[str, Any]:
    """RFC 5155 / RFC 9276 NSEC3PARAM inspector (flags opt-out bit 0x01 & iterations > 0)."""
    if not isinstance(data, str):
        raise ValueError("NSEC3PARAM rdata must be a string")
    toks = data.strip().split()
    if len(toks) != 4:
        raise ValueError("malformed NSEC3PARAM rdata")
    if not (toks[0].isdigit() and toks[1].isdigit() and toks[2].isdigit()):
        raise ValueError("NSEC3PARAM hashAlg/flags/iterations must be unsigned integers")
    hash_alg, flags, iterations = int(toks[0]), int(toks[1]), int(toks[2])
    salt = toks[3]
    if salt != "-" and (not _HEX_RE.match(salt) or len(salt) % 2 != 0):
        raise ValueError("invalid NSEC3PARAM salt")
    return {
        "hashAlgorithm": hash_alg,
        "flags": flags,
        "optOut": (flags & 0x01) != 0,
        "iterations": iterations,
        "salt": "" if salt == "-" else salt.upper(),
        "rfc9276HighIterations": iterations > 0,
    }


def filter_owner_rrs(answers: list[dict[str, Any]], expected_owner: str, rr_type: int) -> list[str]:
    """Strictly retain only RRs whose owner name matches expected_owner (prevents CNAME contamination)."""
    want = normalize_domain(expected_owner)
    out: list[str] = []
    for rr in answers:
        if not isinstance(rr, dict):
            continue
        if rr.get("type") != rr_type:
            continue
        name = str(rr.get("name") or "").strip().lower().rstrip(".")
        if name != want:
            continue
        data = rr.get("data")
        if isinstance(data, str) and data.strip():
            out.append(data.strip())
    return out
