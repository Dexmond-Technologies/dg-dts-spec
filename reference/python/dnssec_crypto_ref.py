#!/usr/bin/env python3
"""
DG-DTS (GT-DTS) Clean-Room Python 3 DNSSEC Cryptographic Record Verifier.

Zero external dependencies (Python stdlib only), zero network access, zero telemetry.
Covers:
- RFC 4034 / RFC 6840 §5.5 (DNSKEY, DS, Key Tag incl. Alg 1 special case, RRSIG fields/timestamps)
- RFC 4509 (SHA-256 DS), RFC 6605 (ECDSA P-256/P-384 lengths), RFC 8080 (Ed25519/Ed448 lengths)
- RFC 5011 (REVOKE flag 0x0080)
- RFC 5155 §3.1.2 (NSEC3 flags / Opt-Out) and §4.1.2 (NSEC3PARAM Flags MUST be 0)
- RFC 9276 (NSEC3 iterations=0 & empty salt guidance)
- Strict canonical owner-name filtering (prevents CNAME contamination)

NOTE:
- normalize_domain() intentionally enforces LDH hostname labels (excluding wildcard '*' and
  underscore labels such as '_dmarc') for apex/host delegation checks; root zone '.' is supported.
- Wire-level asymmetric RRSIG signature verification over canonical RRsets is NOT performed by
  this stdlib-only reference helper (no ECDSA/RSA/Ed25519 curve library in Python stdlib). Pair
  with validating resolvers (e.g., Unbound/Knot/BIND) for Layer 2.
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
    5: {"name": "RSASHA1", "status": "deprecated", "grade": "warn", "note": "RFC 9905 MUST NOT sign"},
    6: {"name": "DSA-NSEC3-SHA1", "status": "deprecated", "grade": "critical"},
    7: {"name": "RSASHA1-NSEC3-SHA1", "status": "deprecated", "grade": "critical", "note": "RFC 9905 MUST NOT sign"},
    8: {"name": "RSASHA256", "status": "recommended", "grade": "ok"},
    10: {"name": "RSASHA512", "status": "not_recommended", "grade": "warn"},
    12: {"name": "ECC-GOST", "status": "deprecated", "grade": "critical"},
    13: {"name": "ECDSAP256SHA256", "status": "recommended", "grade": "ok"},
    14: {"name": "ECDSAP384SHA384", "status": "recommended", "grade": "ok"},
    15: {"name": "ED25519", "status": "recommended", "grade": "ok"},
    16: {"name": "ED448", "status": "recommended", "grade": "ok"},
}

# Fixed raw public-key wire lengths (RFC 6605 / RFC 8080)
FIXED_PUBLIC_KEY_BYTES: dict[int, int] = {
    13: 64,
    14: 96,
    15: 32,
    16: 57,
}

# Fixed raw RRSIG signature wire lengths (RFC 6605 §4 / RFC 8080 §3)
FIXED_RRSIG_SIGNATURE_BYTES: dict[int, int] = {
    13: 64,
    14: 96,
    15: 64,
    16: 114,
}

DS_DIGEST_TYPES: dict[int, dict[str, Any]] = {
    1: {"name": "SHA-1", "hash_alg": "sha1", "status": "deprecated", "hex_len": 40},
    2: {"name": "SHA-256", "hash_alg": "sha256", "status": "recommended", "hex_len": 64},
    3: {"name": "GOST-R-34.11-94", "hash_alg": None, "status": "deprecated", "hex_len": 64},
    4: {"name": "SHA-384", "hash_alg": "sha384", "status": "recommended", "hex_len": 96},
}

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+\Z", re.ASCII)
_B64_RE = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\Z", re.ASCII)
_RRTYPE_RE = re.compile(r"^(?:TYPE([0-9]+)|[A-Z][A-Z0-9]{0,15})\Z", re.ASCII)
_TS_14_RE = re.compile(r"^[0-9]{14}\Z", re.ASCII)
_TS_EPOCH_RE = re.compile(r"^[0-9]{1,10}\Z", re.ASCII)

MAX_UINT32 = 0xFFFFFFFF


def _is_ascii_uint(tok: str) -> bool:
    return isinstance(tok, str) and len(tok) > 0 and tok.isascii() and tok.isdigit()


def _decode_canonical_b64(b64_str: str, label: str) -> bytes:
    if not b64_str or not _B64_RE.fullmatch(b64_str):
        raise ValueError(f"invalid {label} base64 format")
    try:
        raw = base64.b64decode(b64_str, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid {label} base64 encoding") from exc
    if not raw or base64.b64encode(raw).decode("ascii") != b64_str:
        raise ValueError(f"non-canonical or empty {label} base64")
    return raw


def normalize_domain(raw: str) -> str:
    """Normalize LDH FQDN (supports root '.'); rejects control chars and multiple trailing dots."""
    if not isinstance(raw, str):
        raise ValueError("domain must be a string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"control character in domain: {raw!r}")
    d = raw.strip().lower()
    if d == ".":
        return "."
    if d.endswith("."):
        d = d[:-1]
    if d.endswith("."):
        raise ValueError(f"multiple trailing dots in domain: {raw!r}")
    if not d or len(d) > 253:
        raise ValueError(f"invalid domain length: {raw!r}")
    labels = d.split(".")
    for lbl in labels:
        if not lbl or len(lbl) > 63 or not _LABEL_RE.fullmatch(lbl):
            raise ValueError(f"invalid DNS label {lbl!r} in {raw!r}")
    return d


def encode_owner_name_wire(domain: str) -> bytes:
    """RFC 4034 canonical lowercase uncompressed DNS wire format (root '.' -> b'\\x00')."""
    norm = normalize_domain(domain)
    if norm == ".":
        return b"\x00"
    parts = [len(lbl).to_bytes(1, "big") + lbl.encode("ascii") for lbl in norm.split(".")]
    return b"".join(parts) + b"\x00"


def get_algorithm_info(alg: int) -> dict[str, str]:
    return DNSSEC_ALGORITHMS.get(alg, {"name": f"UNKNOWN({alg})", "status": "unknown", "grade": "warn"})


def compute_key_tag(rdata_wire: bytes, algorithm: int | None = None) -> int:
    """RFC 4034 Appendix B (and RFC 6840 §5.5 correction to Appendix B.1 for Algorithm 1 RSAMD5)."""
    if not isinstance(rdata_wire, (bytes, bytearray)) or len(rdata_wire) < 4:
        raise ValueError("DNSKEY rdata_wire must be at least 4 bytes")
    alg = algorithm if algorithm is not None else rdata_wire[3]
    if alg == 1:
        # RFC 3110 RSA/MD5 key minimum: 4-byte header + >=1-byte exp len + >=1-byte exp + >=3-byte modulus
        if len(rdata_wire) < 9:
            raise ValueError("truncated Algorithm 1 (RSAMD5) DNSKEY rdata_wire (< 9 bytes)")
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
    if not (_is_ascii_uint(toks[0]) and _is_ascii_uint(toks[1]) and _is_ascii_uint(toks[2])):
        raise ValueError("DNSKEY flags/protocol/algorithm must be ASCII unsigned integers")
    flags, proto, alg = int(toks[0]), int(toks[1]), int(toks[2])
    if not (0 <= flags <= 65535):
        raise ValueError(f"invalid DNSKEY flags: {flags}")
    if proto != 3:
        raise ValueError(f"invalid DNSKEY protocol (must be 3): {proto}")
    if not (0 <= alg <= 255):
        raise ValueError(f"invalid DNSKEY algorithm: {alg}")
    pk_b64 = "".join(toks[3:])
    pk_bytes = _decode_canonical_b64(pk_b64, "DNSKEY public key")
    expected_len = FIXED_PUBLIC_KEY_BYTES.get(alg)
    if expected_len is not None and len(pk_bytes) != expected_len:
        raise ValueError(f"invalid public key length for algorithm {alg}: expected {expected_len}, got {len(pk_bytes)}")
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
    rdata_wire = dnskey.get("rdataWire")
    if not isinstance(rdata_wire, (bytes, bytearray)) or len(rdata_wire) < 4:
        raise ValueError("dnskey missing valid rdataWire")
    h = hashlib.new(meta["hash_alg"])
    h.update(encode_owner_name_wire(domain))
    h.update(rdata_wire)
    return h.hexdigest().upper()


def parse_ds_rdata(data: str) -> dict[str, Any]:
    if not isinstance(data, str):
        raise ValueError("DS rdata must be a string")
    toks = data.strip().split()
    if len(toks) < 4:
        raise ValueError("malformed DS rdata")
    if not (_is_ascii_uint(toks[0]) and _is_ascii_uint(toks[1]) and _is_ascii_uint(toks[2])):
        raise ValueError("DS keyTag/algorithm/digestType must be ASCII unsigned integers")
    key_tag, alg, dt = int(toks[0]), int(toks[1]), int(toks[2])
    if not (0 <= key_tag <= 65535 and 0 <= alg <= 255 and 0 <= dt <= 255):
        raise ValueError("DS integer field out of range")
    digest = "".join(toks[3:]).upper()
    if not digest or not _HEX_RE.fullmatch(digest) or len(digest) % 2 != 0:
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
    dt = ds_record.get("digestType")
    raw_digest = ds_record.get("digest")
    if type(dt) is not int or not isinstance(raw_digest, str) or not _HEX_RE.fullmatch(raw_digest):
        return {"matched": False, "reason": "invalid_ds_record", "matchedKeyTag": None}
    ds_digest = raw_digest.upper()
    meta = DS_DIGEST_TYPES.get(dt)
    if not meta or not meta["hash_alg"]:
        return {"matched": False, "reason": f"digest_type_unsupported:{dt}", "matchedKeyTag": None}
    for key in dnskeys:
        if not isinstance(key, dict):
            continue
        if not key.get("isZoneKey") or key.get("isRevoked") or key.get("protocol") != 3:
            continue
        if not isinstance(key.get("rdataWire"), (bytes, bytearray)):
            continue
        if type(key.get("keyTag")) is not int or type(key.get("algorithm")) is not int:
            continue
        if key.get("keyTag") != ds_record.get("keyTag") or key.get("algorithm") != ds_record.get("algorithm"):
            continue
        computed = compute_ds_digest(domain, key, dt)
        if hmac.compare_digest(computed, ds_digest):
            return {"matched": True, "reason": "ok", "matchedKeyTag": key["keyTag"]}
    return {"matched": False, "reason": "no_matching_active_zone_key", "matchedKeyTag": None}


def parse_dnssec_timestamp_ms(raw: str) -> int:
    if not isinstance(raw, str):
        raise ValueError("timestamp must be a string")
    if _TS_14_RE.fullmatch(raw):
        dt = datetime.datetime(
            int(raw[0:4]), int(raw[4:6]), int(raw[6:8]),
            int(raw[8:10]), int(raw[10:12]), int(raw[12:14]),
            tzinfo=datetime.timezone.utc,
        )
        return int(dt.timestamp() * 1000)
    if _TS_EPOCH_RE.fullmatch(raw):
        epoch = int(raw)
        if epoch > MAX_UINT32:
            raise ValueError(f"RRSIG epoch timestamp exceeds uint32: {epoch}")
        return epoch * 1000
    raise ValueError(f"unrecognized RRSIG timestamp: {raw!r}")


def parse_rrsig_rdata(data: str, now_ms: int) -> dict[str, Any]:
    if not isinstance(data, str):
        raise ValueError("RRSIG rdata must be a string")
    if type(now_ms) is not int:
        raise ValueError("now_ms must be an integer")
    toks = data.strip().split()
    if len(toks) < 9:
        raise ValueError("malformed RRSIG rdata")
    type_covered = toks[0].upper()
    rrtype_m = _RRTYPE_RE.fullmatch(type_covered)
    if not rrtype_m:
        raise ValueError(f"invalid RRSIG typeCovered: {toks[0]!r}")
    if rrtype_m.group(1) is not None and int(rrtype_m.group(1)) > 65535:
        raise ValueError(f"invalid RRSIG TYPE code (>65535): {toks[0]!r}")
    if not (_is_ascii_uint(toks[1]) and _is_ascii_uint(toks[2]) and _is_ascii_uint(toks[3]) and _is_ascii_uint(toks[6])):
        raise ValueError("RRSIG algorithm/labels/originalTTL/keyTag must be ASCII unsigned integers")
    alg, labels, orig_ttl, key_tag = int(toks[1]), int(toks[2]), int(toks[3]), int(toks[6])
    if not (0 <= alg <= 255):
        raise ValueError(f"invalid RRSIG algorithm: {alg}")
    if not (0 <= labels <= 127):
        raise ValueError(f"invalid RRSIG labels: {labels}")
    if not (0 <= orig_ttl <= MAX_UINT32):
        raise ValueError(f"invalid RRSIG originalTTL: {orig_ttl}")
    if not (0 <= key_tag <= 65535):
        raise ValueError(f"invalid RRSIG keyTag: {key_tag}")
    exp_ms = parse_dnssec_timestamp_ms(toks[4])
    inc_ms = parse_dnssec_timestamp_ms(toks[5])
    signer = normalize_domain(toks[7])
    sig_b64 = "".join(toks[8:])
    sig_bytes = _decode_canonical_b64(sig_b64, "RRSIG signature")
    expected_sig_len = FIXED_RRSIG_SIGNATURE_BYTES.get(alg)
    if expected_sig_len is not None and len(sig_bytes) != expected_sig_len:
        raise ValueError(f"invalid RRSIG signature length for algorithm {alg}: expected {expected_sig_len}, got {len(sig_bytes)}")
    invalid_window = inc_ms >= exp_ms
    hours_remaining = round((exp_ms - now_ms) / 3_600_000.0, 1)
    return {
        "typeCovered": type_covered,
        "algorithm": alg,
        "labels": labels,
        "originalTTL": orig_ttl,
        "keyTag": key_tag,
        "signerName": signer,
        "signatureBytes": len(sig_bytes),
        "inceptionMs": inc_ms,
        "expirationMs": exp_ms,
        "hoursRemaining": hours_remaining,
        "isExpired": exp_ms <= now_ms,
        "isNotYetValid": inc_ms > now_ms,
        "invalidWindow": invalid_window,
    }


def parse_nsec3_flags(flags: int) -> dict[str, Any]:
    """RFC 5155 §3.1.2 NSEC3 (RR type 50) Flags parser — Opt-Out is bit 0x01 on NSEC3 only."""
    if type(flags) is not int or not (0 <= flags <= 255):
        raise ValueError(f"invalid NSEC3 flags: {flags!r}")
    return {
        "flags": flags,
        "optOut": (flags & 0x01) != 0,
        "reservedFlagsSet": (flags & 0xFE) != 0,
    }


def parse_nsec3param_rdata(data: str) -> dict[str, Any]:
    """RFC 5155 §4.1.2 / RFC 9276 NSEC3PARAM (RR type 51) inspector.

    Per RFC 5155 §4.1.2, Flags MUST be 0 on NSEC3PARAM (Opt-Out does NOT exist on NSEC3PARAM);
    records with non-zero Flags MUST be ignored (mustIgnore=True).
    """
    if not isinstance(data, str):
        raise ValueError("NSEC3PARAM rdata must be a string")
    toks = data.strip().split()
    if len(toks) != 4:
        raise ValueError("malformed NSEC3PARAM rdata")
    if not (_is_ascii_uint(toks[0]) and _is_ascii_uint(toks[1]) and _is_ascii_uint(toks[2])):
        raise ValueError("NSEC3PARAM hashAlg/flags/iterations must be ASCII unsigned integers")
    hash_alg, flags, iterations = int(toks[0]), int(toks[1]), int(toks[2])
    if not (0 <= hash_alg <= 255):
        raise ValueError(f"invalid NSEC3PARAM hashAlgorithm: {hash_alg}")
    if not (0 <= flags <= 255):
        raise ValueError(f"invalid NSEC3PARAM flags: {flags}")
    if not (0 <= iterations <= 65535):
        raise ValueError(f"invalid NSEC3PARAM iterations: {iterations}")
    salt = toks[3]
    if salt != "-" and (not _HEX_RE.fullmatch(salt) or len(salt) % 2 != 0 or len(salt) > 510):
        raise ValueError("invalid NSEC3PARAM salt (must be '-' or even hex <= 255 bytes)")
    return {
        "hashAlgorithm": hash_alg,
        "flags": flags,
        "mustIgnore": flags != 0,
        "iterations": iterations,
        "salt": "" if salt == "-" else salt.upper(),
        "rfc9276HighIterations": iterations > 0,
        "rfc9276HasSalt": salt != "-",
    }


def filter_owner_rrs(answers: list[dict[str, Any]], expected_owner: str, rr_type: int) -> list[str]:
    """Strictly retain only RRs whose owner name matches expected_owner (prevents CNAME contamination)."""
    if type(rr_type) is not int:
        raise ValueError("rr_type must be an integer")
    want = normalize_domain(expected_owner)
    out: list[str] = []
    for rr in answers:
        if not isinstance(rr, dict):
            continue
        if type(rr.get("type")) is not int or rr.get("type") != rr_type:
            continue
        raw_name = rr.get("name")
        if not isinstance(raw_name, str):
            continue
        try:
            name = normalize_domain(raw_name)
        except ValueError:
            continue
        if name != want:
            continue
        data = rr.get("data")
        if isinstance(data, str) and data.strip():
            out.append(data.strip())
    return out
