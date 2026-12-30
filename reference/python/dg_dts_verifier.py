#!/usr/bin/env python3
"""
DG-DTS v1.0-draft Independent Clean-Room Python 3 Reference Verifier.

Zero external dependencies (Python stdlib only), zero network access, zero telemetry.
Demonstrates cross-language interoperability alongside the Node.js reference engine
by verifying all 22 normative RFC 2606 conformance vectors AND validating every
output strictly against dg-dts-assessment.schema.json (Draft 2020-12 subset).

Usage:
  python3 dg_dts_verifier.py --vectors ../../conformance/vectors.json --schema ../../schema/dg-dts-assessment.schema.json
  python3 dg_dts_verifier.py --input assessment_input.json
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import pathlib
import re
import sys
from typing import Any

SCORING_ENGINE_VERSION = "1.0.0-dg-dts-draft"
STANDARD_NAME = "DG-DTS v1.0-draft (Dexmond Global DNS Trust Standard)"
SCOPE_DISCLAIMER = (
    "DNSSEC authenticates DNS origin and integrity. It does not encrypt DNS queries "
    "(use DoT/DoH/TLS) and does not protect against every DNS attack (e.g., DDoS, "
    "registrar account takeover, or compromised authoritative endpoints)."
)

MODERN_ALGORITHMS = frozenset({13, 14, 15, 16})  # ECDSAP256/384, ED25519, ED448
ACCEPTABLE_ALGORITHMS = frozenset({8})  # RSASHA256 (IANA RECOMMENDED)
NOT_RECOMMENDED_ALGORITHMS = frozenset({10})  # RSASHA512 (IANA NOT RECOMMENDED)
DEPRECATED_ALGORITHMS = frozenset({1, 3, 5, 6, 7, 12})  # RFC 9905 / RFC 9906
CRITICAL_ALGORITHMS = frozenset({1, 3, 6, 7, 12})
VALID_DS_DIGESTS = frozenset({1, 2, 3, 4})
RECOMMENDED_DS_DIGESTS = frozenset({2, 4})
CRITICAL_DS_DIGESTS = frozenset({3})  # GOST R 34.11-94 (RFC 9906)

ASSURANCE_LEVELS = {
    0: {"level": 0, "code": "LEVEL_0_UNASSESSED", "label": "Unassessed", "isRegulatoryCertification": False},
    1: {"level": 1, "code": "LEVEL_1_DNSSEC_OBSERVED", "label": "DNSSEC Observed", "isRegulatoryCertification": False},
    2: {"level": 2, "code": "LEVEL_2_DNSSEC_VALIDATED", "label": "DNSSEC Validated", "isRegulatoryCertification": False},
    3: {"level": 3, "code": "LEVEL_3_CONTINUOUSLY_MONITORED", "label": "Continuously Monitored", "isRegulatoryCertification": False},
    4: {"level": 4, "code": "LEVEL_4_OPERATIONALLY_ASSURED", "label": "Operationally Assured", "isRegulatoryCertification": False},
    5: {"level": 5, "code": "LEVEL_5_INDEPENDENTLY_VERIFIED", "label": "Independently Verified", "isRegulatoryCertification": False},
}

HEX64_RE = re.compile(r"^[a-fA-F0-9]{64}$")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


def js_round(val: float) -> int:
    """Match JavaScript Math.round() semantics (half toward +Infinity)."""
    return int(math.floor(val + 0.5))


def clamp(val: float) -> int:
    return max(0, min(100, js_round(val)))


def avg_defined(values: list[int | None]) -> int | None:
    nums = [v for v in values if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)]
    if not nums:
        return None
    return js_round(sum(nums) / len(nums))


def score_boolean_checks(checks: list[bool]) -> int | None:
    if not checks:
        return None
    return js_round((sum(1 for c in checks if c) / len(checks)) * 100)


def parse_iso_ms(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    raw = value.replace("Z", "+00:00")
    try:
        dt = datetime.datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp() * 1000.0
    except ValueError:
        return None


def format_iso_ms(now_ms: float) -> str:
    dt = datetime.datetime.fromtimestamp(now_ms / 1000.0, tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def verify_independent_audit_record(audit: Any, now_ms: float) -> bool:
    if not isinstance(audit, dict):
        return False
    name = audit.get("auditorName")
    digest = audit.get("evidenceDigestSha256")
    if not isinstance(name, str) or len(name.strip()) < 2:
        return False
    if not isinstance(digest, str) or not HEX64_RE.match(digest):
        return False
    if audit.get("independentFromDexmond") is not True:
        return False
    expires_ms = parse_iso_ms(audit.get("validUntilIso"))
    issued_ms = parse_iso_ms(audit.get("issuedAtIso"))
    if expires_ms is None or expires_ms <= now_ms:
        return False
    if issued_ms is None or issued_ms > now_ms:
        return False
    return True


def build_unassessed(now_ms: float, reason: str) -> dict[str, Any]:
    return {
        "standard": STANDARD_NAME,
        "scoringEngineVersion": SCORING_ENGINE_VERSION,
        "evaluatedAt": format_iso_ms(now_ms),
        "domain": None,
        "classification": "UNASSESSED",
        "authoritativeSigning": {"state": "UNKNOWN", "dnskeyCount": 0, "hasKskZskSeparation": False, "cdsPublished": False},
        "recursiveValidation": {"state": "UNKNOWN", "validatedResolvers": 0, "totalResolversChecked": 0},
        "scores": {
            "deployment": None,
            "cryptographicHygiene": None,
            "operationalReliability": None,
            "domainCoverage": None,
            "overallAssurance": None,
        },
        "dimensions": {
            "technical": {
                "deploymentCoverage": None,
                "chainOfTrust": None,
                "algorithmHygiene": None,
                "keyManagement": None,
                "signatureLifecycle": None,
                "delegationConsistency": None,
                "infrastructureResilience": None,
                "recursiveValidation": None,
            },
            "governance": {
                "operationalMonitoring": None,
                "incidentDetectionRecovery": None,
                "changeManagement": None,
                "evidenceAuditability": None,
            },
        },
        "assuranceLevel": dict(ASSURANCE_LEVELS[0]),
        "blockReasons": [reason],
        "isRegulatoryCertification": False,
        "scopeDisclaimer": SCOPE_DISCLAIMER,
    }


def _safe_int(val: Any) -> tuple[int, bool]:
    """Return (int_val, is_valid). Rejects bool, float, and non-numeric strings."""
    if val is None:
        return 0, True
    if isinstance(val, bool) or not isinstance(val, int):
        return 0, False
    return val, True


def evaluate_dns_trust_score(params: dict[str, Any], *, now_ms: float | None = None) -> dict[str, Any]:
    if now_ms is None:
        now_ms = datetime.datetime.now(tz=datetime.timezone.utc).timestamp() * 1000.0
    report = params.get("checkReport")
    if not isinstance(report, dict):
        return build_unassessed(now_ms, "No DNSSEC check report provided.")

    findings = report.get("findings") if isinstance(report.get("findings"), list) else []
    finding_codes = {f.get("code") for f in findings if isinstance(f, dict)}
    dnssec = report.get("dnssec") if isinstance(report.get("dnssec"), dict) else {}
    nameservers = report.get("nameservers") if isinstance(report.get("nameservers"), list) else []
    ns_count = len(nameservers)
    ds_count, ds_ok = _safe_int(dnssec.get("dsCount"))
    matched_ds_count, mds_ok = _safe_int(dnssec.get("matchedDsCount"))
    dnskey_count, dk_ok = _safe_int(dnssec.get("dnskeyCount"))
    validated_resolvers, vr_ok = _safe_int(dnssec.get("validatedByResolvers"))
    total_resolvers, tr_ok = _safe_int(dnssec.get("totalResolversChecked"))
    published_ds = dnssec.get("publishedDs") if isinstance(dnssec.get("publishedDs"), list) else []
    dnskeys = dnssec.get("dnskeys") if isinstance(dnssec.get("dnskeys"), list) else []
    # Fail closed: require explicit isZoneKey is True (never assume omitted isZoneKey is valid).
    active_zone_keys = [k for k in dnskeys if isinstance(k, dict) and k.get("isZoneKey") is True and k.get("isRevoked") is not True]

    invalid_counts = not (ds_ok and mds_ok and dk_ok and vr_ok and tr_ok)
    invalid_resolver_count = invalid_counts or validated_resolvers < 0 or total_resolvers < 0 or validated_resolvers > total_resolvers
    is_unreachable = report.get("status") == "UNREACHABLE" or "DOMAIN_NXDOMAIN" in finding_codes
    is_parent_signed_subdomain = (not is_unreachable) and ("NOT_ZONE_APEX" in finding_codes) and ds_count == 0 and dnskey_count == 0 and validated_resolvers > 0
    is_orphan_ds = (not is_unreachable) and ds_count > 0 and dnskey_count == 0
    is_broken = bool(
        {"DNSSEC_SERVFAIL", "DS_DNSKEY_MISMATCH", "DNSKEY_MISSING_AT_DNS_HOST", "RRSIG_EXPIRED", "RRSIG_NOT_YET_VALID", "RRSIG_INVALID_WINDOW"} & finding_codes
        or is_orphan_ds
        or (report.get("status") == "BROKEN" and not is_unreachable)
    )
    is_unsigned = (not is_unreachable) and (not is_broken) and (not invalid_resolver_count) and (not is_parent_signed_subdomain) and ds_count == 0 and dnskey_count == 0
    is_half_signed = (not is_unsigned) and (not invalid_resolver_count) and (not is_parent_signed_subdomain) and dnskey_count > 0 and ds_count == 0
    multi_vantage_validated = (
        (not is_unreachable)
        and (not is_broken)
        and (not invalid_resolver_count)
        and total_resolvers >= 2
        and validated_resolvers == total_resolvers
        and (matched_ds_count >= 1 or is_parent_signed_subdomain)
    )

    authoritative_signing = {
        "state": "UNKNOWN" if is_unreachable else ("PRESENT" if dnskey_count > 0 else "ABSENT"),
        "dnskeyCount": dnskey_count,
        "hasKskZskSeparation": any(k.get("role") == "KSK" for k in dnskeys) and any(k.get("role") == "ZSK" for k in dnskeys),
        "cdsPublished": bool(dnssec.get("cdsPublished")),
    }
    if is_unreachable or invalid_resolver_count:
        rv_state = "UNKNOWN"
    elif is_broken:
        rv_state = "FAILED_BOGUS"
    elif multi_vantage_validated:
        rv_state = "VALIDATING"
    elif validated_resolvers > 0:
        rv_state = "PARTIAL_DISAGREEMENT"
    elif is_unsigned:
        rv_state = "UNSIGNED_INSECURE"
    else:
        rv_state = "NOT_VALIDATING"
    recursive_validation = {
        "state": rv_state,
        "validatedResolvers": 0 if invalid_resolver_count else validated_resolvers,
        "totalResolversChecked": 0 if invalid_resolver_count else total_resolvers,
    }

    # --- Technical dimensions (1-8) ---
    deployment_coverage: int | None = None
    if not is_unreachable:
        if is_unsigned:
            deployment_coverage = 0
        elif is_half_signed:
            deployment_coverage = 40
        elif ds_count > 0 and dnskey_count == 0:
            deployment_coverage = 20
        elif multi_vantage_validated:
            deployment_coverage = 100
        elif matched_ds_count > 0:
            deployment_coverage = 70
        else:
            deployment_coverage = 30

    chain_of_trust: int | None = None
    if not is_unreachable:
        if is_unsigned:
            chain_of_trust = None
        elif is_broken or matched_ds_count == 0:
            chain_of_trust = 0
        elif "STALE_EXTRA_DS_PRESENT" in finding_codes:
            chain_of_trust = 80
        elif multi_vantage_validated:
            chain_of_trust = 100
        else:
            chain_of_trust = 65

    algorithm_hygiene: int | None = None
    has_disallowed_or_unknown_alg = False
    has_disallowed_or_unknown_ds = False
    if not is_unreachable and active_zone_keys:
        alg_score = 100
        has_deprecated = False
        has_critical = False
        has_not_recommended = False
        has_unknown = False
        has_modern = False
        for k in active_zone_keys:
            alg = int(k.get("algorithm") or 0)
            if alg in MODERN_ALGORITHMS:
                has_modern = True
            elif alg in ACCEPTABLE_ALGORITHMS:
                pass
            elif alg in NOT_RECOMMENDED_ALGORITHMS:
                has_not_recommended = True
            elif alg in DEPRECATED_ALGORITHMS:
                has_deprecated = True
                if alg in CRITICAL_ALGORITHMS:
                    has_critical = True
            else:
                has_unknown = True

        if has_critical:
            alg_score = 0
            has_disallowed_or_unknown_alg = True
        elif has_deprecated:
            alg_score -= 45
            has_disallowed_or_unknown_alg = True
        elif has_unknown:
            alg_score = min(alg_score, 40)
            has_disallowed_or_unknown_alg = True
        elif has_not_recommended and not has_modern:
            alg_score -= 25
        elif not has_modern:
            alg_score -= 10

        ds_digests = [int(d.get("digestType") or 0) for d in published_ds]
        if any(dt in CRITICAL_DS_DIGESTS for dt in ds_digests):
            alg_score = 0
            has_disallowed_or_unknown_ds = True
        elif any(dt not in VALID_DS_DIGESTS for dt in ds_digests):
            alg_score = min(alg_score, 40)
            has_disallowed_or_unknown_ds = True
        elif any(dt == 1 for dt in ds_digests):
            alg_score -= 25
            has_disallowed_or_unknown_ds = True
        elif ds_digests and not any(dt in RECOMMENDED_DS_DIGESTS for dt in ds_digests):
            alg_score -= 20
            has_disallowed_or_unknown_ds = True
        algorithm_hygiene = clamp(alg_score)

    key_management: int | None = None
    if not is_unreachable and dnskeys:
        km = 50
        if authoritative_signing["hasKskZskSeparation"]:
            km += 15
        elif any(k.get("flags") == 257 for k in dnskeys):
            km += 12
        if any(k.get("isRevoked") for k in dnskeys):
            km += 5
        if authoritative_signing["cdsPublished"]:
            km += 15
        if any(int(d.get("digestType") or 0) in (2, 4) for d in published_ds):
            km += 15
        if "STALE_EXTRA_DS_PRESENT" in finding_codes:
            km -= 15
        key_management = clamp(km)

    signature_lifecycle: int | None = None
    if not is_unreachable and not is_unsigned:
        raw_soonest = dnssec.get("soonestRrsigExpiryHours")
        soonest = float(raw_soonest) if isinstance(raw_soonest, (int, float)) and not isinstance(raw_soonest, bool) else None
        if {"RRSIG_EXPIRED", "RRSIG_NOT_YET_VALID", "RRSIG_INVALID_WINDOW"} & finding_codes:
            signature_lifecycle = 0
        elif "RRSIG_EXPIRING_IMMINENT" in finding_codes:
            signature_lifecycle = 20
        elif "RRSIG_EXPIRING_SOON" in finding_codes:
            signature_lifecycle = 60
        elif soonest is None:
            signature_lifecycle = None
        else:
            signature_lifecycle = 100 if soonest >= 72 else (85 if soonest >= 24 else 70)

    delegation_consistency: int | None = None
    if not is_unreachable:
        if is_unsigned:
            delegation_consistency = 70 if ns_count >= 2 else (40 if ns_count == 1 else 0)
        elif {"DNSKEY_MISSING_AT_DNS_HOST", "DS_DNSKEY_MISMATCH"} & finding_codes:
            delegation_consistency = 0
        elif is_half_signed:
            delegation_consistency = 35
        elif "STALE_EXTRA_DS_PRESENT" in finding_codes:
            delegation_consistency = 75
        elif matched_ds_count >= 1:
            delegation_consistency = 100
        else:
            delegation_consistency = 50

    infrastructure_resilience: int | None = None
    if not is_unreachable:
        res_score = 45 if ns_count >= 4 else (35 if ns_count >= 2 else (10 if ns_count == 1 else 0))
        res_score += 30 if total_resolvers >= 3 else (20 if total_resolvers >= 2 else (10 if total_resolvers == 1 else 0))
        if not ({"RESOLVER_SPLIT_CONSENSUS", "RESOLVER_QUORUM_INSUFFICIENT"} & finding_codes):
            res_score += 15
        attack_surface = params.get("attackSurface")
        if isinstance(attack_surface, dict) and attack_surface.get("authoritativeParity") == "CONSISTENT":
            res_score += 10
        infrastructure_resilience = clamp(res_score)

    recursive_validation_score: int | None = None
    if not is_unreachable:
        if invalid_resolver_count or is_broken:
            recursive_validation_score = 0
        elif is_unsigned:
            recursive_validation_score = None
        elif multi_vantage_validated:
            recursive_validation_score = 100
        elif total_resolvers > 0 and validated_resolvers > 0:
            recursive_validation_score = clamp((validated_resolvers / total_resolvers) * 80)
        else:
            recursive_validation_score = 0

    # --- Governance dimensions (9-12) ---
    gov = params.get("governance") if isinstance(params.get("governance"), dict) else None
    op_monitoring = score_boolean_checks([bool(gov.get(k)) for k in ("domainOwnershipVerified", "continuousMonitoringEnabled", "historicalStoreEnabled", "scanPolicyConfigured")]) if gov else None
    inc_recovery = score_boolean_checks([bool(gov.get(k)) for k in ("alertingConfigured", "escalationPolicyDefined", "incidentPlaybookAttested", "rollbackPlanDocumented")]) if gov else None
    chg_mgmt = score_boolean_checks([bool(gov.get(k)) for k in ("twoPersonApprovalEnforced", "preflightSafetyGateEnabled", "readOnlyByDefault", "keyRolloverProcedureDocumented")]) if gov else None
    ev_audit = score_boolean_checks([bool(gov.get(k)) for k in ("signedReceiptsEnabled", "immutableAuditLogEnabled", "retentionPolicyConfigured", "remediationEvidenceStored")]) if gov else None

    inv = params.get("inventoryCoverage")
    domain_coverage: int | None = None
    if isinstance(inv, dict) and float(inv.get("totalDeclaredOwnedCount") or 0) > 0:
        owned_total = float(inv["totalDeclaredOwnedCount"])
        protected_raw = inv.get("verifiedProtectedOwnedCount")
        if protected_raw is None:
            protected_raw = inv.get("ownedProtectedCount")
        if protected_raw is None:
            protected_raw = inv.get("verifiedOwnedCount")
        owned_protected = max(0.0, min(owned_total, float(protected_raw or 0)))
        domain_coverage = js_round((owned_protected / owned_total) * 100.0)
    elif not is_unreachable:
        domain_coverage = 100 if multi_vantage_validated else 0

    deployment_score = avg_defined([deployment_coverage, chain_of_trust, delegation_consistency])
    crypto_score = avg_defined([algorithm_hygiene, key_management, signature_lifecycle])
    ops_score = avg_defined([infrastructure_resilience, recursive_validation_score, op_monitoring, inc_recovery, chg_mgmt, ev_audit])

    overall_assurance: int | None = None
    if not is_unreachable:
        if is_unsigned:
            overall_assurance = 15
        else:
            tech_avg = avg_defined([deployment_score, crypto_score, avg_defined([infrastructure_resilience, recursive_validation_score])])
            gov_avg = avg_defined([op_monitoring, inc_recovery, chg_mgmt, ev_audit])
            if gov_avg is not None and tech_avg is not None:
                overall_assurance = js_round(tech_avg * 0.75 + gov_avg * 0.25)
            elif tech_avg is not None:
                overall_assurance = js_round(tech_avg * 0.85)
            if (is_broken or invalid_resolver_count) and overall_assurance is not None:
                overall_assurance = min(overall_assurance, 20)
            elif is_half_signed and overall_assurance is not None:
                overall_assurance = min(overall_assurance, 35)
            elif (not multi_vantage_validated) and overall_assurance is not None:
                overall_assurance = min(overall_assurance, 59)
            elif overall_assurance is not None and gov_avg is None:
                overall_assurance = min(overall_assurance, 85)

    independent_audit_valid = verify_independent_audit_record(params.get("independentAudit"), now_ms)
    meets_l1 = (not is_unreachable) and (dnskey_count > 0 or ds_count > 0)
    meets_l2 = meets_l1 and multi_vantage_validated and (not is_broken) and matched_ds_count >= 1 and (overall_assurance or 0) >= 60
    meets_l3 = meets_l2 and bool(gov and gov.get("domainOwnershipVerified") and gov.get("continuousMonitoringEnabled") and gov.get("historicalStoreEnabled") and gov.get("alertingConfigured"))
    meets_l4 = (
        meets_l3
        and bool(active_zone_keys)
        and (not has_disallowed_or_unknown_alg)
        and (not has_disallowed_or_unknown_ds)
        and ns_count >= 2
        and bool(
            gov
            and gov.get("twoPersonApprovalEnforced")
            and gov.get("rollbackPlanDocumented")
            and gov.get("incidentPlaybookAttested")
            and gov.get("immutableAuditLogEnabled")
            and gov.get("signedReceiptsEnabled")
        )
        and isinstance(signature_lifecycle, int)
        and signature_lifecycle >= 70
        and (domain_coverage is None or domain_coverage >= 90)
        and (overall_assurance or 0) >= 80
    )
    meets_l5 = meets_l4 and independent_audit_valid

    level = 5 if meets_l5 else (4 if meets_l4 else (3 if meets_l3 else (2 if meets_l2 else (1 if meets_l1 else 0))))

    if is_unreachable or invalid_resolver_count or is_parent_signed_subdomain:
        classification = "INDETERMINATE"
    elif is_broken:
        classification = "SIGNED_BROKEN"
    elif is_half_signed:
        classification = "SIGNED_NOT_VALIDATING"
    elif is_unsigned:
        classification = "UNSIGNED"
    elif multi_vantage_validated:
        classification = "SIGNED_VALIDATED"
    else:
        classification = "INDETERMINATE"

    block_reasons: list[str] = []
    if invalid_resolver_count:
        block_reasons.append("Invalid resolver validation count (validatedByResolvers > totalResolversChecked or negative) — failing closed.")
    if is_orphan_ds:
        block_reasons.append("Parent DS present with zero DNSKEY records at authoritative nameserver — classified SIGNED_BROKEN.")
    if is_unsigned:
        block_reasons.append("DNSSEC is not deployed (unsigned zone is not classified as broken).")
    if is_broken:
        block_reasons.append("Signed zone fails DNSSEC validation — overall assurance capped at <= 20.")
    if is_half_signed:
        block_reasons.append("DNSKEY present without matching parent DS — overall assurance capped at <= 35.")
    if has_disallowed_or_unknown_alg:
        block_reasons.append("Deprecated or unrecognized DNSKEY algorithm blocks LEVEL_4 (RFC 9904 / RFC 9905 / RFC 9906).")
    if has_disallowed_or_unknown_ds:
        block_reasons.append("Deprecated or unrecognized parent DS digest blocks LEVEL_4 (RFC 9904 / RFC 9905 / RFC 9906).")
    if gov is None:
        block_reasons.append("Governance dimensions (9–12) are UNATTESTED and cannot be inferred from public DNS.")
    if meets_l4 and not independent_audit_valid:
        block_reasons.append("Level 5 requires a valid unexpired independent third-party audit attestation (cryptographic signature verification required at control-plane layer).")

    return {
        "standard": STANDARD_NAME,
        "scoringEngineVersion": SCORING_ENGINE_VERSION,
        "evaluatedAt": format_iso_ms(now_ms),
        "domain": report.get("domain") or None,
        "classification": classification,
        "authoritativeSigning": authoritative_signing,
        "recursiveValidation": recursive_validation,
        "scores": {
            "deployment": deployment_score,
            "cryptographicHygiene": crypto_score,
            "operationalReliability": ops_score,
            "domainCoverage": domain_coverage,
            "overallAssurance": overall_assurance,
        },
        "dimensions": {
            "technical": {
                "deploymentCoverage": deployment_coverage,
                "chainOfTrust": chain_of_trust,
                "algorithmHygiene": algorithm_hygiene,
                "keyManagement": key_management,
                "signatureLifecycle": signature_lifecycle,
                "delegationConsistency": delegation_consistency,
                "infrastructureResilience": infrastructure_resilience,
                "recursiveValidation": recursive_validation_score,
            },
            "governance": {
                "operationalMonitoring": op_monitoring,
                "incidentDetectionRecovery": inc_recovery,
                "changeManagement": chg_mgmt,
                "evidenceAuditability": ev_audit,
            },
        },
        "assuranceLevel": dict(ASSURANCE_LEVELS[level]),
        "blockReasons": block_reasons,
        "isRegulatoryCertification": False,
        "scopeDisclaimer": SCOPE_DISCLAIMER,
    }


def _resolve_ref(root_schema: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported $ref: {ref}")
    cur: Any = root_schema
    for part in ref[2:].split("/"):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur if isinstance(cur, dict) else None


def validate_json_schema(root_schema: dict[str, Any], schema: dict[str, Any], value: Any, at: str = "$") -> list[str]:
    errs: list[str] = []
    if "$ref" in schema:
        target = _resolve_ref(root_schema, schema["$ref"])
        if target is None:
            return [f"{at}: unresolved $ref {schema['$ref']}"]
        return validate_json_schema(root_schema, target, value, at)
    if "const" in schema and value != schema["const"]:
        return [f"{at}: got {value!r}, expected const {schema['const']!r}"]
    if "enum" in schema and value not in schema["enum"]:
        return [f"{at}: value {value!r} not in enum"]
    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if value is None:
            actual = "null"
        elif isinstance(value, bool):
            actual = "boolean"
        elif isinstance(value, int):
            actual = "integer"
        elif isinstance(value, float):
            actual = "number"
        elif isinstance(value, str):
            actual = "string"
        elif isinstance(value, list):
            actual = "array"
        elif isinstance(value, dict):
            actual = "object"
        else:
            actual = type(value).__name__
        if actual not in allowed and not (actual == "integer" and "number" in allowed):
            return [f"{at}: type={actual}, expected={'|'.join(allowed)}"]
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append(f"{at}: len {len(value)} < {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{at}: {value!r} does not match {schema['pattern']}")
        if schema.get("format") == "date-time" and not ISO_DT_RE.match(value):
            errs.append(f"{at}: invalid ISO date-time {value!r}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append(f"{at}: {value} < min {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errs.append(f"{at}: {value} > max {schema['maximum']}")
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            errs.extend(validate_json_schema(root_schema, schema["items"], item, f"{at}[{i}]"))
    if isinstance(value, dict):
        for req_k in schema.get("required", []):
            if req_k not in value:
                errs.append(f"{at}: missing required property '{req_k}'")
        props = schema.get("properties", {})
        for k, v in value.items():
            if k in props:
                errs.extend(validate_json_schema(root_schema, props[k], v, f"{at}.{k}"))
            elif schema.get("additionalProperties") is False:
                errs.append(f"{at}: unexpected property '{k}'")
    return errs


def check_expectations(result: dict[str, Any], expect: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    failures = validate_json_schema(schema, schema, result)
    if result["classification"] != expect["classification"]:
        failures.append(f"classification={result['classification']} expected={expect['classification']}")
    if result["assuranceLevel"]["code"] != expect["assuranceLevelCode"]:
        failures.append(f"assuranceLevel.code={result['assuranceLevel']['code']} expected={expect['assuranceLevelCode']}")
    if result["assuranceLevel"]["level"] != expect["assuranceLevel"]:
        failures.append(f"assuranceLevel.level={result['assuranceLevel']['level']} expected={expect['assuranceLevel']}")
    if result["isRegulatoryCertification"] is not expect["isRegulatoryCertification"]:
        failures.append("isRegulatoryCertification mismatch")
    if result["assuranceLevel"]["isRegulatoryCertification"] is not False:
        failures.append("assuranceLevel.isRegulatoryCertification MUST be false")
    overall = result["scores"]["overallAssurance"]
    if "overallExact" in expect and overall != expect["overallExact"]:
        failures.append(f"overall={overall} expected={expect['overallExact']}")
    if "overallMax" in expect and not (isinstance(overall, int) and overall <= expect["overallMax"]):
        failures.append(f"overall={overall} expected <= {expect['overallMax']}")
    if "overallMin" in expect and not (isinstance(overall, int) and overall >= expect["overallMin"]):
        failures.append(f"overall={overall} expected >= {expect['overallMin']}")
    if "deploymentCoverageExact" in expect and result["dimensions"]["technical"]["deploymentCoverage"] != expect["deploymentCoverageExact"]:
        failures.append("deploymentCoverage mismatch")
    if "deploymentExact" in expect and result["scores"]["deployment"] != expect["deploymentExact"]:
        failures.append("deployment mismatch")
    if "chainOfTrustExact" in expect and result["dimensions"]["technical"]["chainOfTrust"] != expect["chainOfTrustExact"]:
        failures.append("chainOfTrust mismatch")
    if "algorithmHygieneExact" in expect and result["dimensions"]["technical"]["algorithmHygiene"] != expect["algorithmHygieneExact"]:
        failures.append("algorithmHygiene exact mismatch")
    if "algorithmHygieneMax" in expect:
        ah = result["dimensions"]["technical"]["algorithmHygiene"]
        if not (isinstance(ah, int) and ah <= expect["algorithmHygieneMax"]):
            failures.append(f"algorithmHygiene={ah} expected <= {expect['algorithmHygieneMax']}")
    if "signatureLifecycleExact" in expect and result["dimensions"]["technical"]["signatureLifecycle"] != expect["signatureLifecycleExact"]:
        failures.append("signatureLifecycle mismatch")
    if "domainCoverageExact" in expect and result["scores"]["domainCoverage"] != expect["domainCoverageExact"]:
        failures.append("domainCoverage mismatch")
    if "recursiveValidationState" in expect and result["recursiveValidation"]["state"] != expect["recursiveValidationState"]:
        failures.append("recursiveValidation.state mismatch")
    if expect.get("governanceAllNull"):
        for gk, gv in result["dimensions"]["governance"].items():
            if gv is not None:
                failures.append(f"governance.{gk}={gv} expected=None")
    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description="DG-DTS v1.0-draft clean-room Python 3 reference verifier.")
    ap.add_argument("--vectors", type=pathlib.Path, help="Path to vectors.json")
    ap.add_argument("--schema", type=pathlib.Path, help="Path to dg-dts-assessment.schema.json")
    ap.add_argument("--input", type=pathlib.Path, help="Evaluate a single JSON assessment input")
    args = ap.parse_args()

    if args.input:
        payload = json.loads(args.input.read_text(encoding="utf-8"))
        print(json.dumps(evaluate_dns_trust_score(payload), indent=2))
        return 0

    here = pathlib.Path(__file__).resolve().parent
    vec_path = args.vectors or (here / "vectors.json")
    schema_path = args.schema or (here / "dg-dts-assessment.schema.json")
    raw_vec = vec_path.read_bytes()
    vec_sha = hashlib.sha256(raw_vec).hexdigest()
    suite = json.loads(raw_vec.decode("utf-8"))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    now_ms = parse_iso_ms(suite["now_iso"])
    if now_ms is None:
        raise SystemExit("Invalid now_iso in vectors.json")

    failed = 0
    for vec in suite["vectors"]:
        res = evaluate_dns_trust_score(vec["input"], now_ms=now_ms)
        errs = check_expectations(res, vec["expect"], schema)
        if errs:
            failed += 1
            print(f"FAIL {vec['id']}: {'; '.join(errs)}", file=sys.stderr)
        else:
            print(f"PASS {vec['id']} ({res['classification']}, L{res['assuranceLevel']['level']}, overall={res['scores']['overallAssurance']})")

    print(f"SUMMARY lang=python suite={suite['suite_id']} engine={SCORING_ENGINE_VERSION} passed={len(suite['vectors']) - failed}/{len(suite['vectors'])} vectors_sha256={vec_sha}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
