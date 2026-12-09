"""Compare two stored TLS scans for the same asset using only stored evidence."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ComparisonRow:
    """Single compared field or assessment dimension between baseline and target scan."""

    attribute: str
    baseline_value: str
    target_value: str
    change_status: str  # Changed | Unchanged | Added | Removed | Unknown
    notes: str


def _fmt_val(val: Any) -> str | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return "Yes" if val else "No"
    return str(val)


def _classify_change(old_val: str | None, new_val: str | None) -> tuple[str, str]:
    """Classify difference strictly without claiming unverified improvement."""
    if old_val is None and new_val is None:
        return "Unknown", "Field was not observed in either scan."
    if old_val is None and new_val is not None:
        return "Added", "Newly observed in the later scan; previously missing or unobserved."
    if old_val is not None and new_val is None:
        return "Removed", "Observed in the baseline scan, but missing or unobserved in the target scan."
    if old_val == new_val:
        return "Unchanged", "Stored evidence matches across both scans."
    return "Changed", "Observed value differs between the two scans."


def compare_scans(baseline_scan: dict[str, Any], target_scan: dict[str, Any]) -> dict[str, Any]:
    """Compare two scans for the same asset and summarize observed deltas honestly."""
    fields = [
        ("TLS Handshake Succeeded", _fmt_val(baseline_scan.get("tls_success")), _fmt_val(target_scan.get("tls_success"))),
        ("TLS Protocol Version", _fmt_val(baseline_scan.get("tls_version")), _fmt_val(target_scan.get("tls_version"))),
        ("Negotiated Cipher Suite", _fmt_val(baseline_scan.get("cipher_suite")), _fmt_val(target_scan.get("cipher_suite"))),
        ("Hybrid Probe Outcome", _fmt_val(baseline_scan.get("hybrid_probe_status")), _fmt_val(target_scan.get("hybrid_probe_status"))),
        ("Observed Key-Exchange Group", _fmt_val(baseline_scan.get("hybrid_observed_group")), _fmt_val(target_scan.get("hybrid_observed_group"))),
        ("Certificate Chain Verified", _fmt_val(baseline_scan.get("cert_chain_verified")), _fmt_val(target_scan.get("cert_chain_verified"))),
        ("Certificate Hostname/SAN Verified", _fmt_val(baseline_scan.get("cert_hostname_verified")), _fmt_val(target_scan.get("cert_hostname_verified"))),
        ("Certificate Overall Verified", _fmt_val(baseline_scan.get("cert_verified")), _fmt_val(target_scan.get("cert_verified"))),
        ("Certificate Subject", _fmt_val(baseline_scan.get("cert_subject")), _fmt_val(target_scan.get("cert_subject"))),
        ("Certificate Public Key", _fmt_cert_pk(baseline_scan), _fmt_cert_pk(target_scan)),
        ("Certificate Signature Alg", _fmt_val(baseline_scan.get("cert_signature_alg")), _fmt_val(target_scan.get("cert_signature_alg"))),
        ("Certificate Days Until Expiry", _fmt_val(baseline_scan.get("cert_days_until_expiry")), _fmt_val(target_scan.get("cert_days_until_expiry"))),
        ("Assessment Completeness", _fmt_val(baseline_scan.get("overall_completeness")), _fmt_val(target_scan.get("overall_completeness"))),
    ]

    rows: list[ComparisonRow] = []
    counts = {"Changed": 0, "Unchanged": 0, "Added": 0, "Removed": 0, "Unknown": 0}

    for label, old_v, new_v in fields:
        status, note = _classify_change(old_v, new_v)
        # Provide factual evidence note for hybrid transitions without assuming organization-wide PQC safety
        if label == "Hybrid Probe Outcome" and status == "Changed":
            if old_v == "Classical group negotiated" and new_v == "Hybrid group confirmed":
                note = "Stored probe evidence shifted from classical key exchange to confirmed hybrid group in the target scan."
            elif new_v in {"Probe unavailable", "Inconclusive"}:
                note = "Target scan did not confirm key exchange; do not infer regression or improvement without a conclusive probe."

        counts[status] += 1
        rows.append(
            ComparisonRow(
                attribute=label,
                baseline_value=old_v if old_v is not None else "Unknown / Not observed",
                target_value=new_v if new_v is not None else "Unknown / Not observed",
                change_status=status,
                notes=note,
            )
        )

    # Also compare domain findings by category when present
    base_findings = {f["category"]: f for f in baseline_scan.get("findings", [])}
    targ_findings = {f["category"]: f for f in target_scan.get("findings", [])}
    all_cats = list(dict.fromkeys([*base_findings.keys(), *targ_findings.keys()]))
    finding_rows: list[ComparisonRow] = []

    for cat in all_cats:
        bf = base_findings.get(cat)
        tf = targ_findings.get(cat)
        b_txt = f"{bf['status']} ({bf['confidence']})" if bf else None
        t_txt = f"{tf['status']} ({tf['confidence']})" if tf else None
        status, note = _classify_change(b_txt, t_txt)
        finding_rows.append(
            ComparisonRow(
                attribute=cat,
                baseline_value=b_txt or "Not present",
                target_value=t_txt or "Not present",
                change_status=status,
                notes=note,
            )
        )

    return {
        "rows": rows,
        "finding_rows": finding_rows,
        "counts": counts,
    }


def _fmt_cert_pk(scan: dict[str, Any]) -> str | None:
    pk_type = scan.get("cert_pubkey_type")
    pk_bits = scan.get("cert_pubkey_bits")
    if not pk_type:
        return None
    return f"{pk_type} ({pk_bits}-bit)" if pk_bits else str(pk_type)
