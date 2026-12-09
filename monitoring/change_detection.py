"""Cryptographic change detection engine and certificate expiry evaluator for consecutive TLS scans."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from core.validation import ValidationError
from storage.models import ScanResult

TLS_PROTOCOL_RANK = {
    "SSLv2": 0,
    "SSLv3": 1,
    "TLSv1": 2,
    "TLSv1.0": 2,
    "TLSv1.1": 3,
    "TLSv1.2": 4,
    "TLSv1.3": 5,
}

EXPIRY_THRESHOLDS: tuple[tuple[int, str, str], ...] = (
    (-1, "Expired", "Critical"),
    (7, "7 days", "High"),
    (14, "14 days", "Medium"),
    (30, "30 days", "Medium"),
)


@dataclass(frozen=True)
class DetectedChange:
    """Structured cryptographic delta and risk classification between two successful scans."""

    property_name: str
    previous_value: str
    current_value: str
    change_type: str  # Changed | Unchanged | Added | Removed | Unknown
    severity: str  # Critical | High | Medium | Informational | Unknown
    confidence: str  # Confirmed | Partial | Inferred | Unknown
    alert_type: str | None  # None if Unchanged or no alert needed
    title: str
    description: str
    evidence: str
    reasoning: str


def _norm_val(val: Any) -> str | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return "Yes" if val else "No"
    if isinstance(val, datetime):
        return val.strftime("%Y-%m-%d")
    return str(val)


def _classify_delta_type(old_v: str | None, new_v: str | None) -> str:
    if old_v is None and new_v is None:
        return "Unknown"
    if old_v is None and new_v is not None:
        return "Added"
    if old_v is not None and new_v is None:
        return "Removed"
    if old_v == new_v:
        return "Unchanged"
    return "Changed"


def _tls_rank(ver: str | None) -> int | None:
    if not ver:
        return None
    return TLS_PROTOCOL_RANK.get(ver.strip())


def detect_scan_changes(baseline: ScanResult, current: ScanResult) -> list[DetectedChange]:
    """Compare two consecutive successful TLS scans of the SAME asset and classify changes.

    Raises ValidationError if scans belong to different assets.
    Returns [] if either scan failed TLS handshake (never uses failed scans as baselines).
    """
    if baseline.asset_id != current.asset_id:
        raise ValidationError(
            "Cannot compare scans belonging to different assets.",
            field="asset_id",
        )
    if baseline.id == current.id:
        return []
    if not baseline.tls_success or not current.tls_success:
        return []

    changes: list[DetectedChange] = []

    def _record_unknown(prop: str, old_s: str | None, new_s: str | None, reason: str) -> None:
        changes.append(
            DetectedChange(
                property_name=prop,
                previous_value=old_s or "Unknown",
                current_value=new_s or "Unknown",
                change_type="Unknown",
                severity="Unknown",
                confidence="Unknown",
                alert_type=None,
                title=f"Insufficient evidence for {prop}",
                description=reason,
                evidence=f"Scan #{baseline.id}: {old_s or 'Unknown'} -> Scan #{current.id}: {new_s or 'Unknown'}.",
                reasoning=reason,
            )
        )

    # 1. TLS protocol version
    old_tls, new_tls = _norm_val(baseline.tls_version), _norm_val(current.tls_version)
    delta = _classify_delta_type(old_tls, new_tls)
    if delta == "Changed":
        r_old, r_new = _tls_rank(old_tls), _tls_rank(new_tls)
        if r_old is not None and r_new is not None and r_new < r_old:
            sev = "Critical"
            atype = "tls_downgrade"
            title = f"Confirmed TLS protocol downgrade ({old_tls} -> {new_tls})"
            reasoning = "Negotiated TLS protocol version decreased compared to prior baseline."
        else:
            sev = "Informational"
            atype = "tls_protocol_upgrade"
            title = f"TLS protocol version changed ({old_tls} -> {new_tls})"
            reasoning = "Negotiated TLS protocol version changed without observed protocol downgrade."
        changes.append(
            DetectedChange(
                property_name="tls_version",
                previous_value=old_tls,
                current_value=new_tls,
                change_type="Changed",
                severity=sev,
                confidence="Confirmed",
                alert_type=atype,
                title=title,
                description=f"TLS protocol changed from {old_tls} (Scan #{baseline.id}) to {new_tls} (Scan #{current.id}).",
                evidence=f"tls_version: {old_tls} -> {new_tls}",
                reasoning=reasoning,
            )
        )
    elif delta in {"Added", "Removed"}:
        _record_unknown("tls_version", old_tls, new_tls, "TLS version missing in one scan; cannot confirm change.")

    # 2. Negotiated cipher suite
    old_cs, new_cs = _norm_val(baseline.cipher_suite), _norm_val(current.cipher_suite)
    delta = _classify_delta_type(old_cs, new_cs)
    if delta == "Changed":
        old_bits = baseline.cipher_bits or 0
        new_bits = current.cipher_bits or 0
        if old_bits and new_bits and new_bits < old_bits:
            sev = "High"
            reasoning = f"Negotiated cipher key width decreased ({old_bits}-bit -> {new_bits}-bit)."
        else:
            sev = "Medium"
            reasoning = "Negotiated cipher suite changed between consecutive successful scans."
        changes.append(
            DetectedChange(
                property_name="cipher_suite",
                previous_value=old_cs,
                current_value=new_cs,
                change_type="Changed",
                severity=sev,
                confidence="Confirmed",
                alert_type="cipher_suite_change",
                title=f"Negotiated cipher suite changed ({old_cs} -> {new_cs})",
                description=f"Cipher suite shifted from {old_cs} to {new_cs}.",
                evidence=f"cipher_suite: {old_cs} ({baseline.cipher_bits}-bit) -> {new_cs} ({current.cipher_bits}-bit)",
                reasoning=reasoning,
            )
        )
    elif delta in {"Added", "Removed"}:
        _record_unknown("cipher_suite", old_cs, new_cs, "Cipher suite unavailable in one scan.")

    # 3 & 4. Certificate public-key algorithm & size
    old_pk, new_pk = _norm_val(baseline.cert_pubkey_type), _norm_val(current.cert_pubkey_type)
    old_bits, new_bits = baseline.cert_pubkey_bits, current.cert_pubkey_bits
    if old_pk and new_pk and old_pk != new_pk:
        changes.append(
            DetectedChange(
                property_name="cert_pubkey_type",
                previous_value=old_pk,
                current_value=new_pk,
                change_type="Changed",
                severity="High",
                confidence="Confirmed",
                alert_type="cert_algorithm_change",
                title=f"Certificate public-key algorithm changed ({old_pk} -> {new_pk})",
                description=f"Leaf certificate public-key algorithm changed from {old_pk} to {new_pk}.",
                evidence=f"cert_pubkey_type: {old_pk} -> {new_pk}",
                reasoning="Unexpected change in endpoint certificate public-key algorithm requires verification.",
            )
        )
    elif (old_pk is None) != (new_pk is None):
        _record_unknown("cert_pubkey_type", old_pk, new_pk, "Certificate public-key algorithm unavailable in one scan.")

    if old_bits is not None and new_bits is not None and old_bits != new_bits:
        is_smaller = new_bits < old_bits
        changes.append(
            DetectedChange(
                property_name="cert_pubkey_bits",
                previous_value=str(old_bits),
                current_value=str(new_bits),
                change_type="Changed",
                severity="High" if is_smaller else "Informational",
                confidence="Confirmed",
                alert_type="cert_key_size_regression" if is_smaller else "cert_key_size_change",
                title=f"Certificate key size changed ({old_bits}-bit -> {new_bits}-bit)",
                description=f"Leaf certificate public-key size changed from {old_bits} to {new_bits} bits.",
                evidence=f"cert_pubkey_bits: {old_bits} -> {new_bits}",
                reasoning=(
                    "Public-key bit length decreased compared to prior baseline."
                    if is_smaller
                    else "Public-key bit length increased without key-size regression."
                ),
            )
        )

    # 5. Certificate signature algorithm
    old_sig, new_sig = _norm_val(baseline.cert_signature_alg), _norm_val(current.cert_signature_alg)
    if old_sig and new_sig and old_sig != new_sig:
        weak_new = any(w in new_sig.lower() for w in ("sha1", "md5"))
        changes.append(
            DetectedChange(
                property_name="cert_signature_alg",
                previous_value=old_sig,
                current_value=new_sig,
                change_type="Changed",
                severity="High" if weak_new else "Medium",
                confidence="Confirmed",
                alert_type="cert_signature_change",
                title=f"Certificate signature algorithm changed ({old_sig} -> {new_sig})",
                description=f"Leaf certificate signature algorithm changed from {old_sig} to {new_sig}.",
                evidence=f"cert_signature_alg: {old_sig} -> {new_sig}",
                reasoning="Signature algorithm changed on presented leaf certificate.",
            )
        )

    # 6, 7, 8. Certificate issuer, subject, expiry date (with renewal check)
    old_chain = baseline.cert_chain_verified
    new_chain = current.cert_chain_verified
    old_host = baseline.cert_hostname_verified
    new_host = current.cert_hostname_verified

    chain_regressed = old_chain is True and new_chain is False
    host_regressed = old_host is True and new_host is False

    old_iss, new_iss = _norm_val(baseline.cert_issuer), _norm_val(current.cert_issuer)
    if old_iss and new_iss and old_iss != new_iss:
        changes.append(
            DetectedChange(
                property_name="cert_issuer",
                previous_value=old_iss,
                current_value=new_iss,
                change_type="Changed",
                severity="High" if chain_regressed else "Informational",
                confidence="Confirmed",
                alert_type="cert_issuer_change",
                title="Certificate issuer changed",
                description=f"Leaf certificate issuer changed from '{old_iss}' to '{new_iss}'.",
                evidence=f"cert_issuer: {old_iss} -> {new_iss}",
                reasoning="Certificate authority / issuer changed between consecutive scans.",
            )
        )

    old_sub, new_sub = _norm_val(baseline.cert_subject), _norm_val(current.cert_subject)
    if old_sub and new_sub and old_sub != new_sub:
        changes.append(
            DetectedChange(
                property_name="cert_subject",
                previous_value=old_sub,
                current_value=new_sub,
                change_type="Changed",
                severity="High" if host_regressed else "Medium",
                confidence="Confirmed",
                alert_type="cert_subject_change",
                title="Certificate subject changed",
                description=f"Leaf certificate subject changed from '{old_sub}' to '{new_sub}'.",
                evidence=f"cert_subject: {old_sub} -> {new_sub}",
                reasoning="Certificate subject DN changed; verify endpoint identity alignment.",
            )
        )

    old_exp, new_exp = _norm_val(baseline.cert_not_after), _norm_val(current.cert_not_after)
    if old_exp and new_exp and old_exp != new_exp:
        regressed = chain_regressed or host_regressed or (
            old_bits is not None and new_bits is not None and new_bits < old_bits
        )
        renewed_later = new_exp > old_exp
        if renewed_later and not regressed:
            sev = "Informational"
            atype = "cert_renewed"
            title = f"Certificate renewed (new expiry {new_exp})"
            reasoning = "Certificate validity end date extended without observed trust or algorithm regression."
        else:
            sev = "High" if regressed else "Medium"
            atype = "cert_expiry_changed"
            title = f"Certificate expiry date changed ({old_exp} -> {new_exp})"
            reasoning = "Certificate validity date changed; inspect accompanying trust or algorithm findings."
        changes.append(
            DetectedChange(
                property_name="cert_not_after",
                previous_value=old_exp,
                current_value=new_exp,
                change_type="Changed",
                severity=sev,
                confidence="Confirmed",
                alert_type=atype,
                title=title,
                description=f"Certificate notAfter changed from {old_exp} to {new_exp}.",
                evidence=f"cert_not_after: {old_exp} -> {new_exp}",
                reasoning=reasoning,
            )
        )

    # 9. Certificate chain verification
    if old_chain is not None and new_chain is not None and old_chain != new_chain:
        if chain_regressed:
            changes.append(
                DetectedChange(
                    property_name="cert_chain_verified",
                    previous_value="Yes",
                    current_value="No",
                    change_type="Changed",
                    severity="High",
                    confidence="Confirmed",
                    alert_type="chain_validation_regression",
                    title="Certificate trust chain validation regressed",
                    description=f"Certificate chain validation failed on Scan #{current.id} ({current.cert_chain_error or 'trust error'}).",
                    evidence=f"cert_chain_verified: Yes -> No ({current.cert_chain_error or 'N/A'})",
                    reasoning="Previously trusted CA chain no longer validates against system trust store.",
                )
            )
        else:
            changes.append(
                DetectedChange(
                    property_name="cert_chain_verified",
                    previous_value="No",
                    current_value="Yes",
                    change_type="Changed",
                    severity="Informational",
                    confidence="Confirmed",
                    alert_type="chain_validation_restored",
                    title="Certificate trust chain validation passed",
                    description="Previously failing certificate chain validation now passes.",
                    evidence="cert_chain_verified: No -> Yes",
                    reasoning="Trust chain validation transitioned from failing to passing.",
                )
            )

    # 10. Hostname / IP SAN verification
    if old_host is not None and new_host is not None and old_host != new_host:
        if host_regressed:
            changes.append(
                DetectedChange(
                    property_name="cert_hostname_verified",
                    previous_value="Yes",
                    current_value="No",
                    change_type="Changed",
                    severity="Critical",
                    confidence="Confirmed",
                    alert_type="hostname_verification_regression",
                    title="Confirmed certificate hostname/SAN verification regression",
                    description=f"Hostname/IP SAN verification failed on Scan #{current.id} ({current.cert_hostname_error or 'mismatch'}).",
                    evidence=f"cert_hostname_verified: Yes -> No ({current.cert_hostname_error or 'N/A'})",
                    reasoning="Endpoint certificate no longer matches target hostname/IP SAN.",
                )
            )
        else:
            changes.append(
                DetectedChange(
                    property_name="cert_hostname_verified",
                    previous_value="No",
                    current_value="Yes",
                    change_type="Changed",
                    severity="Informational",
                    confidence="Confirmed",
                    alert_type="hostname_verification_restored",
                    title="Certificate hostname/SAN verification passed",
                    description="Previously failing hostname/SAN verification now passes.",
                    evidence="cert_hostname_verified: No -> Yes",
                    reasoning="Certificate SAN now matches the target endpoint.",
                )
            )

    # 11 & 12. Hybrid probe status & observed key-exchange group (conservative Unknown handling!)
    old_ps, new_ps = baseline.hybrid_probe_status, current.hybrid_probe_status
    old_grp, new_grp = _norm_val(baseline.hybrid_observed_group), _norm_val(current.hybrid_observed_group)

    if old_ps != new_ps:
        if old_ps == "Hybrid group confirmed" and new_ps == "Classical group negotiated":
            changes.append(
                DetectedChange(
                    property_name="hybrid_probe_status",
                    previous_value=f"{old_ps} ({old_grp or 'N/A'})",
                    current_value=f"{new_ps} ({new_grp or 'N/A'})",
                    change_type="Changed",
                    severity="Critical",
                    confidence="Confirmed",
                    alert_type="hybrid_kex_loss",
                    title="Loss of previously confirmed hybrid key exchange",
                    description=(
                        f"Endpoint previously confirmed hybrid key exchange ({old_grp}) on Scan #{baseline.id}, "
                        f"but negotiated classical group ({new_grp}) on Scan #{current.id}."
                    ),
                    evidence=f"hybrid_probe_status: {old_ps} ({old_grp}) -> {new_ps} ({new_grp})",
                    reasoning="Confirmed loss of post-quantum hybrid key exchange increases HNDL exposure.",
                )
            )
        elif new_ps == "Hybrid group confirmed":
            changes.append(
                DetectedChange(
                    property_name="hybrid_probe_status",
                    previous_value=f"{old_ps} ({old_grp or 'N/A'})",
                    current_value=f"{new_ps} ({new_grp or 'N/A'})",
                    change_type="Changed",
                    severity="Informational",
                    confidence="Confirmed",
                    alert_type="hybrid_kex_confirmed",
                    title=f"Hybrid key exchange newly confirmed ({new_grp or 'X25519MLKEM768'})",
                    description=f"OpenSSL probe confirmed hybrid group {new_grp or 'X25519MLKEM768'} on Scan #{current.id}.",
                    evidence=f"hybrid_probe_status: {old_ps} -> {new_ps} ({new_grp})",
                    reasoning="Endpoint negotiated hybrid key exchange on this scan (certificates remain classical).",
                )
            )
        elif new_ps in {"Probe unavailable", "Inconclusive"} or old_ps in {"Probe unavailable", "Inconclusive"}:
            _record_unknown(
                "hybrid_probe_status",
                f"{old_ps} ({old_grp or 'N/A'})",
                f"{new_ps} ({new_grp or 'N/A'})",
                "Hybrid key-exchange probe was unavailable or inconclusive on one scan; no regression assumed.",
            )
    elif old_grp and new_grp and old_grp != new_grp and new_ps in {"Hybrid group confirmed", "Classical group negotiated"}:
        changes.append(
            DetectedChange(
                property_name="hybrid_observed_group",
                previous_value=old_grp,
                current_value=new_grp,
                change_type="Changed",
                severity="Informational",
                confidence="Confirmed",
                alert_type="kex_group_changed",
                title=f"Observed key-exchange group changed ({old_grp} -> {new_grp})",
                description=f"Negotiated key-exchange group changed from {old_grp} to {new_grp}.",
                evidence=f"hybrid_observed_group: {old_grp} -> {new_grp}",
                reasoning="Key-exchange group changed within same probe posture class.",
            )
        )

    return changes


def evaluate_certificate_expiry(scan: ScanResult) -> dict[str, str] | None:
    """Evaluate actual certificate expiry thresholds without alerting when cert info is unavailable."""
    if not scan.tls_success or scan.cert_days_until_expiry is None or scan.cert_not_after is None:
        return None

    days = scan.cert_days_until_expiry
    expiry_date = scan.cert_not_after.strftime("%Y-%m-%d")

    for max_days, label, severity in EXPIRY_THRESHOLDS:
        if days <= max_days:
            if days < 0:
                title = f"Peer certificate expired ({abs(days)} day(s) ago)"
                desc = f"Leaf certificate expired on {expiry_date} ({abs(days)} day(s) ago)."
            else:
                title = f"Certificate expiry approaching ({label} threshold: {days}d left)"
                desc = f"Leaf certificate expires on {expiry_date} ({days} day(s) remaining)."
            return {
                "threshold_label": label,
                "severity": severity,
                "alert_type": "cert_expiry_threshold",
                "property_name": "cert_expiry",
                "current_value": f"{label}:{expiry_date}",
                "title": title,
                "description": desc,
                "evidence": f"cert_not_after={expiry_date}, cert_days_until_expiry={days}, subject={scan.cert_subject or 'N/A'}",
            }
    return None
