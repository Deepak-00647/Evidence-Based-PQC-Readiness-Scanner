"""Phase 4: Explainable cryptographic risk intelligence, scoring, and historical risk tracking."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from assessment.hndl import HndlAssessment, HndlInsufficientResult, evaluate_hndl_safe
from assessment.readiness import classify_symmetric_cipher
from core.validation import ValidationError
from storage.database import commit_with_rollback
from storage.models import Asset, RiskAssessment, ScanResult, SecurityAlert, utcnow

CURRENT_METHODOLOGY_VERSION = "Phase4-v2"
RISK_FORMULA_VERSION = CURRENT_METHODOLOGY_VERSION

RISK_FORMULA_DOC = (
    "Risk Score (0-100) = clamp(Technical Exposure Factors + HNDL & Sensitivity Factors "
    "+ Active Alert Pressure - Mitigating Control Credits, 0, 100). "
    "Technical Risk Score & Category are calculated independently of HNDL (X/Y/Z) completeness "
    "so missing HNDL assumptions never hide observed technical findings. "
    "TLS Key Exchange is strictly separated from X.509 Certificate Signatures/Trust. "
    "Missing or unavailable probe evidence contributes 0 points and sets Evidence Confidence to Partial."
)

RISK_LIMITATIONS_DOC = (
    "Limitations: (1) Single-session TLS observations do not prove full load-balancer pool or "
    "ciphersuite parity; (2) Hybrid PQC key-exchange confirmation does NOT imply PQC certificate "
    "signatures; (3) Mosca X, Y, Z parameters are user planning assumptions, not compromise "
    "probabilities; (4) Missing evidence lowers confidence and cannot prove safety or compromise."
)

CATEGORY_THRESHOLDS = {
    "Critical": ">= 75.0 (Technical >= 45.0)",
    "High": "55.0 - 74.9 (Technical 30.0 - 44.9)",
    "Medium": "30.0 - 54.9 (Technical 15.0 - 29.9)",
    "Low": "< 30.0 (Technical < 15.0)",
    "Insufficient Evidence": "No successful TLS scan or core TLS telemetry (version/cipher) unavailable",
}

SENSITIVITY_RISK_WEIGHTS = {
    "low": 1.0,
    "moderate": 4.0,
    "high": 8.0,
    "critical": 12.0,
}

ENVIRONMENT_RISK_WEIGHTS = {
    "lab": 0.0,
    "other": 2.0,
    "staging": 3.0,
    "production": 5.0,
}


@dataclass(frozen=True)
class RiskFactor:
    """Single explainable factor contributing to an endpoint's deterministic risk score."""

    dimension: str
    factor: str
    contribution: float
    direction: str  # Risk Driver (+) | Mitigation (-) | Unknown / Neutral (0)
    status: str
    evidence: str
    confidence: str  # Confirmed | Partial | Unknown
    limitations: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "dimension": self.dimension,
            "factor": self.factor,
            "contribution": round(self.contribution, 1),
            "direction": self.direction,
            "status": self.status,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "limitations": self.limitations,
        }


@dataclass(frozen=True)
class RiskEvaluation:
    """Complete explainable risk assessment output for one asset."""

    asset_id: int
    scan_id: int | None
    scanned_at: datetime | None
    latest_attempt_failed: bool
    latest_failed_scan_id: int | None
    latest_failed_error: str | None
    assessed_at: datetime
    formula_version: str
    risk_score: float
    raw_score: float
    risk_category: str  # Critical | High | Medium | Low | Insufficient Evidence
    evidence_confidence: str  # Confirmed | Partial | Unknown
    technical_risk_score: float
    technical_risk_category: str  # Critical | High | Medium | Low | Insufficient Evidence
    has_incomplete_evidence: bool
    technical_risk_points: float
    hndl_risk_points: float
    alert_risk_points: float
    hndl: HndlAssessment | HndlInsufficientResult
    factors: tuple[RiskFactor, ...]
    missing_evidence: tuple[str, ...]
    positive_drivers: tuple[RiskFactor, ...]
    mitigating_factors: tuple[RiskFactor, ...]
    active_alerts_count: int
    active_critical_high_alerts: int
    summary: str
    formula_explanation: str
    limitations: str
    methodology_version: str = CURRENT_METHODOLOGY_VERSION
    methodology_label: str = "Current Methodology"


def select_latest_evidence_scan(asset: Asset) -> tuple[ScanResult | None, ScanResult | None]:
    """Return (latest_successful_scan, latest_failed_scan_if_newer_than_success).

    Failed scans are NEVER returned as successful TLS evidence. For non-demo assets,
    demo fixture scans are ignored.
    """
    scans = list(asset.scans or [])
    if not asset.is_demo_sample:
        scans = [s for s in scans if not s.is_demo_sample]

    scans.sort(key=lambda s: (s.scanned_at or datetime.min.replace(tzinfo=timezone.utc), s.id or 0), reverse=True)
    latest_success = next((s for s in scans if s.tls_success), None)

    latest_failed_newer: ScanResult | None = None
    if scans and not scans[0].tls_success:
        latest_failed_newer = scans[0]
    return latest_success, latest_failed_newer


def _evaluate_tls_and_cipher(scan: ScanResult) -> tuple[list[RiskFactor], list[str]]:
    factors: list[RiskFactor] = []
    missing: list[str] = []

    tls_ver = (scan.tls_version or "").strip()
    if not tls_ver:
        missing.append("Negotiated TLS protocol version")
        factors.append(
            RiskFactor(
                dimension="TLS Protocol",
                factor="TLS protocol version unavailable",
                contribution=0.0,
                direction="Unknown / Neutral (0)",
                status="Unknown",
                evidence="tls_version was empty despite TLS connection.",
                confidence="Unknown",
                limitations="Cannot verify TLS 1.3 baseline without protocol version.",
            )
        )
    elif tls_ver == "TLSv1.3":
        factors.append(
            RiskFactor(
                dimension="TLS Protocol",
                factor="TLS 1.3 protocol baseline observed",
                contribution=-1.0,
                direction="Mitigation (-)",
                status="TLSv1.3",
                evidence=f"Scan #{scan.id} negotiated TLSv1.3 (SNI={scan.sni_used or 'none'}).",
                confidence="Confirmed",
                limitations="TLS 1.3 is required for standardized hybrid PQC KEX, but TLS 1.3 alone is NOT PQC-ready.",
            )
        )
    elif tls_ver == "TLSv1.2":
        factors.append(
            RiskFactor(
                dimension="TLS Protocol",
                factor="TLS 1.2 protocol blocks TLS 1.3 hybrid PQC key exchange",
                contribution=12.0,
                direction="Risk Driver (+)",
                status="TLSv1.2",
                evidence=f"Scan #{scan.id} negotiated TLSv1.2.",
                confidence="Confirmed",
                limitations="Single-session handshake observation; standard ML-KEM hybrid groups require TLS 1.3.",
            )
        )
    else:
        factors.append(
            RiskFactor(
                dimension="TLS Protocol",
                factor=f"Legacy/deprecated TLS protocol negotiated ({tls_ver})",
                contribution=22.0,
                direction="Risk Driver (+)",
                status=tls_ver,
                evidence=f"Scan #{scan.id} negotiated {tls_ver}.",
                confidence="Confirmed",
                limitations="Legacy protocols carry severe classical and migration blockers.",
            )
        )

    cipher = (scan.cipher_suite or "").strip()
    bits = scan.cipher_bits
    if not cipher:
        missing.append("Negotiated symmetric cipher suite")
        factors.append(
            RiskFactor(
                dimension="Symmetric Cipher",
                factor="Negotiated cipher suite unavailable",
                contribution=0.0,
                direction="Unknown / Neutral (0)",
                status="Unknown",
                evidence="No negotiated cipher suite recorded.",
                confidence="Unknown",
                limitations="Symmetric security margin against Grover speedup cannot be confirmed.",
            )
        )
    else:
        tier, label = classify_symmetric_cipher(cipher, bits)
        if tier == "strong_256":
            factors.append(
                RiskFactor(
                    dimension="Symmetric Cipher",
                    factor=f"{label} strong symmetric cipher observed",
                    contribution=-2.0,
                    direction="Mitigation (-)",
                    status=f"{cipher} ({bits}-bit)" if bits else cipher,
                    evidence=f"Scan #{scan.id} negotiated {cipher} (classified={label}, bits={bits}).",
                    confidence="Confirmed",
                    limitations="Strong symmetric keys do NOT protect classical key exchange against HNDL.",
                )
            )
        elif tier == "moderate_128":
            factors.append(
                RiskFactor(
                    dimension="Symmetric Cipher",
                    factor=f"{label} cipher (reduced post-quantum Grover margin)",
                    contribution=5.0,
                    direction="Risk Driver (+)",
                    status=f"{cipher} ({bits}-bit)" if bits else cipher,
                    evidence=f"Scan #{scan.id} negotiated {cipher} (classified={label}, bits={bits}).",
                    confidence="Confirmed",
                    limitations="Acceptable for classical TLS today; 256-bit AEAD preferred for long-term margins.",
                )
            )
        else:
            factors.append(
                RiskFactor(
                    dimension="Symmetric Cipher",
                    factor=f"Weak or legacy symmetric cipher ({cipher})",
                    contribution=14.0,
                    direction="Risk Driver (+)",
                    status=cipher,
                    evidence=f"Scan #{scan.id} negotiated {cipher} ({bits}-bit).",
                    confidence="Confirmed",
                    limitations="Legacy ciphers require urgent remediation independent of PQC.",
                )
            )

    return factors, missing


def _evaluate_key_exchange(scan: ScanResult) -> tuple[list[RiskFactor], list[str]]:
    """Evaluate TLS key exchange strictly independent from X.509 certificate signatures."""
    probe_status = (scan.hybrid_probe_status or "Probe unavailable").strip()
    observed_group = (scan.hybrid_observed_group or "").strip()
    target_group = scan.hybrid_target_group or "X25519MLKEM768"

    if probe_status == "Hybrid group confirmed":
        return [
            RiskFactor(
                dimension="TLS Key Exchange",
                factor=f"Hybrid post-quantum key exchange confirmed ({observed_group or target_group})",
                contribution=-4.0,
                direction="Mitigation (-)",
                status="Hybrid confirmed",
                evidence=(
                    f"Scan #{scan.id} OpenSSL probe confirmed TLS 1.3 group "
                    f"{observed_group or target_group} ({scan.kex_source or 'OpenSSL CLI probe'})."
                ),
                confidence="Confirmed",
                limitations=(
                    "Single-session probe confirmation. Does NOT confirm PQC certificate signatures "
                    "or full multi-node cluster parity."
                ),
            )
        ], []

    if probe_status == "Classical group negotiated":
        return [
            RiskFactor(
                dimension="TLS Key Exchange",
                factor="Classical key exchange negotiated (exposed to HNDL collection)",
                contribution=22.0,
                direction="Risk Driver (+)",
                status=f"Classical ({observed_group or 'ECDHE/FFDHE'})",
                evidence=(
                    f"Scan #{scan.id} negotiated classical group '{observed_group or 'classical'}' "
                    f"when offering {target_group}."
                ),
                confidence="Confirmed",
                limitations="Recorded classical handshakes remain vulnerable to Harvest-Now, Decrypt-Later.",
            )
        ], []

    # Probe unavailable or Inconclusive: MUST remain explicitly unknown with 0 points!
    return [
        RiskFactor(
            dimension="TLS Key Exchange",
            factor=f"Key-exchange PQC support unknown ({probe_status})",
            contribution=0.0,
            direction="Unknown / Neutral (0)",
            status=probe_status,
            evidence=scan.hybrid_probe_reason or f"OpenSSL probe status was '{probe_status}'.",
            confidence="Unknown",
            limitations=(
                "Unavailable or inconclusive probe evidence is never treated as proof of classical weakness "
                "or PQC safety."
            ),
        )
    ], ["TLS hybrid key-exchange observation (probe unavailable/inconclusive)"]


def _evaluate_certificate(scan: ScanResult) -> tuple[list[RiskFactor], list[str]]:
    """Evaluate X.509 certificate trust, hostname/IP SAN, expiry, and classical PKI posture."""
    factors: list[RiskFactor] = []
    missing: list[str] = []

    if scan.cert_parse_error:
        missing.append("Leaf X.509 certificate metadata (parse error)")
        factors.append(
            RiskFactor(
                dimension="Certificate & PKI",
                factor="Certificate parsing error prevented complete inspection",
                contribution=8.0,
                direction="Risk Driver (+)",
                status="Parse Error",
                evidence=scan.cert_parse_error,
                confidence="Partial",
                limitations="Leaf key size/signature could not be parsed cleanly.",
            )
        )
    else:
        pk_type = (scan.cert_pubkey_type or "").strip()
        pk_bits = scan.cert_pubkey_bits
        sig_alg = (scan.cert_signature_alg or "").strip()
        sig_lower = sig_alg.lower()

        weak_sig = "sha1" in sig_lower or "md5" in sig_lower
        weak_key = False
        if pk_bits is not None:
            if "RSA" in pk_type.upper() and pk_bits < 2048:
                weak_key = True
            elif ("EC" in pk_type.upper() or "ECDSA" in pk_type.upper()) and pk_bits < 224:
                weak_key = True

        if not pk_type and not sig_alg:
            missing.append("Certificate public-key & signature algorithms")
            factors.append(
                RiskFactor(
                    dimension="Certificate & PKI",
                    factor="Certificate cryptographic metadata missing",
                    contribution=0.0,
                    direction="Unknown / Neutral (0)",
                    status="Unknown",
                    evidence="Leaf certificate public-key and signature algorithms were not recorded.",
                    confidence="Unknown",
                    limitations="Cannot classify classical vs. weak certificate authentication.",
                )
            )
        elif weak_key or weak_sig:
            factors.append(
                RiskFactor(
                    dimension="Certificate & PKI",
                    factor="Weak certificate public key or legacy signature algorithm",
                    contribution=12.0,
                    direction="Risk Driver (+)",
                    status=f"{pk_type or 'Key'} {pk_bits or '?'}-bit / {sig_alg or 'unknown sig'}",
                    evidence=f"Scan #{scan.id} observed {pk_type} ({pk_bits}-bit), signature {sig_alg}.",
                    confidence="Confirmed",
                    limitations="Weak classical PKI algorithms violate modern baseline security independent of PQC.",
                )
            )
        else:
            # Classical RSA/ECDSA certificates remain classical even when TLS key exchange is hybrid!
            factors.append(
                RiskFactor(
                    dimension="Certificate & PKI",
                    factor="Classical PKI certificate authentication (RSA/ECDSA pending long-term PQC PKI)",
                    contribution=8.0,
                    direction="Risk Driver (+)",
                    status=f"{pk_type or 'Classical'} ({pk_bits or '?'}-bit), sig={sig_alg or 'N/A'}",
                    evidence=(
                        f"Scan #{scan.id} leaf certificate uses {pk_type} ({pk_bits}-bit) signed with "
                        f"{sig_alg or 'classical algorithm'}."
                    ),
                    confidence="Confirmed",
                    limitations="Certificate signatures are separate from TLS key exchange and require staged PKI planning.",
                )
            )

    # Separated CA trust-chain and hostname verification checks
    chain_ok = scan.cert_chain_verified
    host_ok = scan.cert_hostname_verified
    days_left = scan.cert_days_until_expiry

    if chain_ok is False:
        factors.append(
            RiskFactor(
                dimension="Certificate Trust",
                factor="CA trust-chain verification failed",
                contribution=10.0,
                direction="Risk Driver (+)",
                status="Chain Failed",
                evidence=scan.cert_chain_error or "Certificate chain was not trusted by system CA store.",
                confidence="Confirmed",
                limitations="Self-signed or untrusted private CAs require explicit trust-store verification.",
            )
        )
    elif chain_ok is None:
        missing.append("Certificate CA chain verification status")

    if host_ok is False:
        factors.append(
            RiskFactor(
                dimension="Certificate Trust",
                factor="Hostname / IP SAN verification failed or skipped",
                contribution=10.0,
                direction="Risk Driver (+)",
                status="SAN Mismatch / Unverified",
                evidence=scan.cert_hostname_error or "Hostname did not match certificate SAN/CN.",
                confidence="Confirmed",
                limitations="Endpoint impersonation risk exists when SAN verification fails.",
            )
        )
    elif host_ok is None:
        missing.append("Certificate hostname / IP SAN verification status")

    if chain_ok is True and host_ok is True and (days_left is None or days_left > 30):
        factors.append(
            RiskFactor(
                dimension="Certificate Trust",
                factor="Trusted CA chain, valid hostname/IP SAN, and healthy expiry window",
                contribution=-2.0,
                direction="Mitigation (-)",
                status="Verified (>30d)" if days_left is not None else "Chain + SAN Verified",
                evidence=f"Scan #{scan.id}: cert_chain_verified=True, cert_hostname_verified=True.",
                confidence="Confirmed",
                limitations="Operational trust verification covers classical PKI only.",
            )
        )

    if days_left is not None:
        if days_left < 0:
            factors.append(
                RiskFactor(
                    dimension="Certificate Expiry",
                    factor=f"Certificate expired {abs(days_left)} day(s) ago",
                    contribution=15.0,
                    direction="Risk Driver (+)",
                    status="Expired",
                    evidence=f"cert_not_after={scan.cert_not_after}, days_until_expiry={days_left}.",
                    confidence="Confirmed",
                    limitations="Immediate operational outage and security trust failure.",
                )
            )
        elif days_left <= 7:
            factors.append(
                RiskFactor(
                    dimension="Certificate Expiry",
                    factor=f"Certificate expires within {days_left} day(s)",
                    contribution=10.0,
                    direction="Risk Driver (+)",
                    status=f"{days_left}d remaining",
                    evidence=f"cert_not_after={scan.cert_not_after}, days_until_expiry={days_left}.",
                    confidence="Confirmed",
                    limitations="Urgent certificate renewal required.",
                )
            )
        elif days_left <= 30:
            factors.append(
                RiskFactor(
                    dimension="Certificate Expiry",
                    factor=f"Certificate approaching expiry ({days_left} day(s) left)",
                    contribution=5.0,
                    direction="Risk Driver (+)",
                    status=f"{days_left}d remaining",
                    evidence=f"cert_not_after={scan.cert_not_after}, days_until_expiry={days_left}.",
                    confidence="Confirmed",
                    limitations="Standard renewal scheduling needed within 30 days.",
                )
            )

    return factors, missing


def _evaluate_hndl_and_business(
    asset: Asset,
    hndl: HndlAssessment | HndlInsufficientResult,
) -> tuple[list[RiskFactor], list[str]]:
    factors: list[RiskFactor] = []
    missing: list[str] = []

    sens_key = (asset.data_sensitivity or "moderate").strip().lower()
    env_key = (asset.environment or "lab").strip().lower()
    sens_pts = SENSITIVITY_RISK_WEIGHTS.get(sens_key, 4.0)
    env_pts = ENVIRONMENT_RISK_WEIGHTS.get(env_key, 2.0)

    if not hndl.has_sufficient_inputs:
        missing.append(f"HNDL planning inputs ({', '.join(hndl.missing_fields)})")
        factors.append(
            RiskFactor(
                dimension="HNDL Planning",
                factor="Missing or invalid HNDL planning parameters (X, Y, Z)",
                contribution=0.0,
                direction="Unknown / Neutral (0)",
                status="Insufficient Data",
                evidence=hndl.verdict,
                confidence="Unknown",
                limitations="User-supplied assumptions were never fabricated or substituted.",
            )
        )
    else:
        # Scale timeline_points (0-60) cleanly into 0-22 risk contribution points
        if hndl.threshold_exceeded:
            tl_contrib = round(min(22.0, 14.0 + ((hndl.timeline_points - 40.0) / 20.0) * 8.0), 1)
            factors.append(
                RiskFactor(
                    dimension="HNDL Planning",
                    factor="Mosca HNDL planning threshold exceeded (X + Y > Z)",
                    contribution=tl_contrib,
                    direction="Risk Driver (+)",
                    status="Threshold Exceeded",
                    evidence=f"Mosca check: {hndl.arithmetic_display}.",
                    confidence="Confirmed",
                    limitations=hndl.disclaimer,
                )
            )
        else:
            tl_contrib = round((hndl.timeline_points / 35.0) * 11.0, 1)
            factors.append(
                RiskFactor(
                    dimension="HNDL Planning",
                    factor="Mosca HNDL planning timeline within assumed horizon (X + Y <= Z)",
                    contribution=tl_contrib,
                    direction="Risk Driver (+)" if tl_contrib > 0 else "Unknown / Neutral (0)",
                    status="Within Assumed Horizon",
                    evidence=f"Mosca check: {hndl.arithmetic_display}.",
                    confidence="Confirmed",
                    limitations=hndl.disclaimer,
                )
            )

    factors.append(
        RiskFactor(
            dimension="Business Context",
            factor=f"Data sensitivity '{sens_key}' in '{env_key}' environment",
            contribution=round(sens_pts + env_pts, 1),
            direction="Risk Driver (+)" if (sens_pts + env_pts) > 0 else "Unknown / Neutral (0)",
            status=f"{sens_key.title()} / {env_key.title()}",
            evidence=f"Sensitivity weight={sens_pts:g}, Environment weight={env_pts:g}.",
            confidence="Confirmed",
            limitations="Business weights are deterministic governance inputs, not cryptographic observations.",
        )
    )

    return factors, missing


def _evaluate_active_alerts(alerts: list[SecurityAlert]) -> tuple[list[RiskFactor], int, int]:
    active = [a for a in alerts if a.status in {"New", "Acknowledged"}]
    crit = sum(1 for a in active if a.severity == "Critical")
    high = sum(1 for a in active if a.severity == "High")
    med = sum(1 for a in active if a.severity == "Medium")

    if not active or (crit == 0 and high == 0 and med == 0):
        return [], len(active), crit + high

    raw_pts = min(15.0, crit * 10.0 + high * 6.0 + med * 3.0)
    return [
        RiskFactor(
            dimension="Active Security Alerts",
            factor=f"Unresolved alerts active ({crit} Critical, {high} High, {med} Medium)",
            contribution=raw_pts,
            direction="Risk Driver (+)",
            status=f"{crit + high} Critical/High, {med} Medium",
            evidence=(
                "Capped alert pressure from unresolved SecurityAlert records "
                f"(IDs: {', '.join('#' + str(a.id) for a in active[:5])})."
            ),
            confidence="Confirmed",
            limitations="Resolved alerts contribute 0 points; alert pressure clears once resolved.",
        )
    ], len(active), crit + high


def evaluate_asset_risk(
    asset: Asset,
    *,
    alerts: list[SecurityAlert] | None = None,
    assessed_at: datetime | None = None,
) -> RiskEvaluation:
    """Compute explainable deterministic cryptographic risk for one Asset without modifying DB state."""
    now = assessed_at or utcnow()
    evidence_scan, failed_attempt = select_latest_evidence_scan(asset)
    hndl = evaluate_hndl_safe(
        asset.x_confidentiality_years,
        asset.y_migration_years,
        asset.z_quantum_horizon_years,
        data_sensitivity=asset.data_sensitivity,
        environment=asset.environment,
    )

    asset_alerts = list(alerts if alerts is not None else (asset.alerts or []))
    alert_factors, active_count, active_crit_high = _evaluate_active_alerts(asset_alerts)

    factors: list[RiskFactor] = []
    missing_evidence: list[str] = []

    if evidence_scan is None:
        missing_evidence.append(
            "Completed successful TLS scan (asset has only failed scans or is unscanned)"
            if failed_attempt is not None
            else "Completed baseline live TLS scan"
        )
        factors.append(
            RiskFactor(
                dimension="Technical Telemetry",
                factor="No successful TLS scan evidence available",
                contribution=0.0,
                direction="Unknown / Neutral (0)",
                status="Scan Failed (Latest)" if failed_attempt is not None else "Unscanned",
                evidence=(
                    f"Latest Scan #{failed_attempt.id} failed ({failed_attempt.error_details or 'handshake error'}); "
                    "failed scans are never used as baseline cryptographic evidence."
                    if failed_attempt is not None
                    else "Asset has no completed ScanResult yet."
                ),
                confidence="Unknown",
                limitations="Technical risk cannot be confirmed without at least one successful TLS handshake.",
            )
        )
        tech_points = 0.0
    else:
        tls_factors, tls_miss = _evaluate_tls_and_cipher(evidence_scan)
        kex_factors, kex_miss = _evaluate_key_exchange(evidence_scan)
        cert_factors, cert_miss = _evaluate_certificate(evidence_scan)
        tech_factors = tls_factors + kex_factors + cert_factors
        factors.extend(tech_factors)
        missing_evidence.extend(tls_miss)
        missing_evidence.extend(kex_miss)
        missing_evidence.extend(cert_miss)
        tech_points = round(sum(f.contribution for f in tech_factors), 1)

    hndl_factors, hndl_miss = _evaluate_hndl_and_business(asset, hndl)
    factors.extend(hndl_factors)
    missing_evidence.extend(hndl_miss)
    hndl_points = round(sum(f.contribution for f in hndl_factors), 1)

    factors.extend(alert_factors)
    alert_points = round(sum(f.contribution for f in alert_factors), 1)

    raw_score = round(sum(f.contribution for f in factors), 1)
    clamped_score = round(max(0.0, min(100.0, raw_score)), 1)

    # Separate technical risk score & category from HNDL input completeness
    core_tls_missing = (
        evidence_scan is None
        or not (evidence_scan.tls_version or "").strip()
        or not (evidence_scan.cipher_suite or "").strip()
    )
    technical_risk_score = round(max(0.0, min(100.0, tech_points)), 1)
    if core_tls_missing:
        technical_risk_category = "Insufficient Evidence"
    elif technical_risk_score >= 45.0:
        technical_risk_category = "Critical"
    elif technical_risk_score >= 30.0:
        technical_risk_category = "High"
    elif technical_risk_score >= 15.0:
        technical_risk_category = "Medium"
    else:
        technical_risk_category = "Low"

    has_incomplete_evidence = bool(missing_evidence)
    if core_tls_missing:
        risk_category = "Insufficient Evidence"
        evidence_confidence = "Unknown" if evidence_scan is None else "Partial"
    else:
        evidence_confidence = "Partial" if has_incomplete_evidence else "Confirmed"
        if clamped_score >= 75.0:
            risk_category = "Critical"
        elif clamped_score >= 55.0:
            risk_category = "High"
        elif clamped_score >= 30.0:
            risk_category = "Medium"
        else:
            risk_category = "Low"

    positive_drivers = tuple(f for f in factors if f.contribution > 0)
    mitigating_factors = tuple(f for f in factors if f.contribution < 0)

    if risk_category == "Insufficient Evidence":
        summary = (
            f"Insufficient Evidence for technical assessment ({clamped_score}/100 partial context): "
            f"missing {'; '.join(missing_evidence)}."
        )
    else:
        top_reason = (
            max(positive_drivers, key=lambda x: x.contribution).factor
            if positive_drivers
            else "No elevated risk drivers observed"
        )
        incomplete_note = (
            f" [Incomplete evidence: {'; '.join(missing_evidence)}]" if has_incomplete_evidence else ""
        )
        summary = (
            f"{risk_category} ({clamped_score}/100, tech={technical_risk_category} {technical_risk_score}, "
            f"confidence={evidence_confidence}) based on Scan #{evidence_scan.id}: {top_reason}.{incomplete_note}"
        )

    return RiskEvaluation(
        asset_id=asset.id,
        scan_id=evidence_scan.id if evidence_scan else None,
        scanned_at=evidence_scan.scanned_at if evidence_scan else None,
        latest_attempt_failed=failed_attempt is not None,
        latest_failed_scan_id=failed_attempt.id if failed_attempt else None,
        latest_failed_error=failed_attempt.error_details if failed_attempt else None,
        assessed_at=now,
        formula_version=RISK_FORMULA_VERSION,
        risk_score=clamped_score,
        raw_score=raw_score,
        risk_category=risk_category,
        evidence_confidence=evidence_confidence,
        technical_risk_score=technical_risk_score,
        technical_risk_category=technical_risk_category,
        has_incomplete_evidence=has_incomplete_evidence,
        technical_risk_points=tech_points,
        hndl_risk_points=hndl_points,
        alert_risk_points=alert_points,
        hndl=hndl,
        factors=tuple(factors),
        missing_evidence=tuple(missing_evidence),
        positive_drivers=positive_drivers,
        mitigating_factors=mitigating_factors,
        active_alerts_count=active_count,
        active_critical_high_alerts=active_crit_high,
        summary=summary,
        formula_explanation=RISK_FORMULA_DOC,
        limitations=RISK_LIMITATIONS_DOC,
        methodology_version=CURRENT_METHODOLOGY_VERSION,
        methodology_label="Current Methodology",
    )


def get_assessment_methodology_version(record: RiskAssessment | RiskEvaluation) -> str:
    """Resolve methodology version conservatively without mutating legacy rows."""
    raw = (
        getattr(record, "methodology_version", None)
        or getattr(record, "formula_version", None)
        or "Phase4-v1"
    )
    return str(raw).strip() or "Phase4-v1"


def compare_risk_assessments(
    previous: RiskAssessment | None,
    current: RiskAssessment | RiskEvaluation,
) -> dict[str, Any]:
    """Compare two risk assessments of the SAME asset cleanly and conservatively."""
    curr_version = get_assessment_methodology_version(current)

    if previous is None:
        return {
            "status": "Baseline assessment",
            "delta_points": None,
            "previous_score": None,
            "previous_category": None,
            "previous_methodology_version": None,
            "current_methodology_version": curr_version,
            "compatible_methodology": True,
            "explanation": "Initial recorded risk assessment for this asset; no prior baseline exists.",
        }

    curr_asset_id = current.asset_id
    if previous.asset_id != curr_asset_id:
        raise ValidationError(
            "Cannot compare risk assessments belonging to different assets.",
            field="asset_id",
        )

    prev_version = get_assessment_methodology_version(previous)
    if prev_version != curr_version:
        return {
            "status": "Methodology changed — not directly comparable",
            "delta_points": None,
            "previous_score": previous.risk_score,
            "previous_category": previous.risk_category,
            "previous_methodology_version": prev_version,
            "current_methodology_version": curr_version,
            "compatible_methodology": False,
            "explanation": (
                f"Methodology version changed from {prev_version} ({previous.risk_score:.1f} {previous.risk_category}) "
                f"to {curr_version} ({current.risk_score:.1f} {current.risk_category}). Scores from different "
                "methodologies are preserved as historical evidence and are not reported as an endpoint risk increase or decrease."
            ),
        }

    if previous.risk_category == "Insufficient Evidence" or current.risk_category == "Insufficient Evidence":
        return {
            "status": "Cannot be compared due to insufficient evidence",
            "delta_points": None,
            "previous_score": previous.risk_score,
            "previous_category": previous.risk_category,
            "previous_methodology_version": prev_version,
            "current_methodology_version": curr_version,
            "compatible_methodology": True,
            "explanation": (
                "At least one assessment lacks complete TLS or HNDL evidence, so a quantitative risk "
                "trend cannot be confirmed."
            ),
        }

    delta = round(current.risk_score - previous.risk_score, 1)
    if delta >= 0.1:
        status = "Increased"
        explanation = (
            f"Risk score increased by +{delta:.1f} pts ({previous.risk_score:.1f} {previous.risk_category} "
            f"-> {current.risk_score:.1f} {current.risk_category}) under {curr_version}."
        )
    elif delta <= -0.1:
        status = "Decreased"
        explanation = (
            f"Risk score decreased by {delta:.1f} pts ({previous.risk_score:.1f} {previous.risk_category} "
            f"-> {current.risk_score:.1f} {current.risk_category}) under {curr_version}."
        )
    else:
        status = "Remained unchanged"
        explanation = (
            f"Risk score remained unchanged at {current.risk_score:.1f} ({current.risk_category}) under {curr_version}."
        )

    return {
        "status": status,
        "delta_points": delta,
        "previous_score": previous.risk_score,
        "previous_category": previous.risk_category,
        "previous_methodology_version": prev_version,
        "current_methodology_version": curr_version,
        "compatible_methodology": True,
        "explanation": explanation,
    }


def record_risk_assessment(
    db: Session,
    asset: Asset,
    *,
    commit: bool = True,
) -> RiskAssessment:
    """Evaluate asset risk and persist a historical RiskAssessment snapshot linked to latest evidence."""
    from migration.prioritization import prioritize_single_asset

    prior_row = (
        db.query(RiskAssessment)
        .filter(RiskAssessment.asset_id == asset.id)
        .order_by(RiskAssessment.assessed_at.desc(), RiskAssessment.id.desc())
        .first()
    )

    alerts = db.query(SecurityAlert).filter(SecurityAlert.asset_id == asset.id).all()
    evaluation = evaluate_asset_risk(asset, alerts=alerts)
    priority = prioritize_single_asset(asset, risk_eval=evaluation)
    trend = compare_risk_assessments(prior_row, evaluation)

    snapshot = RiskAssessment(
        asset_id=asset.id,
        scan_id=evaluation.scan_id,
        assessed_at=evaluation.assessed_at,
        formula_version=evaluation.formula_version,
        methodology_version=evaluation.methodology_version,
        risk_score=evaluation.risk_score,
        risk_category=evaluation.risk_category,
        evidence_confidence=evaluation.evidence_confidence,
        technical_risk_points=evaluation.technical_risk_points,
        hndl_risk_points=evaluation.hndl_risk_points,
        alert_risk_points=evaluation.alert_risk_points,
        hndl_urgency_score=evaluation.hndl.urgency_score,
        hndl_tier=evaluation.hndl.priority_tier,
        hndl_threshold_exceeded=evaluation.hndl.threshold_exceeded,
        priority_score=priority.priority_score,
        priority_category=priority.priority_category,
        trend_status=trend["status"],
        previous_assessment_id=prior_row.id if prior_row else None,
        factors_json=json.dumps([f.to_dict() for f in evaluation.factors]),
        summary=evaluation.summary,
    )
    db.add(snapshot)
    if commit:
        commit_with_rollback(db)
        db.refresh(snapshot)
    else:
        db.flush()
    return snapshot
