"""Asset CRUD, scan orchestration, serialization, and optional demo sample seeding."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from assessment.hndl import HndlAssessment, calculate_hndl
from assessment.readiness import evaluate_scan_readiness
from core.target_policy import (
    TargetPolicy,
    resolve_and_validate_target,
    validate_ip_against_policy,
)
from core.validation import (
    ALLOWED_ENVIRONMENTS,
    ALLOWED_SENSITIVITIES,
    ValidationError,
    is_ip_literal,
    validate_enum,
    validate_host,
    validate_optional_text,
    validate_port,
    validate_required_text,
    validate_years,
)
from scanning.hybrid_probe import (
    OUTCOME_CLASSICAL_NEGOTIATED,
    OUTCOME_HYBRID_CONFIRMED,
    OUTCOME_PROBE_UNAVAILABLE,
    probe_hybrid_group,
)
from scanning.tls_scanner import scan_tls_endpoint
from storage.database import commit_with_rollback
from storage.models import AssessmentFinding, Asset, MigrationAction, ScanResult


def asset_hndl(asset: Asset) -> HndlAssessment:
    """Compute Mosca HNDL planning assessment for an Asset."""
    return calculate_hndl(
        asset.x_confidentiality_years,
        asset.y_migration_years,
        asset.z_quantum_horizon_years,
        data_sensitivity=asset.data_sensitivity,
        environment=asset.environment,
    )


def scan_to_dict(scan: ScanResult) -> dict[str, Any]:
    """Serialize a ScanResult ORM object into a plain dictionary for assessment/comparison/PDF."""
    return {
        "id": scan.id,
        "asset_id": scan.asset_id,
        "scanned_at": scan.scanned_at,
        "is_demo_sample": scan.is_demo_sample,
        "tcp_connected": scan.tcp_connected,
        "tls_success": scan.tls_success,
        "resolved_ip": scan.resolved_ip,
        "sni_used": scan.sni_used,
        "tls_version": scan.tls_version,
        "cipher_suite": scan.cipher_suite,
        "cipher_bits": scan.cipher_bits,
        "cert_verified": scan.cert_verified,
        "cert_chain_verified": scan.cert_chain_verified,
        "cert_chain_error": scan.cert_chain_error,
        "cert_hostname_verified": scan.cert_hostname_verified,
        "cert_hostname_error": scan.cert_hostname_error,
        "cert_verification_error": scan.cert_verification_error,
        "cert_parse_error": scan.cert_parse_error,
        "cert_subject": scan.cert_subject,
        "cert_issuer": scan.cert_issuer,
        "cert_not_before": scan.cert_not_before,
        "cert_not_after": scan.cert_not_after,
        "cert_days_until_expiry": scan.cert_days_until_expiry,
        "cert_pubkey_type": scan.cert_pubkey_type,
        "cert_pubkey_bits": scan.cert_pubkey_bits,
        "cert_signature_alg": scan.cert_signature_alg,
        "scanner_version": scan.scanner_version,
        "error_details": scan.error_details,
        "hybrid_probe_status": scan.hybrid_probe_status,
        "hybrid_target_group": scan.hybrid_target_group,
        "hybrid_observed_group": scan.hybrid_observed_group,
        "hybrid_probe_reason": scan.hybrid_probe_reason,
        "openssl_version": scan.openssl_version,
        "hybrid_probe_output_excerpt": scan.hybrid_probe_output_excerpt,
        "kex_source": scan.kex_source,
        "overall_completeness": scan.overall_completeness,
        "summary_label": scan.summary_label,
        "findings": [
            {
                "category": f.category,
                "status": f.status,
                "finding": f.finding,
                "evidence": f.evidence,
                "confidence": f.confidence,
                "limitations": f.limitations,
            }
            for f in scan.findings
        ],
    }


def validate_and_extract_asset_fields(
    form_data: dict[str, Any],
    *,
    target_policy: TargetPolicy | None = None,
) -> dict[str, Any]:
    """Validate and normalize asset form payload, enforcing IP policy when host is an IP literal."""
    host = validate_host(form_data.get("host"))
    if target_policy is not None and is_ip_literal(host):
        validate_ip_against_policy(host, host, target_policy)
    return {
        "name": validate_required_text(form_data.get("name"), "Asset Name", max_len=120),
        "host": host,
        "port": validate_port(form_data.get("port")),
        "environment": validate_enum(
            (form_data.get("environment") or "").lower(),
            ALLOWED_ENVIRONMENTS,
            "Environment",
        ),
        "owner": validate_required_text(form_data.get("owner"), "Owner / Team", max_len=120),
        "data_sensitivity": validate_enum(
            (form_data.get("data_sensitivity") or "").lower(),
            ALLOWED_SENSITIVITIES,
            "Data Sensitivity",
        ),
        "x_confidentiality_years": validate_years(
            form_data.get("x_confidentiality_years"),
            "Data confidentiality lifetime (X)",
            min_val=0.0,
            max_val=100.0,
        ),
        "y_migration_years": validate_years(
            form_data.get("y_migration_years"),
            "Estimated migration time (Y)",
            min_val=0.0,
            max_val=100.0,
        ),
        "z_quantum_horizon_years": validate_years(
            form_data.get("z_quantum_horizon_years"),
            "Assumed quantum threat horizon (Z)",
            min_val=0.1,
            max_val=100.0,
        ),
        "notes": validate_optional_text(form_data.get("notes"), "Notes", max_len=2000),
    }


def create_asset(
    db: Session,
    form_data: dict[str, Any],
    *,
    created_by_user_id: int | None = None,
    target_policy: TargetPolicy | None = None,
) -> Asset:
    cleaned = validate_and_extract_asset_fields(form_data, target_policy=target_policy)
    asset = Asset(**cleaned, created_by_user_id=created_by_user_id)
    db.add(asset)
    commit_with_rollback(db)
    db.refresh(asset)
    return asset


def update_asset(
    db: Session,
    asset: Asset,
    form_data: dict[str, Any],
    *,
    target_policy: TargetPolicy | None = None,
) -> Asset:
    cleaned = validate_and_extract_asset_fields(form_data, target_policy=target_policy)
    for key, val in cleaned.items():
        setattr(asset, key, val)
    commit_with_rollback(db)
    db.refresh(asset)
    return asset


def run_asset_scan(
    db: Session,
    asset: Asset,
    *,
    tls_timeout: float,
    openssl_timeout: float,
    openssl_bin: str | None,
    target_group: str = "X25519MLKEM768",
    run_hybrid_probe: bool = True,
    app_version: str = "1.1.1-phase1",
    target_policy: TargetPolicy | None = None,
) -> ScanResult:
    """Execute live TLS scan + optional OpenSSL hybrid probe with single-shot DNS pinning."""
    resolved_target = None
    try:
        resolved_target = resolve_and_validate_target(asset.host, asset.port, policy=target_policy)
    except ValidationError as exc:
        if "DNS resolution" not in exc.message:
            raise

    tls_obs = scan_tls_endpoint(
        asset.host,
        asset.port,
        timeout=tls_timeout,
        app_version=app_version,
        target_policy=target_policy,
        resolved_target=resolved_target,
    )

    if run_hybrid_probe and resolved_target is not None:
        probe_res = probe_hybrid_group(
            asset.host,
            asset.port,
            openssl_bin=openssl_bin,
            target_group=target_group,
            timeout=openssl_timeout,
            target_policy=target_policy,
            resolved_target=resolved_target,
        )
    elif run_hybrid_probe and resolved_target is None:
        probe_res = type(
            "DnsFailedProbe",
            (),
            {
                "status": "Inconclusive",
                "target_group": target_group,
                "observed_group": None,
                "openssl_version": None,
                "reason": tls_obs.error_details or "DNS resolution failed before probe.",
                "output_excerpt": None,
            },
        )()
    else:
        probe_res = type(
            "DisabledProbe",
            (),
            {
                "status": OUTCOME_PROBE_UNAVAILABLE,
                "target_group": target_group,
                "observed_group": None,
                "openssl_version": None,
                "reason": "Hybrid probe was disabled by user for this scan run.",
                "output_excerpt": None,
            },
        )()

    kex_source = (
        "OpenSSL CLI probe"
        if probe_res.status in {OUTCOME_HYBRID_CONFIRMED, OUTCOME_CLASSICAL_NEGOTIATED}
        else "Unavailable / Not observable"
    )

    combined_payload = tls_obs.to_dict()
    combined_payload.update(
        {
            "hybrid_probe_status": probe_res.status,
            "hybrid_target_group": probe_res.target_group,
            "hybrid_observed_group": probe_res.observed_group,
            "hybrid_probe_reason": probe_res.reason,
            "openssl_version": probe_res.openssl_version,
            "hybrid_probe_output_excerpt": probe_res.output_excerpt,
            "kex_source": kex_source,
        }
    )

    readiness = evaluate_scan_readiness(combined_payload)

    scan = ScanResult(
        asset_id=asset.id,
        is_demo_sample=False,
        tcp_connected=tls_obs.tcp_connected,
        tls_success=tls_obs.tls_success,
        resolved_ip=tls_obs.resolved_ip,
        sni_used=tls_obs.sni_used,
        tls_version=tls_obs.tls_version,
        cipher_suite=tls_obs.cipher_suite,
        cipher_bits=tls_obs.cipher_bits,
        cert_verified=tls_obs.cert_verified,
        cert_chain_verified=tls_obs.cert_chain_verified,
        cert_chain_error=tls_obs.cert_chain_error,
        cert_hostname_verified=tls_obs.cert_hostname_verified,
        cert_hostname_error=tls_obs.cert_hostname_error,
        cert_verification_error=tls_obs.cert_verification_error,
        cert_parse_error=tls_obs.cert_parse_error,
        cert_subject=tls_obs.cert_subject,
        cert_issuer=tls_obs.cert_issuer,
        cert_not_before=tls_obs.cert_not_before,
        cert_not_after=tls_obs.cert_not_after,
        cert_days_until_expiry=tls_obs.cert_days_until_expiry,
        cert_pubkey_type=tls_obs.cert_pubkey_type,
        cert_pubkey_bits=tls_obs.cert_pubkey_bits,
        cert_signature_alg=tls_obs.cert_signature_alg,
        scanner_version=tls_obs.scanner_version,
        error_details=tls_obs.error_details,
        hybrid_probe_status=probe_res.status,
        hybrid_target_group=probe_res.target_group,
        hybrid_observed_group=probe_res.observed_group,
        hybrid_probe_reason=probe_res.reason,
        openssl_version=probe_res.openssl_version,
        hybrid_probe_output_excerpt=probe_res.output_excerpt,
        kex_source=kex_source,
        overall_completeness=readiness.overall_completeness,
        summary_label=readiness.summary_label,
    )
    db.add(scan)
    db.flush()

    for spec in readiness.findings:
        db.add(
            AssessmentFinding(
                scan_id=scan.id,
                category=spec.category,
                status=spec.status,
                finding=spec.finding,
                evidence=spec.evidence,
                confidence=spec.confidence,
                limitations=spec.limitations,
            )
        )

    commit_with_rollback(db)
    db.refresh(scan)

    # Phase 3: Evaluate cryptographic changes and certificate expiry against previous successful scan
    from monitoring.alerts import process_scan_for_changes_and_alerts

    process_scan_for_changes_and_alerts(db, scan)

    # Phase 4: Record historical RiskAssessment snapshot on successful live scans
    if scan.tls_success and not scan.is_demo_sample:
        from assessment.risk_intelligence import record_risk_assessment

        db.expire(asset, ["scans", "alerts", "actions"])
        record_risk_assessment(db, asset, commit=True)

    return scan


def seed_demo_sample_data(db: Session) -> int:
    """Create clearly labeled DEMO/SAMPLE assets and illustrative scans for viva walkthroughs.

    Never labels demo records as live production scans. Returns number of assets added.
    """
    existing_demo = db.query(Asset).filter(Asset.is_demo_sample.is_(True)).count()
    if existing_demo > 0:
        return 0

    now = datetime.now(timezone.utc)
    demo_specs = [
        {
            "asset": Asset(
                name="[DEMO SAMPLE] Core Patient Records Gateway",
                host="demo-ehr.lab.local",
                port=443,
                environment="production",
                owner="Platform Security Team",
                data_sensitivity="critical",
                x_confidentiality_years=15.0,
                y_migration_years=3.0,
                z_quantum_horizon_years=10.0,
                notes="Illustrative demo/sample asset showing Mosca threshold exceedance (15 + 3 > 10).",
                is_demo_sample=True,
            ),
            "scan": {
                "scanned_at": now - timedelta(days=1),
                "tcp_connected": True,
                "tls_success": True,
                "sni_used": "demo-ehr.lab.local",
                "tls_version": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "cipher_bits": 256,
                "cert_verified": True,
                "cert_chain_verified": True,
                "cert_hostname_verified": True,
                "cert_subject": "CN=demo-ehr.lab.local",
                "cert_issuer": "CN=Demo Academic Lab CA",
                "cert_not_before": now - timedelta(days=340),
                "cert_not_after": now + timedelta(days=18),
                "cert_days_until_expiry": 18,
                "cert_pubkey_type": "RSA",
                "cert_pubkey_bits": 2048,
                "cert_signature_alg": "sha256WithRSAEncryption",
                "scanner_version": "DEMO-SAMPLE-FIXTURE",
                "hybrid_probe_status": "Classical group negotiated",
                "hybrid_target_group": "X25519MLKEM768",
                "hybrid_observed_group": "X25519",
                "hybrid_probe_reason": "Sample demonstration record: classical X25519 negotiated.",
                "openssl_version": "OpenSSL 3.5.x (Demo Fixture)",
                "kex_source": "OpenSSL CLI probe (Demo Fixture)",
            },
            "action": {
                "recommendation": "Evaluate TLS terminator upgrade to support X25519MLKEM768 in staging.",
                "evidence_source": "[DEMO SAMPLE] Classical group X25519 observed; HNDL 15 + 3 > 10",
                "priority": "critical",
                "owner": "Platform Security Team",
                "status": "Planned",
                "notes": "Demo/sample tracking item for viva walkthrough.",
            },
        },
        {
            "asset": Asset(
                name="[DEMO SAMPLE] Legacy Partner SFTP-Web Portal",
                host="demo-legacy.lab.local",
                port=8443,
                environment="staging",
                owner="Partner Integration Squad",
                data_sensitivity="high",
                x_confidentiality_years=7.0,
                y_migration_years=2.5,
                z_quantum_horizon_years=10.0,
                notes="Illustrative demo/sample asset on TLS 1.2.",
                is_demo_sample=True,
            ),
            "scan": {
                "scanned_at": now - timedelta(hours=6),
                "tcp_connected": True,
                "tls_success": True,
                "sni_used": "demo-legacy.lab.local",
                "tls_version": "TLSv1.2",
                "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256",
                "cipher_bits": 128,
                "cert_verified": True,
                "cert_chain_verified": True,
                "cert_hostname_verified": True,
                "cert_subject": "CN=demo-legacy.lab.local",
                "cert_issuer": "CN=Demo Academic Lab CA",
                "cert_not_before": now - timedelta(days=100),
                "cert_not_after": now + timedelta(days=200),
                "cert_days_until_expiry": 200,
                "cert_pubkey_type": "ECDSA (secp256r1)",
                "cert_pubkey_bits": 256,
                "cert_signature_alg": "ecdsa-with-SHA256",
                "scanner_version": "DEMO-SAMPLE-FIXTURE",
                "hybrid_probe_status": "Classical group negotiated",
                "hybrid_target_group": "X25519MLKEM768",
                "hybrid_observed_group": "ECDH, P-256, 256 bits",
                "hybrid_probe_reason": "Sample demonstration record: TLS 1.2 classical ECDH negotiated.",
                "openssl_version": "OpenSSL 3.5.x (Demo Fixture)",
                "kex_source": "OpenSSL CLI probe (Demo Fixture)",
            },
            "action": {
                "recommendation": "Enable TLS 1.3 and retire TLS 1.2-only configuration before hybrid PQC rollout.",
                "evidence_source": "[DEMO SAMPLE] Observed tls_version=TLSv1.2",
                "priority": "high",
                "owner": "Partner Integration Squad",
                "status": "Open",
                "notes": "Demo/sample tracking item.",
            },
        },
    ]

    for item in demo_specs:
        asset = item["asset"]
        db.add(asset)
        db.flush()

        s_data = item["scan"]
        readiness = evaluate_scan_readiness(s_data)
        scan = ScanResult(
            asset_id=asset.id,
            is_demo_sample=True,
            overall_completeness=readiness.overall_completeness,
            summary_label=f"[DEMO] {readiness.summary_label}",
            **s_data,
        )
        db.add(scan)
        db.flush()

        for spec in readiness.findings:
            db.add(
                AssessmentFinding(
                    scan_id=scan.id,
                    category=spec.category,
                    status=spec.status,
                    finding=spec.finding,
                    evidence=spec.evidence,
                    confidence=spec.confidence,
                    limitations=spec.limitations,
                )
            )

        act = item["action"]
        db.add(
            MigrationAction(
                asset_id=asset.id,
                scan_id=scan.id,
                recommendation=act["recommendation"],
                evidence_source=act["evidence_source"],
                priority=act["priority"],
                owner=act["owner"],
                target_date=(now + timedelta(days=60)).date(),
                status=act["status"],
                notes=act["notes"],
            )
        )

    commit_with_rollback(db)
    return len(demo_specs)
