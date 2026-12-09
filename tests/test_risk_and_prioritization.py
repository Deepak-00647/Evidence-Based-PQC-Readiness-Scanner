"""Phase 4 tests: explainable risk scoring, HNDL safe handling, prioritization, history, RBAC, and UI."""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import inspect

from app import create_app
from assessment.hndl import evaluate_hndl_safe
from assessment.risk_intelligence import (
    CURRENT_METHODOLOGY_VERSION,
    compare_risk_assessments,
    evaluate_asset_risk,
    record_risk_assessment,
)
from core.security import hash_password
from core.validation import ValidationError
from migration.prioritization import build_migration_roadmap, prioritize_assets, prioritize_single_asset
from migration.recommendations import generate_recommendations
from storage import database as db_mod
from storage.models import Asset, RiskAssessment, ScanResult, SecurityAlert, User


def _csrf(html: bytes) -> str:
    match = re.search(rb'name="_csrf_token" value="([^"]+)"', html)
    assert match is not None
    return match.group(1).decode("utf-8")


@pytest.fixture
def isolated_app(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "SCHEDULER_ENABLED": False,
            "INSTANCE_DIR": tmp_path / "instance",
            "UPLOAD_DIR": tmp_path / "uploads",
            "DATABASE_URL": f"sqlite:///{(tmp_path / 'phase4.db').as_posix()}",
            "SECRET_KEY": "phase4-test-secret",
            "ALLOW_LOOPBACK_TARGETS": True,
        }
    )
    yield app
    db_mod.shutdown_session()
    if db_mod._engine is not None:
        db_mod._engine.dispose()


def _make_asset_with_scan(
    db,
    *,
    name: str,
    owner_user_id: int | None = None,
    sensitivity: str = "moderate",
    environment: str = "production",
    x: float = 5.0,
    y: float = 2.0,
    z: float = 10.0,
    tls_success: bool = True,
    tls_version: str | None = "TLSv1.3",
    cipher_suite: str | None = "TLS_AES_256_GCM_SHA384",
    cipher_bits: int | None = 256,
    hybrid_status: str = "Classical group negotiated",
    hybrid_group: str | None = "X25519",
    chain_verified: bool | None = True,
    host_verified: bool | None = True,
    days_expiry: int | None = 120,
    pk_type: str | None = "RSA",
    pk_bits: int | None = 2048,
    sig_alg: str | None = "sha256WithRSAEncryption",
) -> tuple[Asset, ScanResult]:
    now = datetime.now(timezone.utc)
    asset = Asset(
        name=name,
        host=f"{name.lower().replace(' ', '-')}.internal",
        port=443,
        environment=environment,
        owner="SecOps",
        data_sensitivity=sensitivity,
        x_confidentiality_years=x,
        y_migration_years=y,
        z_quantum_horizon_years=z,
        created_by_user_id=owner_user_id,
    )
    db.add(asset)
    db.flush()

    scan = ScanResult(
        asset_id=asset.id,
        scanned_at=now,
        tcp_connected=tls_success,
        tls_success=tls_success,
        sni_used=asset.host,
        tls_version=tls_version if tls_success else None,
        cipher_suite=cipher_suite if tls_success else None,
        cipher_bits=cipher_bits if tls_success else None,
        cert_verified=(chain_verified and host_verified) if (chain_verified is not None and host_verified is not None) else False,
        cert_chain_verified=chain_verified if tls_success else None,
        cert_hostname_verified=host_verified if tls_success else None,
        cert_days_until_expiry=days_expiry if tls_success else None,
        cert_not_after=(now + timedelta(days=days_expiry)) if (tls_success and days_expiry is not None) else None,
        cert_pubkey_type=pk_type if tls_success else None,
        cert_pubkey_bits=pk_bits if tls_success else None,
        cert_signature_alg=sig_alg if tls_success else None,
        scanner_version="QuantumAudit-Test/4.0",
        error_details="TCP timeout" if not tls_success else None,
        hybrid_probe_status=hybrid_status,
        hybrid_target_group="X25519MLKEM768",
        hybrid_observed_group=hybrid_group,
        hybrid_probe_reason=f"Test probe status={hybrid_status}",
        kex_source="OpenSSL CLI probe" if hybrid_status in {"Hybrid group confirmed", "Classical group negotiated"} else "Unavailable / Not observable",
        overall_completeness="Complete" if tls_success else "Unknown",
        summary_label=hybrid_status,
    )
    db.add(scan)
    db.flush()
    db.refresh(asset)
    return asset, scan


def test_risk_scoring_classifications_and_mitigations(isolated_app):
    db = db_mod.get_session()

    # 1. Critical endpoint: TLS 1.2 + Classical KEX + Expired cert + Mosca exceeded + Critical prod + Critical alert
    a_crit, s_crit = _make_asset_with_scan(
        db,
        name="Critical Billing Core",
        sensitivity="critical",
        environment="production",
        x=15.0,
        y=3.0,
        z=10.0,
        tls_version="TLSv1.2",
        cipher_suite="ECDHE-RSA-AES128-GCM-SHA256",
        cipher_bits=128,
        hybrid_status="Classical group negotiated",
        hybrid_group="secp256r1",
        chain_verified=False,
        host_verified=False,
        days_expiry=-5,
    )
    db.add(
        SecurityAlert(
            asset_id=a_crit.id,
            comparison_scan_id=s_crit.id,
            alert_type="tls_downgrade",
            severity="Critical",
            title="Critical downgrade alert",
            description="Downgraded to TLS 1.2",
            evidence="TLSv1.2",
            confidence="Confirmed",
            fingerprint="fp-crit-1",
            status="New",
        )
    )
    db.flush()
    db.refresh(a_crit)

    eval_crit = evaluate_asset_risk(a_crit)
    assert eval_crit.risk_category == "Critical"
    assert 75.0 <= eval_crit.risk_score <= 100.0
    assert eval_crit.evidence_confidence == "Confirmed"
    assert len(eval_crit.positive_drivers) >= 5

    # 2. High endpoint: TLS 1.3 + Classical X25519 + Mosca exceeded + Critical prod (never PQC-safe despite TLS 1.3 & AES-256!)
    a_high, _ = _make_asset_with_scan(
        db,
        name="High EHR Portal",
        sensitivity="critical",
        environment="production",
        x=12.0,
        y=3.0,
        z=10.0,
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        hybrid_status="Classical group negotiated",
        hybrid_group="X25519",
        days_expiry=18,
    )
    eval_high = evaluate_asset_risk(a_high)
    assert eval_high.risk_category == "High"
    assert 55.0 <= eval_high.risk_score < 75.0
    # Verify negative mitigations exist for TLS 1.3 & AES-256 while classical KEX still drives High risk
    assert any(f.contribution < 0 for f in eval_high.mitigating_factors)
    assert any("Classical key exchange" in f.factor for f in eval_high.positive_drivers)

    # 3. Medium endpoint: TLS 1.3 + Classical X25519 + Staging Moderate within horizon
    a_med, _ = _make_asset_with_scan(
        db,
        name="Medium Staging API",
        sensitivity="moderate",
        environment="staging",
        x=5.0,
        y=2.0,
        z=10.0,
        tls_version="TLSv1.3",
        hybrid_status="Classical group negotiated",
    )
    eval_med = evaluate_asset_risk(a_med)
    assert eval_med.risk_category == "Medium"
    assert 30.0 <= eval_med.risk_score < 55.0

    # 4. Low endpoint: TLS 1.3 + Hybrid X25519MLKEM768 + Valid cert + Low lab sensitivity
    # Explicitly preserves Classical PKI authentication factor (+8) alongside Hybrid KEX (-4) mitigation!
    a_low, _ = _make_asset_with_scan(
        db,
        name="Low Hybrid Lab",
        sensitivity="low",
        environment="lab",
        x=2.0,
        y=1.0,
        z=10.0,
        tls_version="TLSv1.3",
        hybrid_status="Hybrid group confirmed",
        hybrid_group="X25519MLKEM768",
    )
    eval_low = evaluate_asset_risk(a_low)
    assert eval_low.risk_category == "Low"
    assert 0.0 <= eval_low.risk_score < 30.0
    assert any("Hybrid post-quantum key exchange confirmed" in f.factor and f.contribution < 0 for f in eval_low.factors)
    assert any("Classical PKI certificate authentication" in f.factor and f.contribution > 0 for f in eval_low.factors)


def test_insufficient_evidence_missing_hndl_and_failed_scans(isolated_app):
    db = db_mod.get_session()

    # 1. Missing X, Y, Z must return Insufficient Data and never invent defaults
    missing_x = evaluate_hndl_safe(None, 2.0, 10.0)
    assert missing_x.has_sufficient_inputs is False
    assert missing_x.priority_tier == "Insufficient Data"
    assert missing_x.urgency_score is None
    assert missing_x.threshold_exceeded is None

    zero_z = evaluate_hndl_safe(5.0, 2.0, 0.0)
    assert zero_z.has_sufficient_inputs is False
    assert "Z" in zero_z.missing_fields[0]

    nan_y = evaluate_hndl_safe(5.0, float("nan"), 10.0)
    assert nan_y.has_sufficient_inputs is False

    # Asset with valid TLS scan + invalid z=0 must NOT hide technical findings, while preserving HNDL Insufficient Data
    a_bad_hndl, s_ok = _make_asset_with_scan(db, name="Missing HNDL Endpoint", z=0.0)
    eval_bad_hndl = evaluate_asset_risk(a_bad_hndl)
    assert eval_bad_hndl.technical_risk_category == "Medium"
    assert eval_bad_hndl.technical_risk_score == 25.0
    assert eval_bad_hndl.hndl.has_sufficient_inputs is False
    assert eval_bad_hndl.hndl.priority_tier == "Insufficient Data"
    assert eval_bad_hndl.evidence_confidence == "Partial"
    assert eval_bad_hndl.has_incomplete_evidence is True
    assert eval_bad_hndl.risk_category == "Medium"
    recs = generate_recommendations({"tls_success": True, "tls_version": "TLSv1.3"}, eval_bad_hndl.hndl)
    assert any("HNDL" in r.title for r in recs)

    # 2. Failed-only scan asset must remain Insufficient Evidence and never treat failed scan as evidence
    a_fail_only, _ = _make_asset_with_scan(
        db,
        name="Unreachable Asset",
        tls_success=False,
        hybrid_status="Inconclusive",
        hybrid_group=None,
    )
    eval_fail = evaluate_asset_risk(a_fail_only)
    assert eval_fail.risk_category == "Insufficient Evidence"
    assert eval_fail.scan_id is None
    assert eval_fail.latest_attempt_failed is True
    assert eval_fail.evidence_confidence == "Unknown"

    # 3. Scan #1 succeeded, Scan #2 failed -> Risk MUST use Scan #1 (not failed Scan #2!) and warn about failed attempt
    a_mixed, s_good = _make_asset_with_scan(db, name="Flaky Gateway", tls_success=True)
    s_fail = ScanResult(
        asset_id=a_mixed.id,
        scanned_at=s_good.scanned_at + timedelta(hours=1),
        tcp_connected=False,
        tls_success=False,
        scanner_version="QuantumAudit-Test/4.0",
        error_details="Connection refused",
        hybrid_probe_status="Inconclusive",
        overall_completeness="Unknown",
        summary_label="TLS Scan Failed",
    )
    db.add(s_fail)
    db.commit()
    db.refresh(a_mixed)

    eval_mixed = evaluate_asset_risk(a_mixed)
    assert eval_mixed.scan_id == s_good.id
    assert eval_mixed.latest_attempt_failed is True
    assert eval_mixed.latest_failed_scan_id == s_fail.id
    assert eval_mixed.risk_category != "Insufficient Evidence"

    # 4. Probe unavailable on TLS 1.3 -> Partial confidence, KEX contributes 0 pts (not weakness, not safety!)
    a_noprobe, _ = _make_asset_with_scan(
        db,
        name="No OpenSSL Probe",
        tls_version="TLSv1.3",
        hybrid_status="Probe unavailable",
        hybrid_group=None,
    )
    eval_noprobe = evaluate_asset_risk(a_noprobe)
    assert eval_noprobe.evidence_confidence == "Partial"
    kex_factors = [f for f in eval_noprobe.factors if f.dimension == "TLS Key Exchange"]
    assert len(kex_factors) == 1
    assert kex_factors[0].contribution == 0.0
    assert kex_factors[0].confidence == "Unknown"


def test_prioritization_roadmap_and_historical_risk_tracking(isolated_app):
    db = db_mod.get_session()

    a_high, _ = _make_asset_with_scan(
        db,
        name="High Risk App",
        sensitivity="critical",
        environment="production",
        x=15.0,
        y=3.0,
        z=10.0,
        tls_version="TLSv1.2",
        hybrid_status="Classical group negotiated",
    )
    a_low, _ = _make_asset_with_scan(
        db,
        name="Low Risk Hybrid Lab",
        sensitivity="low",
        environment="lab",
        x=2.0,
        y=1.0,
        z=10.0,
        tls_version="TLSv1.3",
        hybrid_status="Hybrid group confirmed",
        hybrid_group="X25519MLKEM768",
    )
    a_unscanned = Asset(
        name="Unscanned New Asset",
        host="new.internal",
        port=443,
        environment="production",
        owner="SecOps",
        data_sensitivity="high",
    )
    db.add(a_unscanned)
    db.commit()

    # Deterministic priority ranking puts Immediate/High before Unscanned Baseline before Low
    ranked = prioritize_assets([a_low, a_unscanned, a_high])
    assert [p.asset_id for p in ranked] == [a_high.id, a_unscanned.id, a_low.id]
    assert ranked[0].priority_category == "Immediate (P1)"
    assert ranked[1].priority_category == "Assess Baseline First"
    assert ranked[2].priority_category == "Monitor (P4)"

    # Roadmap has all 8 stages and keeps PKI separate in stage 5
    eval_high = evaluate_asset_risk(a_high)
    roadmap = build_migration_roadmap(a_high, eval_high)
    assert len(roadmap) == 8
    assert "PKI" in roadmap[4].title
    assert roadmap[1].status == "Action Required"  # Classical KEX identified

    # Historical risk snapshots: Baseline -> Decreased -> Remained unchanged -> Cross-asset error
    snap1 = record_risk_assessment(db, a_high, commit=True)
    assert snap1.trend_status == "Baseline assessment"

    # Simulate remediation: upgrade a_high to TLS 1.3 + Hybrid KEX
    latest_scan = a_high.scans[0]
    improved_scan = ScanResult(
        asset_id=a_high.id,
        scanned_at=latest_scan.scanned_at + timedelta(hours=1),
        tcp_connected=True,
        tls_success=True,
        sni_used=a_high.host,
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        cert_verified=True,
        cert_chain_verified=True,
        cert_hostname_verified=True,
        cert_days_until_expiry=200,
        cert_pubkey_type="RSA",
        cert_pubkey_bits=2048,
        cert_signature_alg="sha256WithRSAEncryption",
        scanner_version="QuantumAudit-Test/4.0",
        hybrid_probe_status="Hybrid group confirmed",
        hybrid_target_group="X25519MLKEM768",
        hybrid_observed_group="X25519MLKEM768",
        kex_source="OpenSSL CLI probe",
        overall_completeness="Complete",
        summary_label="Hybrid observed",
    )
    db.add(improved_scan)
    db.commit()
    db.expire(a_high, ["scans"])

    snap2 = record_risk_assessment(db, a_high, commit=True)
    assert snap2.trend_status == "Decreased"
    assert snap2.risk_score < snap1.risk_score
    assert snap2.previous_assessment_id == snap1.id

    snap3 = record_risk_assessment(db, a_high, commit=True)
    assert snap3.trend_status == "Remained unchanged"

    snap_other = record_risk_assessment(db, a_unscanned, commit=True)
    assert snap_other.risk_category == "Insufficient Evidence"
    comp_insuff = compare_risk_assessments(snap_other, snap_other)
    assert comp_insuff["status"] == "Cannot be compared due to insufficient evidence"

    with pytest.raises(ValidationError):
        compare_risk_assessments(snap1, snap_other)


def test_risk_rbac_isolation_and_dashboard_rendering(isolated_app):
    db = db_mod.get_session()
    u_admin = User(username="admin_p4", password_hash=hash_password("AdminPass123!"), role="admin", is_active=True)
    u_a1 = User(username="analyst_p4_a", password_hash=hash_password("AnalystAPass123"), role="analyst", is_active=True)
    u_a2 = User(username="analyst_p4_b", password_hash=hash_password("AnalystBPass123"), role="analyst", is_active=True)
    u_viewer = User(username="viewer_p4", password_hash=hash_password("ViewerPass123!"), role="viewer", is_active=True)
    db.add_all([u_admin, u_a1, u_a2, u_viewer])
    db.flush()

    asset_a1, _ = _make_asset_with_scan(db, name="Analyst A Endpoint", owner_user_id=u_a1.id)
    asset_a2, _ = _make_asset_with_scan(db, name="Analyst B Endpoint", owner_user_id=u_a2.id)
    db.commit()

    client = isolated_app.test_client()

    # Log in as analyst_p4_a
    tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok, "username": "analyst_p4_a", "password": "AnalystAPass123"})

    dash = client.get("/")
    assert dash.status_code == 200
    assert b"Cryptographic Risk Intelligence" in dash.data
    assert b"Analyst A Endpoint" in dash.data
    assert b"Analyst B Endpoint" not in dash.data

    risk_page = client.get("/risk")
    assert risk_page.status_code == 200
    assert b"Prioritized Migration Ranking" in risk_page.data
    assert b"Analyst B Endpoint" not in risk_page.data

    # Own asset risk page OK + snapshot creation works
    own_risk = client.get(f"/assets/{asset_a1.id}/risk")
    assert own_risk.status_code == 200
    assert b"Explainable Risk Factor Breakdown" in own_risk.data
    assert b"8-Stage PQC Migration Roadmap" in own_risk.data
    snap_tok = _csrf(own_risk.data)
    snap_post = client.post(
        f"/assets/{asset_a1.id}/risk/assess",
        data={"_csrf_token": snap_tok},
        follow_redirects=True,
    )
    assert snap_post.status_code == 200
    assert b"Recorded risk assessment snapshot" in snap_post.data

    # Cross-analyst access blocked 403
    assert client.get(f"/assets/{asset_a2.id}/risk").status_code == 403
    assert client.post(f"/assets/{asset_a2.id}/risk/assess", data={"_csrf_token": snap_tok}).status_code == 403

    # Viewer cannot mutate (403 on POST /risk/assess), but can read / and /risk
    out_tok = _csrf(client.get("/").data)
    client.post("/auth/logout", data={"_csrf_token": out_tok})
    v_tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": v_tok, "username": "viewer_p4", "password": "ViewerPass123!"})
    assert client.get("/risk").status_code == 200
    v_csrf = _csrf(client.get("/risk").data)
    assert client.post(f"/assets/{asset_a1.id}/risk/assess", data={"_csrf_token": v_csrf}).status_code == 403


def test_regression_cipher_separation_and_priority_no_penalty(isolated_app):
    db = db_mod.get_session()

    # 1. TLS_AES_128_GCM_SHA256 must incur +5.0 128-bit risk factor (NOT AES-256 -2.0!)
    a_128, _ = _make_asset_with_scan(
        db,
        name="AES128 Endpoint",
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_128_GCM_SHA256",
        cipher_bits=None,
        hybrid_status="Hybrid group confirmed",
        hybrid_group="X25519MLKEM768",
    )
    a_chacha, _ = _make_asset_with_scan(
        db,
        name="ChaCha Endpoint",
        tls_version="TLSv1.3",
        cipher_suite="TLS_CHACHA20_POLY1305_SHA256",
        cipher_bits=None,
        hybrid_status="Hybrid group confirmed",
        hybrid_group="X25519MLKEM768",
    )
    a_256, _ = _make_asset_with_scan(
        db,
        name="AES256 Endpoint",
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        hybrid_status="Hybrid group confirmed",
        hybrid_group="X25519MLKEM768",
    )
    e_128 = evaluate_asset_risk(a_128)
    e_chacha = evaluate_asset_risk(a_chacha)
    e_256 = evaluate_asset_risk(a_256)
    sym_128 = [f for f in e_128.factors if f.dimension == "Symmetric Cipher"][0]
    sym_chacha = [f for f in e_chacha.factors if f.dimension == "Symmetric Cipher"][0]
    sym_256 = [f for f in e_256.factors if f.dimension == "Symmetric Cipher"][0]
    assert sym_128.contribution == 5.0
    assert sym_chacha.contribution == -2.0
    assert sym_256.contribution == -2.0

    # 2. Critical technical findings with missing HNDL Z=0 must remain Critical and preserve high priority
    a_crit_nohndl, _ = _make_asset_with_scan(
        db,
        name="Critical Missing HNDL",
        sensitivity="critical",
        environment="production",
        z=0.0,
        tls_version="TLSv1.2",
        cipher_suite="TLS_AES_128_GCM_SHA256",
        cipher_bits=128,
        hybrid_status="Classical group negotiated",
        hybrid_group="secp256r1",
        chain_verified=False,
        days_expiry=-1,
    )
    prof_crit = prioritize_single_asset(a_crit_nohndl)
    assert prof_crit.risk_evaluation.technical_risk_category == "Critical"
    assert prof_crit.risk_evaluation.risk_category == "Critical"
    assert prof_crit.risk_evaluation.hndl.priority_tier == "Insufficient Data"
    assert prof_crit.risk_evaluation.has_incomplete_evidence is True
    assert prof_crit.priority_category == "Immediate (P1)"
    assert prof_crit.priority_score >= 75.0
    assert prof_crit.has_incomplete_evidence is True
    assert any("HNDL inputs unavailable" in n for n in prof_crit.uncertainty_notes)

    # 3. Partial evidence (Probe unavailable) must NOT apply a -2 priority penalty
    a_partial_probe, _ = _make_asset_with_scan(
        db,
        name="Partial Probe Asset",
        sensitivity="high",
        environment="production",
        x=10.0,
        y=2.0,
        z=10.0,
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        hybrid_status="Probe unavailable",
        hybrid_group=None,
    )
    prof_partial = prioritize_single_asset(a_partial_probe)
    expected_no_penalty = round(
        (0.45 * prof_partial.risk_evaluation.risk_score)
        + (0.35 * prof_partial.risk_evaluation.hndl.urgency_score)
        + 5.0,  # readiness_gap for unavailable probe
        1,
    )
    assert prof_partial.risk_evaluation.evidence_confidence == "Partial"
    assert prof_partial.priority_score == expected_no_penalty
    assert prof_partial.has_incomplete_evidence is True


def test_regression_incomplete_hndl_priority_vs_complete_hndl(isolated_app):
    """Compare priority scores across identical technical endpoints with complete vs missing HNDL inputs."""
    db = db_mod.get_session()

    common_tech = {
        "sensitivity": "high",
        "environment": "production",
        "tls_version": "TLSv1.2",
        "cipher_suite": "TLS_AES_128_GCM_SHA256",
        "cipher_bits": 128,
        "hybrid_status": "Classical group negotiated",
        "hybrid_group": "secp256r1",
    }
    # 1. Missing HNDL (z=0.0 -> HNDL Insufficient Data, no invented defaults)
    a_missing, _ = _make_asset_with_scan(db, name="Comparable Missing HNDL", z=0.0, **common_tech)
    # 2. Complete moderate HNDL (5 + 2 <= 10)
    a_mod_hndl, _ = _make_asset_with_scan(db, name="Comparable Moderate HNDL", x=5.0, y=2.0, z=10.0, **common_tech)
    # 3. Complete high HNDL (12 + 3 > 10)
    a_high_hndl, _ = _make_asset_with_scan(db, name="Comparable High HNDL", x=12.0, y=3.0, z=10.0, **common_tech)
    # 4. Low technical risk + missing HNDL
    a_low_missing, _ = _make_asset_with_scan(
        db,
        name="Low Tech Missing HNDL",
        sensitivity="low",
        environment="lab",
        z=0.0,
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        hybrid_status="Hybrid group confirmed",
        hybrid_group="X25519MLKEM768",
    )
    # 5. Unscanned asset missing essential TLS baseline
    a_no_tls = Asset(
        name="Unscanned Essential TLS Missing",
        host="unscanned-p4.internal",
        port=443,
        environment="production",
        owner="SecOps",
        data_sensitivity="critical",
        x_confidentiality_years=10.0,
        y_migration_years=2.0,
        z_quantum_horizon_years=10.0,
    )
    db.add(a_no_tls)
    db.commit()

    p_missing = prioritize_single_asset(a_missing)
    p_mod = prioritize_single_asset(a_mod_hndl)
    p_high = prioritize_single_asset(a_high_hndl)
    p_low_missing = prioritize_single_asset(a_low_missing)
    p_no_tls = prioritize_single_asset(a_no_tls)

    # Exact formula check for incomplete HNDL: 100% of observable risk_score + alerts + readiness_gap (no 0.80 reduction)
    assert p_missing.risk_evaluation.technical_risk_category == "Critical"
    assert p_missing.risk_evaluation.hndl.priority_tier == "Insufficient Data"
    assert p_missing.priority_score == round(min(100.0, p_missing.risk_evaluation.risk_score + 10.0), 1)
    assert p_missing.priority_score >= p_mod.priority_score
    assert p_missing.priority_category == "Near-Term (P2)"
    assert p_high.priority_score >= p_missing.priority_score
    assert any("HNDL inputs unavailable" in note for note in p_missing.uncertainty_notes)
    assert "Assessment Required:" in p_missing.assessment_requirement and "HNDL" in p_missing.assessment_requirement

    # Low technical risk stays Monitor (P4) while still flagging explicit HNDL assessment requirement
    assert p_low_missing.priority_category == "Monitor (P4)"
    assert p_low_missing.has_incomplete_evidence is True
    assert "HNDL" in p_low_missing.assessment_requirement

    # Missing essential TLS baseline always stays Assess Baseline First
    assert p_no_tls.priority_category == "Assess Baseline First"
    assert "TLS" in p_no_tls.assessment_requirement


def test_historical_methodology_versioning_and_comparison_safety(isolated_app):
    db = db_mod.get_session()
    u_admin = User(username="admin_ver", password_hash=hash_password("AdminVerPass123"), role="admin", is_active=True)
    db.add(u_admin)
    db.flush()

    asset, scan = _make_asset_with_scan(
        db,
        name="Versioned Endpoint",
        owner_user_id=u_admin.id,
        sensitivity="high",
        environment="production",
        x=10.0,
        y=2.0,
        z=10.0,
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        hybrid_status="Classical group negotiated",
        hybrid_group="X25519",
    )

    # Insert an explicit legacy Phase4-v1 assessment record (different score, preserved untouched)
    legacy_snap1 = RiskAssessment(
        asset_id=asset.id,
        scan_id=scan.id,
        assessed_at=scan.scanned_at - timedelta(days=2),
        formula_version="Phase4-v1",
        methodology_version="Phase4-v1",
        risk_score=44.5,
        risk_category="Medium",
        evidence_confidence="Confirmed",
        technical_risk_points=25.0,
        hndl_risk_points=19.5,
        alert_risk_points=0.0,
        hndl_urgency_score=77.0,
        hndl_tier="Critical",
        hndl_threshold_exceeded=True,
        priority_score=57.0,
        priority_category="Near-Term (P2)",
        trend_status="Baseline assessment",
        factors_json="[]",
        summary="Legacy baseline record",
    )
    legacy_snap2 = RiskAssessment(
        asset_id=asset.id,
        scan_id=scan.id,
        assessed_at=scan.scanned_at - timedelta(days=1),
        formula_version="Phase4-v1",
        methodology_version="Phase4-v1",
        risk_score=52.5,
        risk_category="Medium",
        evidence_confidence="Confirmed",
        technical_risk_points=33.0,
        hndl_risk_points=19.5,
        alert_risk_points=0.0,
        hndl_urgency_score=77.0,
        hndl_tier="Critical",
        hndl_threshold_exceeded=True,
        priority_score=60.6,
        priority_category="Near-Term (P2)",
        trend_status="Increased",
        factors_json="[]",
        summary="Legacy follow-up record",
    )
    db.add_all([legacy_snap1, legacy_snap2])
    db.commit()

    # 1. Verify legacy identification and matching-version comparison among legacy records
    assert CURRENT_METHODOLOGY_VERSION == "Phase4-v2"
    assert legacy_snap1.is_current_methodology is False
    assert legacy_snap1.methodology_label == "Legacy Methodology"
    comp_legacy_match = compare_risk_assessments(legacy_snap1, legacy_snap2)
    assert comp_legacy_match["compatible_methodology"] is True
    assert comp_legacy_match["status"] == "Increased"
    assert comp_legacy_match["delta_points"] == 8.0

    # 2. Record new snapshot under current Phase4-v2 methodology; legacy rows MUST NOT be altered
    new_snap = record_risk_assessment(db, asset, commit=True)
    assert new_snap.methodology_version == "Phase4-v2"
    assert new_snap.formula_version == "Phase4-v2"
    assert new_snap.is_current_methodology is True
    assert new_snap.methodology_label == "Current Methodology"
    assert new_snap.trend_status == "Methodology changed — not directly comparable"

    # Legacy records preserved identically without silent recalculation
    db.refresh(legacy_snap1)
    db.refresh(legacy_snap2)
    assert legacy_snap1.risk_score == 44.5
    assert legacy_snap2.risk_score == 52.5
    assert legacy_snap2.methodology_version == "Phase4-v1"

    # 3. Direct comparison across different methodology versions never claims Increased/Decreased
    cross_ver = compare_risk_assessments(legacy_snap2, new_snap)
    assert cross_ver["compatible_methodology"] is False
    assert cross_ver["status"] == "Methodology changed — not directly comparable"
    assert cross_ver["delta_points"] is None
    assert cross_ver["previous_methodology_version"] == "Phase4-v1"
    assert cross_ver["current_methodology_version"] == "Phase4-v2"
    assert cross_ver["previous_score"] == 52.5

    # 4. Matching-version comparison among Phase4-v2 snapshots works normally
    next_snap = record_risk_assessment(db, asset, commit=True)
    assert next_snap.methodology_version == "Phase4-v2"
    assert next_snap.trend_status == "Remained unchanged"

    # 5. Verify UI renders both Current Methodology and Legacy Methodology labels cleanly
    client = isolated_app.test_client()
    tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok, "username": "admin_ver", "password": "AdminVerPass123"})

    detail_resp = client.get(f"/assets/{asset.id}/risk")
    assert detail_resp.status_code == 200
    assert b"Current Methodology" in detail_resp.data
    assert b"Legacy Methodology" in detail_resp.data
    assert b"Phase4-v2" in detail_resp.data
    assert b"Phase4-v1" in detail_resp.data

    overview_resp = client.get("/risk")
    assert overview_resp.status_code == 200
    assert b"Current Methodology" in overview_resp.data
    assert b"Legacy Methodology" in overview_resp.data


def test_schema_v7_migration_backfills_legacy_risk_methodology_without_recalculation(tmp_path: Path):
    pre_v7_db = tmp_path / "pre_v7_risk.db"
    conn = sqlite3.connect(pre_v7_db)
    conn.executescript(
        """
        CREATE TABLE schema_meta (key VARCHAR(64) PRIMARY KEY, value VARCHAR(128) NOT NULL);
        INSERT INTO schema_meta VALUES ('schema_version', '6');
        CREATE TABLE assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(120) NOT NULL,
            host VARCHAR(255) NOT NULL,
            port INTEGER NOT NULL,
            environment VARCHAR(32) NOT NULL,
            owner VARCHAR(120) NOT NULL,
            data_sensitivity VARCHAR(32) NOT NULL,
            x_confidentiality_years FLOAT NOT NULL,
            y_migration_years FLOAT NOT NULL,
            z_quantum_horizon_years FLOAT NOT NULL,
            notes TEXT NOT NULL,
            is_demo_sample BOOLEAN NOT NULL,
            created_by_user_id INTEGER,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL
        );
        CREATE TABLE scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id INTEGER NOT NULL,
            scanned_at DATETIME NOT NULL,
            is_demo_sample BOOLEAN NOT NULL,
            tcp_connected BOOLEAN NOT NULL,
            tls_success BOOLEAN NOT NULL,
            resolved_ip VARCHAR(64),
            sni_used VARCHAR(255),
            tls_version VARCHAR(64),
            cipher_suite VARCHAR(128),
            cipher_bits INTEGER,
            cert_verified BOOLEAN,
            cert_chain_verified BOOLEAN,
            cert_chain_error TEXT,
            cert_hostname_verified BOOLEAN,
            cert_hostname_error TEXT,
            cert_verification_error TEXT,
            cert_parse_error TEXT,
            cert_subject TEXT,
            cert_issuer TEXT,
            cert_not_before DATETIME,
            cert_not_after DATETIME,
            cert_days_until_expiry INTEGER,
            cert_pubkey_type VARCHAR(64),
            cert_pubkey_bits INTEGER,
            cert_signature_alg VARCHAR(128),
            scanner_version VARCHAR(128) NOT NULL,
            error_details TEXT,
            hybrid_probe_status VARCHAR(64) NOT NULL,
            hybrid_target_group VARCHAR(64),
            hybrid_observed_group VARCHAR(64),
            hybrid_probe_reason TEXT,
            openssl_version VARCHAR(128),
            hybrid_probe_output_excerpt TEXT,
            kex_source VARCHAR(64),
            overall_completeness VARCHAR(64) NOT NULL,
            summary_label VARCHAR(128) NOT NULL
        );
        CREATE TABLE risk_assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id INTEGER NOT NULL,
            scan_id INTEGER,
            assessed_at DATETIME NOT NULL,
            formula_version VARCHAR(32) NOT NULL,
            risk_score FLOAT NOT NULL,
            risk_category VARCHAR(32) NOT NULL,
            evidence_confidence VARCHAR(32) NOT NULL,
            technical_risk_points FLOAT NOT NULL,
            hndl_risk_points FLOAT NOT NULL,
            alert_risk_points FLOAT NOT NULL,
            hndl_urgency_score FLOAT,
            hndl_tier VARCHAR(32) NOT NULL,
            hndl_threshold_exceeded BOOLEAN,
            priority_score FLOAT NOT NULL,
            priority_category VARCHAR(48) NOT NULL,
            trend_status VARCHAR(64) NOT NULL,
            previous_assessment_id INTEGER,
            factors_json TEXT NOT NULL,
            summary TEXT NOT NULL
        );
        INSERT INTO assets VALUES (
            1, 'Migrated Asset', '127.0.0.1', 8443, 'production', 'SecOps', 'high',
            10.0, 2.0, 10.0, '', 0, NULL, '2026-12-01 00:00:00', '2026-12-01 00:00:00'
        );
        INSERT INTO scan_results (
            id, asset_id, scanned_at, is_demo_sample, tcp_connected, tls_success,
            sni_used, tls_version, cipher_suite, cipher_bits, cert_verified,
            cert_chain_verified, cert_hostname_verified, scanner_version,
            hybrid_probe_status, overall_completeness, summary_label
        ) VALUES (
            1, 1, '2026-12-01 00:00:00', 0, 1, 1,
            NULL, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384', 256, 1,
            1, 0, 'QuantumAudit/4.0', 'Classical group negotiated', 'Complete', 'Classical'
        );
        INSERT INTO risk_assessments VALUES (
            1, 1, 1, '2026-12-01 00:00:00', 'Phase4-v1', 61.5, 'High', 'Confirmed',
            35.0, 26.5, 0.0, 77.0, 'Critical', 1, 67.2, 'Near-Term (P2)',
            'Baseline assessment', NULL, '[]', 'Stored pre-v7 legacy risk record'
        );
        """
    )
    conn.commit()
    conn.close()

    try:
        db_mod.init_db(f"sqlite:///{pre_v7_db.as_posix()}")
        db = db_mod.get_session()
        cols = {c["name"] for c in inspect(db.bind).get_columns("risk_assessments")}
        assert "methodology_version" in cols

        legacy_row = db.query(RiskAssessment).filter(RiskAssessment.id == 1).first()
        assert legacy_row is not None
        assert legacy_row.methodology_version == "Phase4-v1"
        assert legacy_row.methodology_label == "Legacy Methodology"
        assert legacy_row.risk_score == 61.5
        assert legacy_row.priority_score == 67.2
        assert legacy_row.summary == "Stored pre-v7 legacy risk record"

        asset = db.query(Asset).filter(Asset.id == 1).first()
        new_row = record_risk_assessment(db, asset, commit=True)
        assert new_row.methodology_version == "Phase4-v2"
        assert new_row.methodology_label == "Current Methodology"
        assert new_row.trend_status == "Methodology changed — not directly comparable"
    finally:
        db_mod.shutdown_session()
        if db_mod._engine is not None:
            db_mod._engine.dispose()



