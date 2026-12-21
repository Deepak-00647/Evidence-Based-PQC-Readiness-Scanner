"""Integration tests for Flask routes, PDF generation, live TLS server scanning, and OpenSSL fallback."""

from __future__ import annotations

import base64
import datetime
import http.server
import ipaddress
import json
import re
import ssl
import threading
import zlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import create_app
from assessment.risk_intelligence import record_risk_assessment
from reporting.pdf_report import build_audit_pdf
from scanning.hybrid_probe import OUTCOME_PROBE_UNAVAILABLE, probe_hybrid_group
from scanning.tls_scanner import scan_tls_endpoint
from storage import database as db_mod
from storage.models import Asset, AssessmentFinding, RiskAssessment, ScanResult

CSRF_RE = re.compile(rb'name="_csrf_token"\s+value="([^"]+)"')


def _extract_csrf(html: bytes) -> str:
    match = CSRF_RE.search(html)
    assert match is not None, "Expected CSRF token in HTML response"
    return match.group(1).decode("utf-8")


def _create_ephemeral_cert(
    tmp_path: Path,
    *,
    include_ip_san: bool = False,
    expired: bool = False,
) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    if expired:
        not_before = now - datetime.timedelta(days=30)
        not_after = now - datetime.timedelta(days=2)
    else:
        not_before = now - datetime.timedelta(days=1)
        not_after = now + datetime.timedelta(days=15)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    if include_ip_san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )

    cert = builder.sign(key, hashes.SHA256())
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_live_tls_scan_separated_chain_and_san_verification(tmp_path: Path):
    # Case 1: Self-signed cert WITHOUT IP SAN -> chain=False, hostname/IP SAN=False, verified=False
    cert_path, key_path = _create_ephemeral_cert(tmp_path, include_ip_san=False)

    class QuietHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

    httpd = http.server.HTTPServer(("127.0.0.1", 0), QuietHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        obs = scan_tls_endpoint("127.0.0.1", port, timeout=4.0)
        assert obs.tcp_connected is True
        assert obs.tls_success is True
        assert obs.tls_version in {"TLSv1.3", "TLSv1.2"}
        assert obs.cipher_suite is not None
        assert obs.cert_chain_verified is False
        assert obs.cert_hostname_verified is False
        assert obs.cert_verified is False
        assert obs.cert_parse_error is None
        assert obs.cert_pubkey_type == "RSA"
        assert obs.cert_pubkey_bits == 2048
        assert obs.cert_days_until_expiry is not None

        probe = probe_hybrid_group("127.0.0.1", port, openssl_bin=None, timeout=3.0)
        assert probe.status == OUTCOME_PROBE_UNAVAILABLE
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_live_tls_scan_detects_matching_ip_san_and_expired_cert(tmp_path: Path):
    cert_path, key_path = _create_ephemeral_cert(tmp_path, include_ip_san=True, expired=True)

    class QuietHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

    httpd = http.server.HTTPServer(("127.0.0.1", 0), QuietHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        obs = scan_tls_endpoint("127.0.0.1", port, timeout=4.0)
        assert obs.tls_success is True
        assert obs.cert_chain_verified is False  # expired + self-signed
        assert obs.cert_hostname_verified is True  # IP SAN 127.0.0.1 matched cleanly!
        assert obs.cert_verified is False
        assert obs.cert_days_until_expiry is not None and obs.cert_days_until_expiry < 0
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_web_app_workflow_and_pdf_generation(tmp_path: Path):
    db_file = tmp_path / "test_qa.db"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_URL": f"sqlite:///{db_file.as_posix()}",
            "INSTANCE_DIR": tmp_path / "instance",
            "UPLOAD_DIR": tmp_path / "uploads",
        }
    )
    client = app.test_client()

    # Initial setup creates admin account
    setup_page = client.get("/auth/setup")
    assert setup_page.status_code == 200
    token = _extract_csrf(setup_page.data)

    resp = client.post(
        "/auth/setup",
        data={
            "_csrf_token": token,
            "username": "admin1",
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"Security &amp; PQC Readiness Dashboard" in resp.data

    # Main pages load
    for path in ("/", "/assets", "/assets/new", "/hndl", "/actions", "/pcap", "/tools", "/auth/users"):
        resp = client.get(path)
        assert resp.status_code == 200

    # Create asset
    new_page = client.get("/assets/new")
    token = _extract_csrf(new_page.data)
    resp = client.post(
        "/assets/new",
        data={
            "_csrf_token": token,
            "name": "Local Test Service",
            "host": "127.0.0.1",
            "port": "443",
            "environment": "lab",
            "owner": "QA Team",
            "data_sensitivity": "high",
            "x_confidentiality_years": "8",
            "y_migration_years": "3",
            "z_quantum_horizon_years": "10",
            "notes": "Test note",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"Local Test Service" in resp.data

    # Seed demo samples & verify PDF generation succeeds
    dash_page = client.get("/")
    token = _extract_csrf(dash_page.data)
    resp = client.post("/demo/seed", data={"_csrf_token": token}, follow_redirects=True)
    assert resp.status_code == 200
    assert b"DEMO SAMPLE" in resp.data

    pdf_resp = client.get("/reports/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF")


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    chunks: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", pdf_bytes, re.S):
        raw = match.group(1).strip()
        decoded = raw
        if raw.endswith(b"~>"):
            try:
                decoded = zlib.decompress(base64.a85decode(raw[:-2], foldspaces=True))
            except Exception:
                pass
        else:
            try:
                decoded = zlib.decompress(raw)
            except zlib.error:
                pass
        chunks.append(decoded.decode("latin1", errors="ignore"))
    literals = re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", "\n".join(chunks))
    joined = "".join(literals).replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
    return re.sub(r"\s+", " ", joined)


def test_pdf_phase4_risk_intelligence_safe_hndl_and_legacy_preservation(tmp_path: Path):
    db_file = tmp_path / "pdf_phase4.db"
    app = create_app(
        {
            "TESTING": True,
            "SCHEDULER_ENABLED": False,
            "DATABASE_URL": f"sqlite:///{db_file.as_posix()}",
            "INSTANCE_DIR": tmp_path / "instance",
            "UPLOAD_DIR": tmp_path / "uploads",
        }
    )

    try:
        db = db_mod.get_session()
        now = datetime.datetime.now(datetime.timezone.utc)

        # 1. Asset with complete Phase 4 RiskAssessment (Phase4-v2) + TLS/PQC evidence
        a_complete = Asset(
            name="PDF Complete Risk Asset",
            host="pdf-complete.internal",
            port=443,
            environment="production",
            owner="SecOps",
            data_sensitivity="high",
            x_confidentiality_years=10.0,
            y_migration_years=2.0,
            z_quantum_horizon_years=10.0,
        )
        db.add(a_complete)
        db.flush()

        s_complete = ScanResult(
            asset_id=a_complete.id,
            scanned_at=now,
            tcp_connected=True,
            tls_success=True,
            sni_used="pdf-complete.internal",
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
            cert_verified=True,
            cert_chain_verified=True,
            cert_hostname_verified=True,
            cert_days_until_expiry=120,
            cert_pubkey_type="RSA",
            cert_pubkey_bits=2048,
            cert_signature_alg="sha256WithRSAEncryption",
            scanner_version="QuantumAudit-Test/4.0",
            hybrid_probe_status="Classical group negotiated",
            hybrid_target_group="X25519MLKEM768",
            hybrid_observed_group="X25519",
            kex_source="OpenSSL CLI probe",
            overall_completeness="Complete",
            summary_label="Classical group negotiated",
        )
        db.add(s_complete)
        db.flush()
        db.add(
            AssessmentFinding(
                scan_id=s_complete.id,
                category="Key-Exchange Group",
                status="Classical group negotiated",
                finding="Classical X25519 observed.",
                evidence="OpenSSL reported X25519",
                confidence="Confirmed",
                limitations="Single handshake",
            )
        )
        db.flush()
        db.refresh(a_complete)
        snap_v2 = record_risk_assessment(db, a_complete, commit=True)

        # 2. Asset with NO RiskAssessment and missing/invalid HNDL (z=0.0 -> Insufficient Data)
        a_no_ra_invalid_hndl = Asset(
            name="PDF Missing HNDL No Snapshot",
            host="pdf-missing-hndl.internal",
            port=8443,
            environment="staging",
            owner="AppSec",
            data_sensitivity="moderate",
            x_confidentiality_years=5.0,
            y_migration_years=2.0,
            z_quantum_horizon_years=0.0,
        )
        db.add(a_no_ra_invalid_hndl)
        db.flush()

        # 3. Asset with invalid HNDL (x=-1.0) + legacy Phase4-v1 persisted RiskAssessment (must NOT be recalculated)
        a_legacy = Asset(
            name="PDF Legacy Snapshot Asset",
            host="pdf-legacy.internal",
            port=443,
            environment="production",
            owner="Platform",
            data_sensitivity="critical",
            x_confidentiality_years=-1.0,
            y_migration_years=2.0,
            z_quantum_horizon_years=10.0,
        )
        db.add(a_legacy)
        db.flush()
        legacy_ra = RiskAssessment(
            asset_id=a_legacy.id,
            scan_id=None,
            assessed_at=now - datetime.timedelta(days=5),
            formula_version="Phase4-v1",
            methodology_version="Phase4-v1",
            risk_score=64.0,
            risk_category="High",
            evidence_confidence="Partial",
            technical_risk_points=42.0,
            hndl_risk_points=22.0,
            alert_risk_points=0.0,
            hndl_urgency_score=None,
            hndl_tier="Insufficient Data",
            hndl_threshold_exceeded=None,
            priority_score=64.0,
            priority_category="Near-Term (P2)",
            trend_status="Baseline assessment",
            factors_json=json.dumps(
                [
                    {
                        "dimension": "Legacy Dimension",
                        "factor": "Stored legacy risk factor",
                        "contribution": 42.0,
                        "confidence": "Partial",
                        "evidence": "Legacy evidence record",
                        "limitations": "Legacy limitation",
                    }
                ]
            ),
            summary="Stored legacy assessment",
        )
        db.add(legacy_ra)
        db.commit()

        db.refresh(a_complete)
        db.refresh(a_no_ra_invalid_hndl)
        db.refresh(a_legacy)

        # 4. In-memory Asset with None HNDL inputs (missing X/Y/Z) must also render safely
        a_none_hndl = Asset(
            id=999,
            name="PDF None HNDL Asset",
            host="pdf-none-hndl.internal",
            port=443,
            environment="lab",
            owner="Lab",
            data_sensitivity="low",
            x_confidentiality_years=None,
            y_migration_years=None,
            z_quantum_horizon_years=None,
        )

        pdf_bytes = build_audit_pdf(
            [a_complete, a_no_ra_invalid_hndl, a_legacy, a_none_hndl],
            app_version="4.0.0-phase4",
        )
        assert pdf_bytes.startswith(b"%PDF-")
        text = _extract_pdf_text(pdf_bytes)

        # Complete Phase 4 RiskAssessment + TLS/PQC info + Phase4-v2 methodology
        assert "PDF Complete Risk Asset" in text
        assert "Phase4-v2 (Current Methodology)" in text
        assert f"{snap_v2.risk_score}/100 ({snap_v2.risk_category})" in text
        assert f"{snap_v2.priority_score}/100 ({snap_v2.priority_category})" in text
        assert "TLSv1.3" in text
        assert "TLS_AES_256_GCM_SHA384" in text
        assert "Classical group negotiated" in text
        assert "Stored Risk Factor Breakdown" in text
        assert "Relevant Migration Roadmap Recommendations" in text

        # No RiskAssessment + invalid HNDL (z=0.0) & None HNDL handled safely without inventing values
        assert "PDF Missing HNDL No Snapshot" in text
        assert "PDF None HNDL Asset" in text
        assert "Phase 4 Risk Intelligence: Unavailable" in text
        assert "Insufficient Data" in text
        assert "No invented defaults were substituted." in text

        # Legacy Phase4-v1 assessment preserved verbatim (not recalculated) & NaN HNDL safe
        assert "PDF Legacy Snapshot Asset" in text
        assert "Phase4-v1 (Legacy Methodology)" in text
        assert "64.0/100 (High)" in text
        assert "Stored legacy risk factor" in text

        # Confirm DB legacy record was not mutated
        db.refresh(legacy_ra)
        assert legacy_ra.risk_score == 64.0
        assert legacy_ra.methodology_version == "Phase4-v1"
        assert legacy_ra.priority_score == 64.0
    finally:
        db_mod.shutdown_session()
        if db_mod._engine is not None:
            db_mod._engine.dispose()
