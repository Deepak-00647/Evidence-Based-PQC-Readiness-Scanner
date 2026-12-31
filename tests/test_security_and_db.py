"""Tests for CSRF, open-redirect prevention, RBAC, DB integrity, and schema upgrades."""

from __future__ import annotations

import io
import re
import sqlite3
from pathlib import Path

import pytest
from sqlalchemy import inspect, text

from app import create_app
from core.security import is_safe_redirect_url, safe_redirect_target
from core.target_policy import ScanRateLimiter, TargetPolicy, resolve_and_validate_target
from core.validation import ValidationError
from migration.service import create_migration_action
from storage.database import get_session, init_db, shutdown_session
from storage.models import Asset, ScanResult

CSRF_RE = re.compile(rb'name="_csrf_token"\s+value="([^"]+)"')


def _csrf(resp_data: bytes) -> str:
    m = CSRF_RE.search(resp_data)
    assert m is not None, "CSRF token missing from form"
    return m.group(1).decode("utf-8")


def _make_app(tmp_path: Path):
    db_file = tmp_path / "sec.db"
    return create_app(
        {
            "TESTING": True,
            "DATABASE_URL": f"sqlite:///{db_file.as_posix()}",
            "INSTANCE_DIR": tmp_path / "instance",
            "UPLOAD_DIR": tmp_path / "uploads",
        }
    )


def _setup_admin(client):
    r = client.get("/auth/setup")
    token = _csrf(r.data)
    resp = client.post(
        "/auth/setup",
        data={
            "_csrf_token": token,
            "username": "admin_user",
            "password": "AdminPassword123",
            "confirm_password": "AdminPassword123",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    return resp.data


def test_safe_redirect_url_blocks_external_and_protocol_relative():
    assert is_safe_redirect_url("/assets") is True
    assert is_safe_redirect_url("/actions?status=Open") is True
    assert is_safe_redirect_url("https://evil.example/phish") is False
    assert is_safe_redirect_url("//evil.example") is False
    assert is_safe_redirect_url("javascript:alert(1)") is False
    assert safe_redirect_target("https://evil.example", "/actions") == "/actions"
    assert safe_redirect_target("//evil.example", "/actions") == "/actions"


def test_csrf_enforced_and_rbac_protects_routes(tmp_path: Path):
    app = _make_app(tmp_path)
    client = app.test_client()

    # Unauthenticated access redirects to setup when no users exist
    r0 = client.get("/", follow_redirects=False)
    assert r0.status_code == 302
    assert "/auth/setup" in r0.headers["Location"]

    # Missing CSRF token returns 403
    bad_post = client.post("/auth/setup", data={"username": "a", "password": "Password123"})
    assert bad_post.status_code == 403

    _setup_admin(client)

    # Admin creates a viewer and an analyst account
    users_page = client.get("/auth/users")
    assert users_page.status_code == 200
    token = _csrf(users_page.data)

    r_viewer = client.post(
        "/auth/users",
        data={
            "_csrf_token": token,
            "username": "viewer1",
            "password": "ViewerPassword123",
            "role": "viewer",
        },
        follow_redirects=True,
    )
    assert r_viewer.status_code == 200
    assert b"viewer1" in r_viewer.data

    token = _csrf(r_viewer.data)
    r_analyst = client.post(
        "/auth/users",
        data={
            "_csrf_token": token,
            "username": "analyst1",
            "password": "AnalystPassword123",
            "role": "analyst",
        },
        follow_redirects=True,
    )
    assert r_analyst.status_code == 200
    assert b"analyst1" in r_analyst.data

    # Logout admin
    token = _csrf(r_analyst.data)
    client.post("/auth/logout", data={"_csrf_token": token}, follow_redirects=True)

    # Unauthenticated request now redirects to /auth/login
    unauth = client.get("/assets", follow_redirects=False)
    assert unauth.status_code == 302
    assert "/auth/login" in unauth.headers["Location"]

    # Sign in as viewer (with open redirect attempt in next!)
    login_page = client.get("/auth/login")
    token = _csrf(login_page.data)
    login_resp = client.post(
        "/auth/login",
        data={
            "_csrf_token": token,
            "username": "viewer1",
            "password": "ViewerPassword123",
            "next": "https://evil.example/steal",
        },
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    assert "evil.example" not in login_resp.headers["Location"]

    # Viewer can read dashboard & export PDF, but gets 403 on mutations and user admin
    assert client.get("/").status_code == 200
    assert client.get("/reports/pdf").status_code == 200
    assert client.get("/assets/new").status_code == 403
    assert client.get("/auth/users").status_code == 403

    dash_html = client.get("/").data
    v_token = _csrf(dash_html)
    assert client.post("/demo/seed", data={"_csrf_token": v_token}).status_code == 403
    assert client.post("/pcap/analyze-sample/sample_tls13_classical.pcap", data={"_csrf_token": v_token}).status_code == 403

    # Sign out viewer, sign in as analyst
    client.post("/auth/logout", data={"_csrf_token": v_token}, follow_redirects=True)
    login_page = client.get("/auth/login")
    token = _csrf(login_page.data)
    client.post(
        "/auth/login",
        data={"_csrf_token": token, "username": "analyst1", "password": "AnalystPassword123"},
        follow_redirects=True,
    )

    # Analyst cannot access admin user management
    assert client.get("/auth/users").status_code == 403

    # Analyst CAN create asset and upload/reject disguised PCAP
    new_form = client.get("/assets/new")
    assert new_form.status_code == 200
    a_token = _csrf(new_form.data)
    r_create = client.post(
        "/assets/new",
        data={
            "_csrf_token": a_token,
            "name": "Analyst Asset",
            "host": "127.0.0.1",
            "port": "443",
            "environment": "lab",
            "owner": "SecOps",
            "data_sensitivity": "moderate",
            "x_confidentiality_years": "5",
            "y_migration_years": "2",
            "z_quantum_horizon_years": "10",
        },
        follow_redirects=True,
    )
    assert r_create.status_code == 200
    assert b"Analyst Asset" in r_create.data

    # Test open redirect blocked in actions.create_action
    act_page = client.get("/actions")
    act_token = _csrf(act_page.data)
    r_act = client.post(
        "/actions/create",
        data={
            "_csrf_token": act_token,
            "asset_id": "1",
            "recommendation": "Upgrade stack",
            "evidence_source": "Manual test",
            "priority": "medium",
            "owner": "SecOps",
            "status": "Open",
            "next_url": "//evil.example/bounce",
        },
        follow_redirects=False,
    )
    assert r_act.status_code == 302
    assert "evil.example" not in r_act.headers["Location"]

    # PCAP magic header check rejects disguised text file
    pcap_page = client.get("/pcap")
    p_token = _csrf(pcap_page.data)
    r_bad_pcap = client.post(
        "/pcap/upload",
        data={
            "_csrf_token": p_token,
            "pcap_file": (io.BytesIO(b"not a real pcap binary"), "fake.pcap"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert r_bad_pcap.status_code == 200
    assert b"Invalid capture header" in r_bad_pcap.data


def test_schema_upgrade_preserves_existing_records_and_enforces_fks(tmp_path: Path):
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.executescript(
        """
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
            sni_used VARCHAR(255),
            tls_version VARCHAR(64),
            cipher_suite VARCHAR(128),
            cipher_bits INTEGER,
            cert_verified BOOLEAN,
            cert_verification_error TEXT,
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
            overall_completeness VARCHAR(64) NOT NULL,
            summary_label VARCHAR(128) NOT NULL
        );
        INSERT INTO assets VALUES (
            1, 'Legacy Lab', '127.0.0.1', 8443, 'lab', 'Team', 'high',
            5.0, 2.0, 10.0, '', 0, '2026-01-01 00:00:00', '2026-01-01 00:00:00'
        );
        INSERT INTO scan_results (
            id, asset_id, scanned_at, is_demo_sample, tcp_connected, tls_success,
            sni_used, tls_version, cipher_suite, cipher_bits, cert_verified,
            scanner_version, hybrid_probe_status, overall_completeness, summary_label
        ) VALUES (
            1, 1, '2026-01-01 00:00:00', 0, 1, 1,
            NULL, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384', 256, 1,
            'QuantumAudit/1.0.0', 'Classical group negotiated', 'Complete', 'Classical TLS observed'
        );
        """
    )
    conn.commit()
    conn.close()

    # Run init_db upgrade on the legacy database
    init_db(f"sqlite:///{legacy_db.as_posix()}")
    db = get_session()
    try:
        # Check SQLite foreign_keys pragma is enabled
        fk_state = db.execute(text("PRAGMA foreign_keys")).scalar()
        assert fk_state == 1

        # Existing asset & scan preserved, legacy IP scan conservatively cleared of unverified hostname claim
        asset = db.query(Asset).filter(Asset.id == 1).first()
        assert asset is not None and asset.name == "Legacy Lab"
        scan = db.query(ScanResult).filter(ScanResult.id == 1).first()
        assert scan is not None
        assert scan.cert_chain_verified is True
        assert scan.cert_hostname_verified is False
        assert scan.cert_verified is False

        # Validate new columns exist via SQLAlchemy inspect
        cols = {c["name"] for c in inspect(db.bind).get_columns("scan_results")}
        assert {"cert_chain_verified", "cert_hostname_verified", "cert_parse_error", "kex_source"} <= cols

        # Migration action rejects mismatched or nonexistent scan_id
        asset2 = Asset(name="Second Asset", host="example.com", port=443, environment="lab", owner="Team")
        db.add(asset2)
        db.commit()
        db.refresh(asset2)

        with pytest.raises(ValidationError):
            create_migration_action(
                db,
                asset_id=asset2.id,
                scan_id=scan.id,  # belongs to asset 1, NOT asset 2!
                recommendation="Test",
                evidence_source="Test",
                priority="medium",
                owner="Team",
                target_date_raw=None,
            )

        with pytest.raises(ValidationError):
            create_migration_action(
                db,
                asset_id=9999,
                scan_id=None,
                recommendation="Test",
                evidence_source="Test",
                priority="medium",
                owner="Team",
                target_date_raw=None,
            )
    finally:
        shutdown_session()


def test_ssrf_target_policy_and_scan_rate_limiter():
    # Cloud metadata / link-local, unspecified, multicast, CGNAT (100.64.0.0/10), and non-loopback reserved always blocked
    for blocked in (
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "100.64.0.1",
        "100.127.255.254",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
        "::ffff:0.0.0.0",
        "::ffff:224.0.0.1",
        "::ffff:240.0.0.1",
    ):
        with pytest.raises(ValidationError):
            resolve_and_validate_target(blocked, 443, policy=TargetPolicy(allow_loopback=True, allow_private=True))

    # IPv4/IPv6 loopback & localhost permitted when allow_loopback=True
    assert resolve_and_validate_target("::1", 8443, policy=TargetPolicy(allow_loopback=True)).resolved_ip == "::1"
    assert resolve_and_validate_target("localhost", 8443, policy=TargetPolicy(allow_loopback=True)).resolved_ip == "127.0.0.1"

    # Loopback & private policy flags enforced (including IPv4-mapped IPv6 bypass attempts)
    with pytest.raises(ValidationError):
        resolve_and_validate_target("127.0.0.1", 8443, policy=TargetPolicy(allow_loopback=False))
    with pytest.raises(ValidationError):
        resolve_and_validate_target("::1", 8443, policy=TargetPolicy(allow_loopback=False))
    with pytest.raises(ValidationError):
        resolve_and_validate_target("::ffff:127.0.0.1", 8443, policy=TargetPolicy(allow_loopback=False))
    with pytest.raises(ValidationError):
        resolve_and_validate_target("10.0.0.5", 443, policy=TargetPolicy(allow_private=False))
    with pytest.raises(ValidationError):
        resolve_and_validate_target("::ffff:10.0.0.5", 443, policy=TargetPolicy(allow_private=False))

    # Explicit allowlist enforcement
    strict = TargetPolicy(allow_loopback=True, allow_private=True, allowed_hosts=("127.0.0.1",))
    res = resolve_and_validate_target("127.0.0.1", 8443, policy=strict)
    assert res.resolved_ip == "127.0.0.1"
    with pytest.raises(ValidationError):
        resolve_and_validate_target("10.0.0.5", 443, policy=strict)

    # Scan rate limiter
    limiter = ScanRateLimiter(max_scans_per_minute=2)
    assert limiter.check_and_record("user:1")[0] is True
    assert limiter.check_and_record("user:1")[0] is True
    allowed, retry = limiter.check_and_record("user:1")
    assert allowed is False and retry >= 1


def test_multi_user_analyst_isolation_and_metadata_ip_blocked(tmp_path: Path):
    app = _make_app(tmp_path)
    client = app.test_client()
    _setup_admin(client)

    # Create two separate analysts
    users_page = client.get("/auth/users")
    tok = _csrf(users_page.data)
    r1 = client.post(
        "/auth/users",
        data={"_csrf_token": tok, "username": "analyst_a", "password": "Password1234", "role": "analyst"},
        follow_redirects=True,
    )
    tok = _csrf(r1.data)
    r2 = client.post(
        "/auth/users",
        data={"_csrf_token": tok, "username": "analyst_b", "password": "Password1234", "role": "analyst"},
        follow_redirects=True,
    )
    tok = _csrf(r2.data)
    client.post("/auth/logout", data={"_csrf_token": tok}, follow_redirects=True)

    # Analyst A logs in, gets blocked on metadata IP, creates own Asset 1 + sample PCAP 1
    tok = _csrf(client.get("/auth/login").data)
    client.post(
        "/auth/login",
        data={"_csrf_token": tok, "username": "analyst_a", "password": "Password1234"},
        follow_redirects=True,
    )
    tok = _csrf(client.get("/assets/new").data)
    bad_ip = client.post(
        "/assets/new",
        data={
            "_csrf_token": tok,
            "name": "Metadata SSRF",
            "host": "169.254.169.254",
            "port": "443",
            "environment": "lab",
            "owner": "A",
            "data_sensitivity": "low",
            "x_confidentiality_years": "1",
            "y_migration_years": "1",
            "z_quantum_horizon_years": "5",
        },
    )
    assert bad_ip.status_code == 400

    tok = _csrf(client.get("/assets/new").data)
    ok_asset = client.post(
        "/assets/new",
        data={
            "_csrf_token": tok,
            "name": "Analyst A Private Target",
            "host": "127.0.0.1",
            "port": "18999",
            "environment": "lab",
            "owner": "A",
            "data_sensitivity": "high",
            "x_confidentiality_years": "5",
            "y_migration_years": "2",
            "z_quantum_horizon_years": "10",
        },
        follow_redirects=True,
    )
    assert ok_asset.status_code == 200
    assert b"Analyst A Private Target" in ok_asset.data

    tok = _csrf(client.get("/pcap").data)
    pcap_resp = client.post(
        "/pcap/analyze-sample/sample_tls13_classical.pcap",
        data={"_csrf_token": tok},
        follow_redirects=True,
    )
    assert pcap_resp.status_code == 200

    tok = _csrf(pcap_resp.data)
    client.post("/auth/logout", data={"_csrf_token": tok}, follow_redirects=True)

    # Analyst B logs in -> must NOT see or access Analyst A's asset, report, or PCAP
    tok = _csrf(client.get("/auth/login").data)
    client.post(
        "/auth/login",
        data={"_csrf_token": tok, "username": "analyst_b", "password": "Password1234"},
        follow_redirects=True,
    )
    assert b"Analyst A Private Target" not in client.get("/assets").data
    assert client.get("/assets/1").status_code == 403
    assert client.get("/assets/1/edit").status_code == 403
    assert client.get("/assets/1/report.pdf").status_code == 403
    assert client.get("/pcap/1").status_code == 403

    b_tok = _csrf(client.get("/assets").data)
    assert client.post("/assets/1/delete", data={"_csrf_token": b_tok}).status_code == 403
    assert client.post(
        "/assets/1/scan",
        data={"_csrf_token": b_tok, "confirm_authorized": "yes"},
    ).status_code == 403
    assert client.post(
        "/actions/create",
        data={
            "_csrf_token": b_tok,
            "asset_id": "1",
            "recommendation": "Hijack",
            "evidence_source": "Hijack",
            "priority": "low",
            "owner": "B",
        },
    ).status_code == 403
