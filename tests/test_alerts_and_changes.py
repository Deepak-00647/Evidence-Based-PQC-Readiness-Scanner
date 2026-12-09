"""Phase 3 tests for cryptographic change detection, certificate expiry alerts, deduplication, and RBAC."""

from __future__ import annotations

import datetime
import http.server
import re
import ssl
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import create_app
from core.validation import ValidationError
from monitoring.alerts import process_scan_for_changes_and_alerts, update_alert_state
from monitoring.change_detection import detect_scan_changes, evaluate_certificate_expiry
from monitoring.engine import run_due_schedules
from monitoring.scheduler import MonitoringSchedulerService
from monitoring.service import configure_schedule
from storage.database import get_session, shutdown_session
from storage.models import Asset, CryptographicChange, MonitoringExecution, ScanResult, SecurityAlert, User, utcnow
from web.routes.monitoring import build_monitoring_context

CSRF_RE = re.compile(rb'name="_csrf_token"\s+value="([^"]+)"')


def _csrf(data: bytes) -> str:
    m = CSRF_RE.search(data)
    assert m is not None
    return m.group(1).decode("utf-8")


def _make_app(tmp_path: Path, **extra):
    db_file = tmp_path / "phase3.db"
    cfg = {
        "TESTING": True,
        "DATABASE_URL": f"sqlite:///{db_file.as_posix()}",
        "INSTANCE_DIR": tmp_path / "instance",
        "UPLOAD_DIR": tmp_path / "uploads",
        "SCHEDULER_ENABLED": False,
    }
    cfg.update(extra)
    return create_app(cfg)


def _scan_obj(
    asset_id: int,
    scan_id: int,
    *,
    tls_success: bool = True,
    tls_version: str = "TLSv1.3",
    cipher_suite: str = "TLS_AES_256_GCM_SHA384",
    cipher_bits: int = 256,
    pk_type: str = "RSA",
    pk_bits: int = 2048,
    sig_alg: str = "sha256WithRSAEncryption",
    issuer: str = "CN=Lab CA",
    subject: str = "CN=localhost",
    days_left: int = 90,
    chain_ok: bool = True,
    host_ok: bool = True,
    probe_status: str = "Hybrid group confirmed",
    obs_group: str | None = "X25519MLKEM768",
) -> ScanResult:
    now = utcnow()
    return ScanResult(
        id=scan_id,
        asset_id=asset_id,
        scanned_at=now,
        is_demo_sample=False,
        tcp_connected=True,
        tls_success=tls_success,
        tls_version=tls_version if tls_success else None,
        cipher_suite=cipher_suite if tls_success else None,
        cipher_bits=cipher_bits if tls_success else None,
        cert_verified=bool(chain_ok and host_ok) if tls_success else None,
        cert_chain_verified=chain_ok if tls_success else None,
        cert_hostname_verified=host_ok if tls_success else None,
        cert_pubkey_type=pk_type if tls_success else None,
        cert_pubkey_bits=pk_bits if tls_success else None,
        cert_signature_alg=sig_alg if tls_success else None,
        cert_issuer=issuer if tls_success else None,
        cert_subject=subject if tls_success else None,
        cert_not_after=(now + timedelta(days=days_left)) if tls_success else None,
        cert_days_until_expiry=days_left if tls_success else None,
        scanner_version="QuantumAudit/3.0.0-phase3",
        hybrid_probe_status=probe_status,
        hybrid_observed_group=obs_group,
        overall_completeness="Complete",
        summary_label="Test",
    )


def test_change_detection_rules_unknown_failed_and_cross_asset():
    s1 = _scan_obj(1, 10)

    # Cross-asset rejection
    other = _scan_obj(2, 11)
    with pytest.raises(ValidationError):
        detect_scan_changes(s1, other)

    # Failed scan excluded
    failed = _scan_obj(1, 12, tls_success=False)
    assert detect_scan_changes(s1, failed) == []

    # Regressive changes: TLS downgrade + cipher weaken + chain & hostname regression + hybrid loss
    s2 = _scan_obj(
        1,
        13,
        tls_version="TLSv1.2",
        cipher_suite="TLS_AES_128_GCM_SHA256",
        cipher_bits=128,
        pk_type="ECDSA (secp256r1)",
        pk_bits=256,
        sig_alg="ecdsa-with-SHA256",
        issuer="CN=Other CA",
        subject="CN=wrong.local",
        days_left=180,
        chain_ok=False,
        host_ok=False,
        probe_status="Classical group negotiated",
        obs_group="X25519",
    )
    changes = detect_scan_changes(s1, s2)
    by_prop = {c.property_name: c for c in changes}
    assert by_prop["tls_version"].severity == "Critical"
    assert by_prop["tls_version"].alert_type == "tls_downgrade"
    assert by_prop["cipher_suite"].severity == "High"
    assert by_prop["cert_pubkey_type"].severity == "High"
    assert by_prop["cert_signature_alg"].severity == "Medium"
    assert by_prop["cert_chain_verified"].severity == "High"
    assert by_prop["cert_hostname_verified"].severity == "Critical"
    assert by_prop["hybrid_probe_status"].severity == "Critical"
    assert by_prop["hybrid_probe_status"].alert_type == "hybrid_kex_loss"

    # Unknown observation (Probe unavailable) must NOT generate regression alert
    s3_unknown = _scan_obj(1, 14, probe_status="Probe unavailable", obs_group=None)
    changes_u = detect_scan_changes(s1, s3_unknown)
    kex_u = [c for c in changes_u if c.property_name == "hybrid_probe_status"][0]
    assert kex_u.change_type == "Unknown"
    assert kex_u.severity == "Unknown"
    assert kex_u.alert_type is None

    # Certificate renewal without regression is Informational
    s4_renew = _scan_obj(1, 15, days_left=365)
    changes_r = detect_scan_changes(s1, s4_renew)
    exp_r = [c for c in changes_r if c.property_name == "cert_not_after"][0]
    assert exp_r.severity == "Informational"
    assert exp_r.alert_type == "cert_renewed"


def test_certificate_expiry_thresholds():
    assert evaluate_certificate_expiry(_scan_obj(1, 1, tls_success=False)) is None
    assert evaluate_certificate_expiry(_scan_obj(1, 2, days_left=45)) is None
    assert evaluate_certificate_expiry(_scan_obj(1, 3, days_left=25))["threshold_label"] == "30 days"
    assert evaluate_certificate_expiry(_scan_obj(1, 4, days_left=12))["threshold_label"] == "14 days"
    assert evaluate_certificate_expiry(_scan_obj(1, 5, days_left=5))["threshold_label"] == "7 days"
    exp = evaluate_certificate_expiry(_scan_obj(1, 6, days_left=-1))
    assert exp["threshold_label"] == "Expired"
    assert exp["severity"] == "Critical"


def test_alert_deduplication_and_resolved_reappearance(tmp_path: Path):
    _make_app(tmp_path)
    db = get_session()
    try:
        asset = Asset(name="Dedup Target", host="127.0.0.1", port=8443, environment="lab", owner="Sec")
        db.add(asset)
        db.commit()
        db.refresh(asset)

        # Scan 1: TLS 1.3 + Hybrid
        s1 = _scan_obj(asset.id, 100, days_left=90, probe_status="Hybrid group confirmed", obs_group="X25519MLKEM768")
        s1.id = None
        db.add(s1)
        db.commit()
        db.refresh(s1)
        process_scan_for_changes_and_alerts(db, s1)

        # Scan 2: TLS downgrade + 20-day cert expiry
        s2 = _scan_obj(asset.id, 101, tls_version="TLSv1.2", days_left=20, probe_status="Classical group negotiated", obs_group="X25519")
        s2.id = None
        db.add(s2)
        db.commit()
        db.refresh(s2)
        res2 = process_scan_for_changes_and_alerts(db, s2)
        assert res2["alerts_created"] >= 3  # tls_downgrade, hybrid_kex_loss, cert_expiry_threshold (30 days)

        initial_count = db.query(SecurityAlert).filter(SecurityAlert.asset_id == asset.id).count()
        downgrade_alert = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.asset_id == asset.id, SecurityAlert.alert_type == "tls_downgrade")
            .first()
        )
        assert downgrade_alert is not None and downgrade_alert.occurrence_count == 1

        # Scan 3: Identical expiry band (20d) again -> expiry alert deduplicates!
        s3 = _scan_obj(asset.id, 102, tls_version="TLSv1.2", days_left=20, probe_status="Classical group negotiated", obs_group="X25519")
        s3.id = None
        db.add(s3)
        db.commit()
        db.refresh(s3)
        res3 = process_scan_for_changes_and_alerts(db, s3)
        assert res3["alerts_deduplicated"] == 1
        assert db.query(SecurityAlert).filter(SecurityAlert.asset_id == asset.id).count() == initial_count

        # Resolve the TLS downgrade alert, then recover to TLS 1.3 and downgrade again -> new alert created!
        update_alert_state(db, downgrade_alert, "resolve")
        assert downgrade_alert.status == "Resolved"

        s4 = _scan_obj(asset.id, 103, tls_version="TLSv1.3", days_left=90, probe_status="Hybrid group confirmed", obs_group="X25519MLKEM768")
        s4.id = None
        db.add(s4)
        db.commit()
        db.refresh(s4)
        process_scan_for_changes_and_alerts(db, s4)

        s5 = _scan_obj(asset.id, 104, tls_version="TLSv1.2", days_left=90, probe_status="Hybrid group confirmed", obs_group="X25519MLKEM768")
        s5.id = None
        db.add(s5)
        db.commit()
        db.refresh(s5)
        process_scan_for_changes_and_alerts(db, s5)

        downgrade_alerts = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.asset_id == asset.id, SecurityAlert.alert_type == "tls_downgrade")
            .order_by(SecurityAlert.id.asc())
            .all()
        )
        assert len(downgrade_alerts) == 2
        assert downgrade_alerts[0].status == "Resolved"
        assert downgrade_alerts[1].status == "New"
    finally:
        shutdown_session()


def test_part_a_scheduler_lock_held_on_slow_thread_and_kpi_separation(tmp_path: Path):
    app = _make_app(tmp_path, SCHEDULER_POLL_SECONDS=1.0)

    # 1. Verify stop() does not release _proc_lock if worker thread is still alive after timeout
    svc = MonitoringSchedulerService(app.config, lock_dir=tmp_path / "instance")
    assert svc._proc_lock.acquire() is True
    blocker = threading.Event()

    def _stuck_worker():
        blocker.wait(timeout=2.0)

    svc._thread = threading.Thread(target=_stuck_worker, daemon=True)
    svc.is_running = True
    svc._thread.start()

    stopped = svc.stop(timeout=0.05)
    assert stopped is False
    # Lock must still be held so a second scheduler cannot acquire it!
    svc2 = MonitoringSchedulerService(app.config, lock_dir=tmp_path / "instance")
    assert svc2._proc_lock.acquire() is False

    blocker.set()
    assert svc.stop(timeout=2.0) is True
    assert svc2._proc_lock.acquire() is True
    svc2._proc_lock.release()

    # 2. Verify KPI separation between complete TLS+PQC runs vs Probe unavailable/Inconclusive
    db = get_session()
    try:
        adm = User(username="kpi_admin", password_hash="x", role="admin", is_active=True)
        a = Asset(name="KPI Target", host="127.0.0.1", port=8443, environment="lab", owner="Sec")
        db.add_all([adm, a])
        db.commit()
        db.refresh(adm)
        db.refresh(a)
        sched = configure_schedule(db, a, owner_user_id=adm.id, interval_raw=360)
        db.add_all(
            [
                MonitoringExecution(schedule_id=sched.id, asset_id=a.id, status="Successful scan"),
                MonitoringExecution(schedule_id=sched.id, asset_id=a.id, status="Probe unavailable"),
                MonitoringExecution(schedule_id=sched.id, asset_id=a.id, status="Inconclusive PQC result"),
                MonitoringExecution(schedule_id=sched.id, asset_id=a.id, status="Failed connection"),
            ]
        )
        db.commit()

        with app.app_context():
            ctx = build_monitoring_context(adm)
            assert ctx["successful_executions_count"] == 1
            assert ctx["partial_pqc_executions_count"] == 2
            assert ctx["failed_executions_count"] == 1
    finally:
        shutdown_session()


def test_alerts_rbac_isolation_and_live_scheduler_change_integration(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("QUANTUM_AUDIT_OPENSSL_BIN", "disabled")
    app = _make_app(tmp_path)
    client = app.test_client()

    # Setup admin & two analysts + viewer
    tok = _csrf(client.get("/auth/setup").data)
    client.post(
        "/auth/setup",
        data={"_csrf_token": tok, "username": "admin_p3", "password": "Password1234", "confirm_password": "Password1234"},
        follow_redirects=True,
    )
    tok = _csrf(client.get("/auth/users").data)
    r = client.post("/auth/users", data={"_csrf_token": tok, "username": "analyst_1", "password": "Password1234", "role": "analyst"}, follow_redirects=True)
    tok = _csrf(r.data)
    r = client.post("/auth/users", data={"_csrf_token": tok, "username": "analyst_2", "password": "Password1234", "role": "analyst"}, follow_redirects=True)
    tok = _csrf(r.data)
    r = client.post("/auth/users", data={"_csrf_token": tok, "username": "viewer_3", "password": "Password1234", "role": "viewer"}, follow_redirects=True)
    tok = _csrf(r.data)
    client.post("/auth/logout", data={"_csrf_token": tok}, follow_redirects=True)

    # Analyst 1 registers local test server and enables monitoring
    def _make_local_server(days_valid: int, tls_max: ssl.TLSVersion):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=days_valid))
            .sign(key, hashes.SHA256())
        )
        cp, kp = tmp_path / f"c_{days_valid}.pem", tmp_path / f"k_{days_valid}.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))

        class Quiet(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), Quiet)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.maximum_version = tls_max
        ctx.load_cert_chain(certfile=str(cp), keyfile=str(kp))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        return srv

    srv1 = _make_local_server(90, ssl.TLSVersion.TLSv1_3)
    port = srv1.server_address[1]
    threading.Thread(target=srv1.serve_forever, daemon=True).start()

    tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok, "username": "analyst_1", "password": "Password1234"}, follow_redirects=True)
    tok = _csrf(client.get("/assets/new").data)
    client.post(
        "/assets/new",
        data={"_csrf_token": tok, "name": "A1 Live Server", "host": "127.0.0.1", "port": str(port), "environment": "lab", "owner": "A1", "data_sensitivity": "high", "x_confidentiality_years": "5", "y_migration_years": "2", "z_quantum_horizon_years": "10"},
        follow_redirects=True,
    )
    tok = _csrf(client.get("/monitoring").data)
    client.post("/monitoring/asset/1/configure", data={"_csrf_token": tok, "interval_minutes": "360", "run_immediately": "yes"}, follow_redirects=True)

    # Scheduled scan 1 (TLS 1.3, 90d cert)
    execs1 = run_due_schedules(app.config, now=utcnow() + timedelta(seconds=5))
    assert len(execs1) == 1
    srv1.shutdown()
    srv1.server_close()

    # Reconfigure local TLS server on same port -> TLS 1.2 + 10-day expiring cert!
    class ReusableHTTPServer(http.server.HTTPServer):
        allow_reuse_address = True

    key2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name2 = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now2 = datetime.datetime.now(datetime.timezone.utc)
    cert2 = (
        x509.CertificateBuilder()
        .subject_name(name2)
        .issuer_name(name2)
        .public_key(key2.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now2 - timedelta(days=1))
        .not_valid_after(now2 + timedelta(days=10))
        .sign(key2, hashes.SHA256())
    )
    cp2, kp2 = tmp_path / "c2.pem", tmp_path / "k2.pem"
    cp2.write_bytes(cert2.public_bytes(serialization.Encoding.PEM))
    kp2.write_bytes(key2.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))

    class Quiet2(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

    srv2 = ReusableHTTPServer(("127.0.0.1", port), Quiet2)
    ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx2.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx2.load_cert_chain(certfile=str(cp2), keyfile=str(kp2))
    srv2.socket = ctx2.wrap_socket(srv2.socket, server_side=True)
    threading.Thread(target=srv2.serve_forever, daemon=True).start()

    try:
        db = get_session()
        from storage.models import MonitoringSchedule
        sched = db.query(MonitoringSchedule).filter(MonitoringSchedule.asset_id == 1).first()
        sched.next_run_at = utcnow() - timedelta(minutes=1)
        db.commit()
        shutdown_session()

        execs2 = run_due_schedules(app.config)
        assert len(execs2) == 1
    finally:
        srv2.shutdown()
        srv2.server_close()

    # Analyst 1 inspects /alerts and resolves alert #1
    alerts_page = client.get("/alerts")
    assert alerts_page.status_code == 200
    assert b"Confirmed TLS protocol downgrade" in alerts_page.data
    assert b"Certificate expiry approaching" in alerts_page.data

    detail = client.get("/alerts/1")
    assert detail.status_code == 200
    tok = _csrf(detail.data)
    res_resp = client.post("/alerts/1/action", data={"_csrf_token": tok, "action": "resolve"}, follow_redirects=True)
    assert res_resp.status_code == 200
    assert b"Resolved" in res_resp.data

    tok = _csrf(res_resp.data)
    client.post("/auth/logout", data={"_csrf_token": tok}, follow_redirects=True)

    # Analyst 2 is strictly blocked from viewing or modifying Analyst 1's alerts
    tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok, "username": "analyst_2", "password": "Password1234"}, follow_redirects=True)
    a2_alerts = client.get("/alerts")
    assert b"Confirmed TLS protocol downgrade" not in a2_alerts.data
    assert client.get("/alerts/1").status_code == 403
    a2_tok = _csrf(a2_alerts.data)
    assert client.post("/alerts/1/action", data={"_csrf_token": a2_tok, "action": "reopen"}).status_code == 403
    client.post("/auth/logout", data={"_csrf_token": a2_tok}, follow_redirects=True)

    # Viewer can read alert detail but gets 403 on mutations
    tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok, "username": "viewer_3", "password": "Password1234"}, follow_redirects=True)
    assert client.get("/alerts/1").status_code == 200
    v_tok = _csrf(client.get("/alerts").data)
    assert client.post("/alerts/1/action", data={"_csrf_token": v_tok, "action": "reopen"}).status_code == 403
