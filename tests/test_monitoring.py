"""Phase 2 tests for continuous monitoring schedules, single-instance scheduler, concurrency, and RBAC."""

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
from monitoring.engine import execute_scheduled_scan, get_asset_scan_lock, run_due_schedules
from monitoring.scheduler import MonitoringSchedulerService
from monitoring.service import configure_schedule, disable_schedule, pause_schedule, resume_schedule
from storage.database import get_session, init_db, shutdown_session
from storage.models import Asset, MonitoringExecution, MonitoringSchedule, ScanResult, utcnow

CSRF_RE = re.compile(rb'name="_csrf_token"\s+value="([^"]+)"')


def _csrf(data: bytes) -> str:
    m = CSRF_RE.search(data)
    assert m is not None
    return m.group(1).decode("utf-8")


def _make_cert(tmp_path: Path) -> tuple[Path, Path]:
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
        .not_valid_after(now + timedelta(days=20))
        .sign(key, hashes.SHA256())
    )
    cp, kp = tmp_path / "m_cert.pem", tmp_path / "m_key.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cp, kp


def _make_app(tmp_path: Path, **extra):
    db_file = tmp_path / "monitoring.db"
    cfg = {
        "TESTING": True,
        "DATABASE_URL": f"sqlite:///{db_file.as_posix()}",
        "INSTANCE_DIR": tmp_path / "instance",
        "UPLOAD_DIR": tmp_path / "uploads",
        "SCHEDULER_ENABLED": False,
    }
    cfg.update(extra)
    return create_app(cfg)


def test_schedule_lifecycle_validation_and_limits(tmp_path: Path):
    app = _make_app(tmp_path)
    db = get_session()
    try:
        asset = Asset(
            name="Monitor Target",
            host="127.0.0.1",
            port=8443,
            environment="lab",
            owner="Sec",
            data_sensitivity="moderate",
        )
        demo = Asset(
            name="[DEMO SAMPLE] Fixture",
            host="demo.local",
            port=443,
            environment="lab",
            owner="Sec",
            is_demo_sample=True,
        )
        db.add_all([asset, demo])
        db.commit()
        db.refresh(asset)
        db.refresh(demo)

        # Demo asset rejected
        with pytest.raises(ValidationError):
            configure_schedule(db, demo, owner_user_id=None, interval_raw=360)

        # Interval bounds enforced
        with pytest.raises(ValidationError):
            configure_schedule(db, asset, owner_user_id=None, interval_raw=5, min_interval_minutes=60)

        # Create -> Update -> Pause -> Resume -> Disable
        sched = configure_schedule(
            db, asset, owner_user_id=None, interval_raw=360, run_immediately=True
        )
        assert sched.status == "Active"
        assert sched.interval_minutes == 360

        sched = configure_schedule(db, asset, owner_user_id=None, interval_raw=720)
        assert sched.interval_minutes == 720

        pause_schedule(db, sched)
        assert sched.status == "Paused"

        resume_schedule(db, sched)
        assert sched.status == "Active"

        disable_schedule(db, sched)
        assert sched.status == "Disabled"
        assert sched.next_run_at is None
    finally:
        shutdown_session()


def test_due_execution_failed_scan_preservation_and_target_policy(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("QUANTUM_AUDIT_OPENSSL_BIN", "disabled")
    app = _make_app(tmp_path)

    cp, kp = _make_cert(tmp_path)

    class Quiet(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Quiet)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cp), keyfile=str(kp))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    db = get_session()
    try:
        asset = Asset(name="Live Monitored", host="127.0.0.1", port=port, environment="lab", owner="Sec")
        db.add(asset)
        db.commit()
        db.refresh(asset)

        sched = configure_schedule(
            db, asset, owner_user_id=None, interval_raw=360, run_immediately=True
        )
        sched_id = sched.id
        asset_id = asset.id
    finally:
        shutdown_session()

    try:
        # 1. Run due schedule against live server
        execs = run_due_schedules(app.config, now=utcnow() + timedelta(seconds=5))
        assert len(execs) == 1
        assert execs[0].status == "Probe unavailable"  # TLS succeeded; OpenSSL intentionally disabled
        assert execs[0].scan_id is not None

        db = get_session()
        s_row = db.query(MonitoringSchedule).filter(MonitoringSchedule.id == sched_id).first()
        first_success_at = s_row.last_success_at
        assert first_success_at is not None
        assert db.query(ScanResult).filter(ScanResult.asset_id == asset_id).count() == 1
        shutdown_session()
    finally:
        httpd.shutdown()
        httpd.server_close()

    # 2. Stop server and force schedule due -> failed scan recorded, previous success preserved!
    db = get_session()
    s_row = db.query(MonitoringSchedule).filter(MonitoringSchedule.id == sched_id).first()
    s_row.next_run_at = utcnow() - timedelta(minutes=1)
    db.commit()
    shutdown_session()

    execs2 = run_due_schedules(app.config)
    assert len(execs2) == 1
    assert execs2[0].status == "Failed connection"
    assert execs2[0].scan_id is not None

    db = get_session()
    scans = db.query(ScanResult).filter(ScanResult.asset_id == asset_id).order_by(ScanResult.id.asc()).all()
    assert len(scans) == 2
    assert scans[0].tls_success is True
    assert scans[1].tls_success is False
    s_row = db.query(MonitoringSchedule).filter(MonitoringSchedule.id == sched_id).first()
    assert s_row.last_success_at == first_success_at  # Previous success timestamp untouched!

    # 3. Target policy rejection (disable loopback after schedule created)
    strict_cfg = dict(app.config)
    strict_cfg["ALLOW_LOOPBACK_TARGETS"] = False
    s_row.next_run_at = utcnow() - timedelta(minutes=1)
    db.commit()
    shutdown_session()

    execs3 = run_due_schedules(strict_cfg)
    assert len(execs3) == 1
    assert execs3[0].status == "Target policy rejection"
    assert execs3[0].scan_id is None


def test_overlap_protection_duplicate_lock_restart_and_shutdown(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("QUANTUM_AUDIT_OPENSSL_BIN", "disabled")
    app = _make_app(tmp_path, SCHEDULER_POLL_SECONDS=1.0)

    db = get_session()
    asset = Asset(name="Lock Test", host="127.0.0.1", port=18998, environment="lab", owner="Sec")
    db.add(asset)
    db.commit()
    db.refresh(asset)
    sched = configure_schedule(db, asset, owner_user_id=None, interval_raw=360, run_immediately=True)
    sched.is_running = True  # Simulate stale in-flight flag from crash before restart
    db.commit()
    sched_id = sched.id
    asset_id = asset.id
    shutdown_session()

    # Restart persistence: re-running init_db clears stale is_running=1 and preserves schedule
    init_db(app.config["DATABASE_URL"])
    db = get_session()
    restarted = db.query(MonitoringSchedule).filter(MonitoringSchedule.id == sched_id).first()
    assert restarted is not None
    assert restarted.status == "Active"
    assert restarted.is_running is False

    # Overlapping per-asset lock prevents concurrent execution
    lock = get_asset_scan_lock(asset_id)
    assert lock.acquire(blocking=False) is True
    try:
        res = execute_scheduled_scan(db, sched_id, app.config)
        assert res is None
    finally:
        lock.release()
    shutdown_session()

    # Single-instance scheduler prevents duplicate startup via lock file and shuts down cleanly
    svc1 = MonitoringSchedulerService(app.config, lock_dir=tmp_path / "instance")
    svc2 = MonitoringSchedulerService(app.config, lock_dir=tmp_path / "instance")
    assert svc1.start(run_immediately_on_start=False) is True
    assert svc1.is_running is True
    assert svc2.start(run_immediately_on_start=False) is False
    assert svc2.is_running is False

    # Let svc1 run at least one tick by setting poll=0.2? Or wait 1.2s for 1s poll to execute due schedule
    time.sleep(1.3)
    svc1.stop(timeout=3.0)
    assert svc1.is_running is False

    db = get_session()
    assert db.query(MonitoringExecution).filter(MonitoringExecution.schedule_id == sched_id).count() >= 1
    shutdown_session()


def test_monitoring_rbac_and_asset_isolation(tmp_path: Path):
    app = _make_app(tmp_path)
    client = app.test_client()

    # Setup admin
    tok = _csrf(client.get("/auth/setup").data)
    client.post(
        "/auth/setup",
        data={"_csrf_token": tok, "username": "admin_m", "password": "Password1234", "confirm_password": "Password1234"},
        follow_redirects=True,
    )

    # Create analyst_a, analyst_b, viewer_m
    tok = _csrf(client.get("/auth/users").data)
    r = client.post("/auth/users", data={"_csrf_token": tok, "username": "analyst_a", "password": "Password1234", "role": "analyst"}, follow_redirects=True)
    tok = _csrf(r.data)
    r = client.post("/auth/users", data={"_csrf_token": tok, "username": "analyst_b", "password": "Password1234", "role": "analyst"}, follow_redirects=True)
    tok = _csrf(r.data)
    r = client.post("/auth/users", data={"_csrf_token": tok, "username": "viewer_m", "password": "Password1234", "role": "viewer"}, follow_redirects=True)
    tok = _csrf(r.data)
    client.post("/auth/logout", data={"_csrf_token": tok}, follow_redirects=True)

    # Analyst A creates asset and enables monitoring
    tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok, "username": "analyst_a", "password": "Password1234"}, follow_redirects=True)
    tok = _csrf(client.get("/assets/new").data)
    client.post(
        "/assets/new",
        data={"_csrf_token": tok, "name": "A Endpoint", "host": "127.0.0.1", "port": "8443", "environment": "lab", "owner": "A", "data_sensitivity": "moderate", "x_confidentiality_years": "5", "y_migration_years": "2", "z_quantum_horizon_years": "10"},
        follow_redirects=True,
    )
    mon_page = client.get("/monitoring")
    assert mon_page.status_code == 200
    assert b"A Endpoint" in mon_page.data
    tok = _csrf(mon_page.data)
    en = client.post(
        "/monitoring/asset/1/configure",
        data={"_csrf_token": tok, "interval_minutes": "360"},
        follow_redirects=True,
    )
    assert en.status_code == 200
    assert b"Active" in en.data
    tok = _csrf(en.data)
    client.post("/auth/logout", data={"_csrf_token": tok}, follow_redirects=True)

    # Analyst B cannot view or mutate Analyst A's monitoring
    tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok, "username": "analyst_b", "password": "Password1234"}, follow_redirects=True)
    b_mon = client.get("/monitoring")
    assert b_mon.status_code == 200
    assert b"A Endpoint" not in b_mon.data
    b_tok = _csrf(b_mon.data)
    assert client.post("/monitoring/asset/1/pause", data={"_csrf_token": b_tok}).status_code == 403
    assert client.post("/monitoring/asset/1/configure", data={"_csrf_token": b_tok, "interval_minutes": "360"}).status_code == 403
    client.post("/auth/logout", data={"_csrf_token": b_tok}, follow_redirects=True)

    # Viewer can view /monitoring but cannot mutate
    tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok, "username": "viewer_m", "password": "Password1234"}, follow_redirects=True)
    v_mon = client.get("/monitoring")
    assert v_mon.status_code == 200
    v_tok = _csrf(v_mon.data)
    assert client.post("/monitoring/asset/1/pause", data={"_csrf_token": v_tok}).status_code == 403
    assert client.post("/monitoring/asset/1/disable", data={"_csrf_token": v_tok}).status_code == 403
