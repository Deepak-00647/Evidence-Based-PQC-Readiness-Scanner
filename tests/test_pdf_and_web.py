"""Integration tests for Flask routes, PDF generation, live TLS server scanning, and OpenSSL fallback."""

from __future__ import annotations

import datetime
import http.server
import ipaddress
import re
import ssl
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import create_app
from scanning.hybrid_probe import OUTCOME_PROBE_UNAVAILABLE, probe_hybrid_group
from scanning.tls_scanner import scan_tls_endpoint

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
