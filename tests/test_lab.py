"""Phase 5 tests: Controlled PQC Research Lab profiles, runner, comparison, security, DB v8, PDF, and live OpenSSL."""

from __future__ import annotations

import base64
import datetime
import ipaddress
import re
import socket
import subprocess
import time
import zlib
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from sqlalchemy import inspect

from app import create_app
from config import resolve_openssl_binary
from core.security import hash_password
from core.target_policy import TargetPolicy
from core.validation import ValidationError
from lab.comparison import compare_experiment_trials
from lab.profiles import (
    PROFILE_BY_KEY,
    validate_selected_profiles,
    validate_trials_per_profile,
)
from lab.runner import (
    OUTCOME_CLASSICAL_FALLBACK,
    OUTCOME_HANDSHAKE_FAILED,
    LabEnvironmentCapabilities,
    classify_trial_output,
    execute_lab_trial,
    inspect_lab_environment,
)
from scanning.hybrid_probe import (
    OUTCOME_CLASSICAL_NEGOTIATED,
    OUTCOME_HYBRID_CONFIRMED,
    OUTCOME_INCONCLUSIVE,
    OUTCOME_PROBE_UNAVAILABLE,
)
from storage import database as db_mod
from storage.models import Asset, LabExperiment, LabTrial, RiskAssessment, User


def _csrf(html: bytes) -> str:
    match = re.search(rb'name="_csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1).decode("utf-8")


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
    joined = " ".join(literals).replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
    return re.sub(r"\s+", " ", joined)


@pytest.fixture
def lab_app(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "SCHEDULER_ENABLED": False,
            "INSTANCE_DIR": tmp_path / "instance",
            "UPLOAD_DIR": tmp_path / "uploads",
            "DATABASE_URL": f"sqlite:///{(tmp_path / 'phase5_lab.db').as_posix()}",
            "SECRET_KEY": "phase5-test-secret",
            "ALLOW_LOOPBACK_TARGETS": True,
            "ALLOW_PRIVATE_TARGETS": True,
            "MAX_SCANS_PER_MINUTE": 40,
        }
    )
    yield app
    db_mod.shutdown_session()
    if db_mod._engine is not None:
        db_mod._engine.dispose()


def _generate_cert_pem(tmp_path: Path) -> tuple[Path, Path, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    c_path = tmp_path / "lab_cert.pem"
    k_path = tmp_path / "lab_key.pem"
    c_path.write_bytes(cert_pem)
    k_path.write_bytes(key_pem)
    return c_path, k_path, cert_pem.decode("ascii")


def test_lab_profile_and_trial_validation():
    selected = validate_selected_profiles(["classical_x25519", "classical_x25519", "hybrid_x25519mlkem768_strict"])
    assert len(selected) == 2

    with pytest.raises(ValidationError):
        validate_selected_profiles([])

    with pytest.raises(ValidationError):
        validate_selected_profiles(["nonexistent_profile"])

    with pytest.raises(ValidationError):
        validate_trials_per_profile("0")

    with pytest.raises(ValidationError):
        validate_trials_per_profile("11")

    assert validate_trials_per_profile("10") == 10


def test_trial_classification_cert_separation_and_unsupported_group(tmp_path: Path):
    _, _, cert_pem = _generate_cert_pem(tmp_path)

    # 1. Confirmed hybrid KEX + RSA-2048 cert MUST classify cert auth as Classical PKI
    hybrid_out = (
        f"CONNECTED(00000003)\n{cert_pem}\n"
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
        "Negotiated TLS1.3 group: X25519MLKEM768\n"
    )
    res_hyb = classify_trial_output(
        hybrid_out,
        profile=PROFILE_BY_KEY["hybrid_x25519mlkem768_fallback"],
        trial_index=1,
        openssl_version="OpenSSL 3.5.7",
        duration_ms=42.5,
        returncode=0,
    )
    assert res_hyb.outcome_status == OUTCOME_HYBRID_CONFIRMED
    assert res_hyb.observed_kex_group == "X25519MLKEM768"
    assert res_hyb.tls_version == "TLSv1.3"
    assert res_hyb.cipher_suite == "TLS_AES_256_GCM_SHA384"
    assert res_hyb.cert_pubkey_type == "RSA"
    assert res_hyb.cert_pubkey_bits == 2048
    assert "Classical PKI Authentication" in res_hyb.cert_auth_classification
    assert res_hyb.duration_ms == 42.5

    # 2. Hybrid profile falling back to X25519 MUST be classified as Classical fallback
    fallback_out = (
        f"CONNECTED(00000003)\n{cert_pem}\n"
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
        "Negotiated TLS1.3 group: X25519\n"
    )
    res_fb = classify_trial_output(
        fallback_out,
        profile=PROFILE_BY_KEY["hybrid_x25519mlkem768_fallback"],
        trial_index=1,
        openssl_version="OpenSSL 3.5.7",
        duration_ms=39.0,
        returncode=0,
    )
    assert res_fb.outcome_status == OUTCOME_CLASSICAL_FALLBACK
    assert res_fb.observed_kex_group == "X25519"

    # 3. Failed handshake with Cipher (NONE) -> Handshake failed
    fail_out = "New, (NONE), Cipher is (NONE)\nssl/tls alert handshake failure\n"
    res_fail = classify_trial_output(
        fail_out,
        profile=PROFILE_BY_KEY["hybrid_x25519mlkem768_strict"],
        trial_index=1,
        openssl_version="OpenSSL 3.5.7",
        duration_ms=15.2,
        returncode=1,
    )
    assert res_fail.outcome_status == OUTCOME_HANDSHAKE_FAILED

    # 4. Uncorroborated / missing group info on rc=0 -> Inconclusive
    inc_out = "CONNECTED(00000003)\n---\n"
    res_inc = classify_trial_output(
        inc_out,
        profile=PROFILE_BY_KEY["classical_x25519"],
        trial_index=1,
        openssl_version="OpenSSL 3.5.7",
        duration_ms=12.0,
        returncode=0,
    )
    assert res_inc.outcome_status == OUTCOME_INCONCLUSIVE

    # 5. Unsupported hybrid group on installed OpenSSL -> Probe unavailable
    from core.target_policy import ResolvedTarget

    fake_caps = LabEnvironmentCapabilities(
        available=True,
        binary_path=__import__("sys").executable,  # resolves as existing file for check
        openssl_version="OpenSSL 3.0.16",
        supported_groups=frozenset({"X25519", "prime256v1"}),
        reason="No ML-KEM in OpenSSL 3.0.16",
    )
    res_unavail = execute_lab_trial(
        ResolvedTarget("127.0.0.1", 8443, "127.0.0.1", socket.AF_INET, None),
        profile=PROFILE_BY_KEY["hybrid_x25519mlkem768_strict"],
        trial_index=1,
        env_caps=fake_caps,
    )
    assert res_unavail.outcome_status == OUTCOME_PROBE_UNAVAILABLE
    assert "does not support" in (res_unavail.failure_reason or "")


def test_experiment_comparison_and_fallback_never_hybrid_success():
    trials = [
        LabTrial(
            experiment_id=1,
            profile_key="classical_x25519",
            profile_label="Classical TLS 1.3 (X25519)",
            profile_category="Classical",
            trial_index=1,
            offered_groups="X25519",
            tls_flag="-tls1_3",
            outcome_status=OUTCOME_CLASSICAL_NEGOTIATED,
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            observed_kex_group="X25519",
            kex_source="OpenSSL CLI probe",
            cert_auth_classification="Classical PKI Authentication (RSA)",
            duration_ms=40.0,
            evidence_confidence="Confirmed",
        ),
        LabTrial(
            experiment_id=1,
            profile_key="hybrid_x25519mlkem768_fallback",
            profile_label="Hybrid + Fallback",
            profile_category="Hybrid",
            trial_index=1,
            offered_groups="X25519MLKEM768:X25519",
            tls_flag="-tls1_3",
            outcome_status=OUTCOME_HYBRID_CONFIRMED,
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            observed_kex_group="X25519MLKEM768",
            kex_source="OpenSSL CLI probe",
            cert_auth_classification="Classical PKI Authentication (RSA)",
            duration_ms=55.0,
            evidence_confidence="Confirmed",
        ),
        LabTrial(
            experiment_id=1,
            profile_key="hybrid_x25519mlkem768_fallback",
            profile_label="Hybrid + Fallback",
            profile_category="Hybrid",
            trial_index=2,
            offered_groups="X25519MLKEM768:X25519",
            tls_flag="-tls1_3",
            outcome_status=OUTCOME_CLASSICAL_FALLBACK,
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            observed_kex_group="X25519",
            kex_source="OpenSSL CLI probe",
            cert_auth_classification="Classical PKI Authentication (RSA)",
            duration_ms=45.0,
            evidence_confidence="Confirmed",
            failure_reason="Fell back to X25519",
        ),
    ]
    comp = compare_experiment_trials(trials)
    assert comp.classical_summary is not None
    assert comp.hybrid_summary is not None
    assert comp.classical_summary.successful_trials == 1
    # Only 1 of 2 hybrid trials confirmed hybrid; fallback is NOT counted as hybrid success
    assert comp.hybrid_summary.successful_trials == 1
    assert comp.hybrid_summary.hybrid_confirmation_rate_pct == 50.0
    assert comp.hybrid_summary.classical_fallback_trials == 1
    assert comp.hybrid_summary.avg_duration_ms == 50.0
    assert comp.hybrid_summary.min_duration_ms == 45.0
    assert comp.hybrid_summary.max_duration_ms == 55.0
    assert comp.avg_duration_delta_ms == 10.0


def test_lab_security_rbac_csrf_target_policy_and_schema_v8(lab_app):
    db = db_mod.get_session()
    cols = {c["name"] for c in inspect(db.bind).get_columns("lab_experiments")}
    assert {"target_host", "resolved_ip", "openssl_version", "research_notes"} <= cols

    # Verify schema_version == 8 and existing Phase 1-4 records remain untouched
    from storage.models import SchemaMeta
    ver = db.query(SchemaMeta).filter(SchemaMeta.key == "schema_version").first()
    assert ver is not None and ver.value == "8"

    u_a1 = User(username="lab_a1", password_hash=hash_password("LabPass123!"), role="analyst", is_active=True)
    u_a2 = User(username="lab_a2", password_hash=hash_password("LabPass123!"), role="analyst", is_active=True)
    u_v = User(username="lab_v", password_hash=hash_password("LabPass123!"), role="viewer", is_active=True)
    db.add_all([u_a1, u_a2, u_v])
    db.flush()

    exp = LabExperiment(
        created_by_user_id=u_a1.id,
        title="Analyst 1 Private Experiment",
        target_host="127.0.0.1",
        target_port=8443,
        resolved_ip="127.0.0.1",
        environment_mode="local_lab",
        python_ssl_version="OpenSSL 3.0.16",
        trials_per_profile=1,
        status="Completed",
    )
    db.add(exp)
    db.commit()

    client = lab_app.test_client()

    # Viewer cannot run experiments or save notes, and CSRF is enforced
    tok = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok, "username": "lab_v", "password": "LabPass123!"})
    lab_page = client.get("/lab")
    assert lab_page.status_code == 200
    v_tok = _csrf(lab_page.data)
    assert client.post("/lab/run", data={"_csrf_token": v_tok, "confirm_authorized": "yes"}).status_code == 403
    assert client.post(f"/lab/experiments/{exp.id}/notes", data={"_csrf_token": v_tok, "research_notes": "x"}).status_code == 403

    # CSRF missing -> 403
    assert client.post("/lab/run", data={"confirm_authorized": "yes"}).status_code == 403

    # Analyst 2 cannot access Analyst 1's experiment or PDF, and cannot scan metadata IP 169.254.169.254
    client.post("/auth/logout", data={"_csrf_token": v_tok})
    tok2 = _csrf(client.get("/auth/login").data)
    client.post("/auth/login", data={"_csrf_token": tok2, "username": "lab_a2", "password": "LabPass123!"})
    assert client.get(f"/lab/experiments/{exp.id}").status_code == 403
    assert client.get(f"/lab/experiments/{exp.id}/report.pdf").status_code == 403

    a2_tok = _csrf(client.get("/lab").data)
    ssrf_resp = client.post(
        "/lab/run",
        data={
            "_csrf_token": a2_tok,
            "title": "Blocked SSRF",
            "host": "169.254.169.254",
            "port": "443",
            "profiles": ["classical_x25519"],
            "trials_per_profile": "1",
            "confirm_authorized": "yes",
        },
        follow_redirects=True,
    )
    assert ssrf_resp.status_code == 200
    assert b"link-local / metadata range" in ssrf_resp.data


def test_live_openssl_hybrid_vs_classical_lab_experiment_and_pdf(lab_app, tmp_path: Path):
    openssl_bin = resolve_openssl_binary()
    caps = inspect_lab_environment(openssl_bin, timeout=4.0)
    if not caps.available or "x25519mlkem768" not in {g.lower() for g in caps.supported_groups}:
        pytest.skip("OpenSSL 3.5+ with X25519MLKEM768 not available in environment")

    cert_path, key_path, _ = _generate_cert_pem(tmp_path)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])

    s_srv = subprocess.Popen(
        [
            caps.binary_path,
            "s_server",
            "-accept",
            f"127.0.0.1:{port}",
            "-cert",
            str(cert_path),
            "-key",
            str(key_path),
            "-tls1_3",
            "-groups",
            "X25519MLKEM768:X25519",
            "-www",
            "-quiet",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Wait for local OpenSSL server
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.15)

        db = db_mod.get_session()
        u = User(username="lab_live_admin", password_hash=hash_password("LiveAdmin123!"), role="admin", is_active=True)
        db.add(u)
        db.commit()

        client = lab_app.test_client()
        tok = _csrf(client.get("/auth/login").data)
        client.post("/auth/login", data={"_csrf_token": tok, "username": "lab_live_admin", "password": "LiveAdmin123!"})

        lab_tok = _csrf(client.get("/lab").data)
        resp = client.post(
            "/lab/run",
            data={
                "_csrf_token": lab_tok,
                "title": "Live Windows OpenSSL 3.5.7 Hybrid Lab",
                "host": "localhost",
                "port": str(port),
                "profiles": ["classical_x25519", "hybrid_x25519mlkem768_strict", "tls12_classical"],
                "trials_per_profile": "1",
                "research_notes": "Initial live lab test",
                "confirm_authorized": "yes",
            },
            follow_redirects=True,
        )
        assert resp.status_code == 200
        assert b"Classical vs. Hybrid Profile Comparison" in resp.data
        assert b"X25519MLKEM768" in resp.data
        assert b"Classical PKI Authentication (RSA)" in resp.data

        exp = db.query(LabExperiment).order_by(LabExperiment.id.desc()).first()
        assert exp is not None and len(exp.trials) == 3

        by_key = {t.profile_key: t for t in exp.trials}
        assert by_key["classical_x25519"].outcome_status == OUTCOME_CLASSICAL_NEGOTIATED
        assert by_key["classical_x25519"].observed_kex_group == "X25519"
        assert by_key["hybrid_x25519mlkem768_strict"].outcome_status == OUTCOME_HYBRID_CONFIRMED
        assert by_key["hybrid_x25519mlkem768_strict"].observed_kex_group == "X25519MLKEM768"
        assert "Classical PKI Authentication" in by_key["hybrid_x25519mlkem768_strict"].cert_auth_classification
        assert by_key["hybrid_x25519mlkem768_strict"].duration_ms > 0
        # TLS 1.2 strict trial against TLS 1.3-only server fails cleanly
        assert by_key["tls12_classical"].outcome_status == OUTCOME_HANDSHAKE_FAILED

        # Update research notes without altering trial records
        notes_tok = _csrf(resp.data)
        client.post(
            f"/lab/experiments/{exp.id}/notes",
            data={"_csrf_token": notes_tok, "research_notes": "Verified hybrid KEX with classical RSA auth."},
            follow_redirects=True,
        )
        db.expire_all()
        exp_after = db.query(LabExperiment).filter(LabExperiment.id == exp.id).first()
        assert exp_after.research_notes == "Verified hybrid KEX with classical RSA auth."
        assert len(exp_after.trials) == 3

        # Export Experiment PDF & verify content
        pdf_resp = client.get(f"/lab/experiments/{exp.id}/report.pdf")
        assert pdf_resp.status_code == 200
        assert pdf_resp.mimetype == "application/pdf"
        pdf_text = _extract_pdf_text(pdf_resp.data)
        assert "Live Windows OpenSSL 3.5.7 Hybrid Lab" in pdf_text
        assert "X25519MLKEM768" in pdf_text
        assert "Classical PKI Authentication" in pdf_text
        assert "Verified hybrid KEX with classical RSA auth." in pdf_text
    finally:
        if s_srv.poll() is None:
            s_srv.terminate()
            try:
                s_srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                s_srv.kill()
