"""Application configuration for QuantumAudit."""

from __future__ import annotations

import os
import secrets
import shutil
from datetime import timedelta
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
UPLOAD_DIR = BASE_DIR / "uploads"

# Load .env if present in the project root without overriding existing process env vars.
load_dotenv(BASE_DIR / ".env", override=False)


def get_or_create_secret_key(instance_dir: Path) -> str:
    """Return configured secret key or persist a locally generated random key in instance/."""
    env_key = (os.getenv("QUANTUM_AUDIT_SECRET_KEY") or "").strip()
    if env_key and env_key != "replace-with-a-random-secret-key":
        return env_key

    instance_dir.mkdir(parents=True, exist_ok=True)
    key_file = instance_dir / ".secret_key"
    if key_file.is_file():
        stored = key_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored

    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return generated


def resolve_openssl_binary(configured: str | None = None) -> str | None:
    """Resolve the OpenSSL CLI path safely without executing anything.

    If configured is explicitly 'disabled' or 'none', returns None.
    If configured is a path, returns it as a string (existence checked later by probe).
    Otherwise searches PATH and standard OS locations.
    """
    raw = configured if configured is not None else os.getenv("QUANTUM_AUDIT_OPENSSL_BIN")
    if raw is not None:
        cleaned = raw.strip()
        if not cleaned or cleaned.lower() in {"disabled", "none", "off"}:
            return None
        return cleaned

    which_path = shutil.which("openssl")
    if which_path:
        return which_path

    # Common fallback paths on Windows and Unix-like systems
    candidates = [
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        r"C:\Program Files\OpenSSL\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/usr/bin/openssl",
    ]
    for candidate in candidates:
        if Path(candidate).is_file():
            return candidate
    return None


class Config:
    """Default configuration for QuantumAudit."""

    APP_NAME = "QuantumAudit"
    APP_SUBTITLE = "Evidence-Based PQC Readiness & HNDL Risk Scanner"
    APP_VERSION = "5.0.0-phase5"
    ENV_MODE = os.getenv("QUANTUM_AUDIT_ENV", "development").strip().lower()

    INSTANCE_DIR = INSTANCE_DIR
    UPLOAD_DIR = UPLOAD_DIR
    SECRET_KEY = get_or_create_secret_key(INSTANCE_DIR)

    # Session and CSRF protection
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("QUANTUM_AUDIT_SECURE_COOKIES", "false").lower() in {
        "1",
        "true",
        "yes",
    }
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    CSRF_ENABLED = True
    AUTH_ENABLED = os.getenv("QUANTUM_AUDIT_AUTH_ENABLED", "true").lower() in {
        "1",
        "true",
        "yes",
    }

    # Outbound TLS target policy (local loopback/private allowed for authorized lab testing by default)
    ALLOW_LOOPBACK_TARGETS = os.getenv("QUANTUM_AUDIT_ALLOW_LOOPBACK", "true").lower() in {
        "1",
        "true",
        "yes",
    }
    ALLOW_PRIVATE_TARGETS = os.getenv("QUANTUM_AUDIT_ALLOW_PRIVATE", "true").lower() in {
        "1",
        "true",
        "yes",
    }
    ALLOWED_HOSTS = tuple(
        h.strip().lower()
        for h in os.getenv("QUANTUM_AUDIT_ALLOWED_HOSTS", "").split(",")
        if h.strip()
    )
    MAX_SCANS_PER_MINUTE = int(os.getenv("QUANTUM_AUDIT_MAX_SCANS_PER_MINUTE", "15"))

    # Phase 2: Continuous monitoring & single-instance scheduler configuration
    SCHEDULER_ENABLED = os.getenv("QUANTUM_AUDIT_SCHEDULER_ENABLED", "true").lower() in {
        "1",
        "true",
        "yes",
    }
    SCHEDULER_POLL_SECONDS = float(os.getenv("QUANTUM_AUDIT_SCHEDULER_POLL_SECONDS", "30"))
    MIN_MONITORING_INTERVAL_MINUTES = int(os.getenv("QUANTUM_AUDIT_MIN_INTERVAL_MINUTES", "60"))
    MAX_MONITORING_INTERVAL_MINUTES = int(os.getenv("QUANTUM_AUDIT_MAX_INTERVAL_MINUTES", "43200"))
    MAX_SCHEDULES_PER_USER = int(os.getenv("QUANTUM_AUDIT_MAX_SCHEDULES_PER_USER", "20"))
    MAX_SCHEDULED_SCANS_PER_TICK = int(os.getenv("QUANTUM_AUDIT_MAX_SCANS_PER_TICK", "10"))

    DEFAULT_DB_PATH = INSTANCE_DIR / "quantumaudit.db"
    DATABASE_URL = os.getenv(
        "QUANTUM_AUDIT_DATABASE_URL",
        f"sqlite:///{DEFAULT_DB_PATH.as_posix()}",
    )

    TLS_TIMEOUT_SECONDS = float(os.getenv("QUANTUM_AUDIT_TLS_TIMEOUT", "6"))
    OPENSSL_TIMEOUT_SECONDS = float(os.getenv("QUANTUM_AUDIT_OPENSSL_TIMEOUT", "8"))
    HYBRID_TARGET_GROUP = os.getenv("QUANTUM_AUDIT_HYBRID_GROUP", "X25519MLKEM768")

    MAX_PCAP_BYTES = int(os.getenv("QUANTUM_AUDIT_MAX_PCAP_BYTES", str(10 * 1024 * 1024)))
    MAX_CONTENT_LENGTH = MAX_PCAP_BYTES + (256 * 1024)

    DEFAULT_CERT_EXPIRY_WARN_DAYS = 30
    HOST = os.getenv("QUANTUM_AUDIT_HOST", "127.0.0.1")
    PORT = int(os.getenv("QUANTUM_AUDIT_PORT", "5000"))
    DEBUG = os.getenv("QUANTUM_AUDIT_DEBUG", "false").lower() in {"1", "true", "yes"}
