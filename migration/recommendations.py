"""Rule-based PQC migration recommendations and clearly labeled configuration templates."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from assessment.hndl import HndlAssessment
from assessment.readiness import classify_symmetric_cipher


@dataclass(frozen=True)
class RecommendationItem:
    """Actionable recommendation tied to observed evidence."""

    title: str
    recommendation: str
    evidence_source: str
    priority: str  # low | medium | high | critical
    category: str


CONFIG_TEMPLATES = [
    {
        "title": "Nginx (OpenSSL 3.5+ build) — Reference TLS 1.3 Hybrid Group Template",
        "warning": "TEMPLATE ONLY — Requires administrator review, staging validation, and reload testing. QuantumAudit does not apply or validate server configs.",
        "snippet": (
            "# Requires Nginx compiled/linked against OpenSSL 3.5+ (or compatible PQ provider)\n"
            "ssl_protocols TLSv1.3;\n"
            "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"
            "ssl_conf_command Options PrioritizeChaCha;\n"
            "ssl_prefer_server_ciphers off;\n"
        ),
    },
    {
        "title": "Apache HTTP Server (mod_ssl + OpenSSL 3.5+) — Reference Hybrid Group Template",
        "warning": "TEMPLATE ONLY — Requires administrator review and compatibility testing before production use.",
        "snippet": (
            "# Requires Apache httpd linked against OpenSSL 3.5+ with ML-KEM hybrid support\n"
            "SSLProtocol -all +TLSv1.3\n"
            "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1\n"
        ),
    },
    {
        "title": "OpenSSL CLI — Verification Probe Command Template",
        "warning": "TEMPLATE ONLY — Run only against authorized endpoints you own or have permission to test.",
        "snippet": (
            "# Check local OpenSSL binary supports X25519MLKEM768\n"
            "openssl list -tls-groups\n\n"
            "# Probe an authorized endpoint (replace host and port)\n"
            "openssl s_client -connect example.internal:443 -servername example.internal \\\n"
            "  -groups X25519MLKEM768:X25519:prime256v1\n"
        ),
    },
]


def generate_recommendations(
    scan: dict[str, Any] | None,
    hndl: HndlAssessment,
) -> list[RecommendationItem]:
    """Generate deterministic recommendations strictly from observed scan findings and HNDL inputs."""
    items: list[RecommendationItem] = []

    if not getattr(hndl, "has_sufficient_inputs", True):
        items.append(
            RecommendationItem(
                title="Provide complete HNDL planning parameters (X, Y, Z)",
                recommendation=(
                    "One or more Mosca HNDL planning inputs (X confidentiality years, Y migration time, "
                    "Z threat horizon) are missing or invalid. Supply real stakeholder estimates without using "
                    "invented defaults."
                ),
                evidence_source=hndl.verdict,
                priority="medium",
                category="HNDL Planning",
            )
        )
    elif hndl.threshold_exceeded:
        items.append(
            RecommendationItem(
                title="Prioritize asset under Mosca HNDL planning threshold",
                recommendation=(
                    f"Mosca planning threshold exceeded ({hndl.arithmetic_display}). "
                    "Prioritize cryptographic inventory, vendor roadmap review, and hybrid TLS pilot planning."
                ),
                evidence_source=f"HNDL inputs: X={hndl.x_confidentiality_years}y, Y={hndl.y_migration_years}y, Z={hndl.z_quantum_horizon_years}y",
                priority="critical" if hndl.urgency_score >= 75 else "high",
                category="HNDL Planning",
            )
        )

    if scan is None:
        items.append(
            RecommendationItem(
                title="Run baseline live TLS scan",
                recommendation="No live TLS scan has been recorded for this asset yet. Execute an authorized scan to establish baseline evidence.",
                evidence_source="No stored ScanResult records",
                priority="medium",
                category="Assessment",
            )
        )
        return items

    if not scan.get("tls_success"):
        items.append(
            RecommendationItem(
                title="Resolve TLS scan connectivity or handshake failure",
                recommendation="Investigate DNS, firewall, port reachability, or mTLS requirements and re-run the TLS scan.",
                evidence_source=scan.get("error_details") or "TLS handshake failed",
                priority="high",
                category="Connectivity",
            )
        )
        return items

    tls_ver = scan.get("tls_version")
    if tls_ver and tls_ver != "TLSv1.3":
        prio = "critical" if tls_ver in {"TLSv1.0", "TLSv1.1", "SSLv3"} else "high"
        items.append(
            RecommendationItem(
                title="Upgrade TLS protocol support to TLS 1.3",
                recommendation=(
                    f"Observed {tls_ver}. Plan migration to TLS 1.3 and retire legacy protocol versions; "
                    "standardized hybrid key exchange (X25519MLKEM768) requires TLS 1.3."
                ),
                evidence_source=f"Observed tls_version={tls_ver}",
                priority=prio,
                category="TLS Protocol",
            )
        )

    probe_status = scan.get("hybrid_probe_status")
    if probe_status == "Classical group negotiated":
        items.append(
            RecommendationItem(
                title="Review server/terminator support for hybrid TLS 1.3 key exchange",
                recommendation=(
                    "Classical key exchange was negotiated when offering X25519MLKEM768. "
                    "Evaluate upgrading OpenSSL/TLS termination stack to support hybrid ML-KEM key exchange in staging first."
                ),
                evidence_source=(
                    f"Hybrid probe observed classical group '{scan.get('hybrid_observed_group') or 'classical'}'"
                ),
                priority="high" if hndl.threshold_exceeded else "medium",
                category="Key Exchange",
            )
        )
    elif probe_status in {"Probe unavailable", "Inconclusive"}:
        items.append(
            RecommendationItem(
                title="Verify hybrid key exchange with compatible OpenSSL 3.5+ tooling",
                recommendation=(
                    "Hybrid PQC key-exchange support could not be confirmed during this scan. "
                    "Configure a PQ-capable OpenSSL binary or re-test from a permitted test runner."
                ),
                evidence_source=f"Hybrid probe status={probe_status}: {scan.get('hybrid_probe_reason') or 'N/A'}",
                priority="medium",
                category="Key Exchange",
            )
        )

    days_left = scan.get("cert_days_until_expiry")
    if days_left is not None and days_left < 0:
        items.append(
            RecommendationItem(
                title="Renew expired X.509 certificate immediately",
                recommendation=f"Peer certificate expired {abs(days_left)} day(s) ago. Issue and deploy a valid certificate.",
                evidence_source=f"cert_not_after={scan.get('cert_not_after')}, days_until_expiry={days_left}",
                priority="critical",
                category="Certificate",
            )
        )
    elif days_left is not None and days_left <= 30:
        items.append(
            RecommendationItem(
                title="Renew soon-to-expire X.509 certificate",
                recommendation=f"Peer certificate expires in {days_left} day(s). Schedule renewal and validate automated rotation.",
                evidence_source=f"cert_days_until_expiry={days_left}",
                priority="high",
                category="Certificate",
            )
        )

    if scan.get("cert_verified") is False:
        items.append(
            RecommendationItem(
                title="Review certificate trust chain and hostname alignment",
                recommendation=(
                    "Certificate verification against the system trust store failed. Confirm SANs, intermediate chain, "
                    "or document internal PKI trust expectations for lab environments."
                ),
                evidence_source=scan.get("cert_verification_error") or "cert_verified=False",
                priority="medium",
                category="Certificate",
            )
        )

    cipher = str(scan.get("cipher_suite") or "")
    bits = scan.get("cipher_bits")
    cipher_tier, cipher_label = classify_symmetric_cipher(cipher, bits)
    if cipher_tier == "moderate_128":
        items.append(
            RecommendationItem(
                title="Review 256-bit AEAD symmetric cipher preference",
                recommendation=(
                    f"Observed 128-bit cipher {cipher} ({cipher_label}). Consider prioritizing 256-bit AEAD suites "
                    "(e.g., TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256) for higher symmetric margin in "
                    "long-lived confidentiality profiles."
                ),
                evidence_source=f"Observed cipher_suite={cipher} (bits={bits}, classified={cipher_label})",
                priority="low",
                category="Symmetric Cipher",
            )
        )
    elif cipher_tier == "weak":
        items.append(
            RecommendationItem(
                title="Retire weak or legacy symmetric cipher suite",
                recommendation=(
                    f"Observed weak/legacy cipher {cipher}. Disable deprecated ciphers immediately and enforce modern "
                    "AEAD suites (AES-256-GCM or ChaCha20-Poly1305)."
                ),
                evidence_source=f"Observed cipher_suite={cipher} (bits={bits})",
                priority="critical",
                category="Symmetric Cipher",
            )
        )

    return items
