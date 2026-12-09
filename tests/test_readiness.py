"""Tests for evidence-based PQC readiness classification and conservative confidence rules."""

from __future__ import annotations

from assessment.readiness import classify_symmetric_cipher, evaluate_scan_readiness
from scanning.hybrid_probe import parse_s_client_group_output


def test_tls13_with_unavailable_probe_never_claims_pqc_ready():
    scan = {
        "tcp_connected": True,
        "tls_success": True,
        "sni_used": "api.lab.local",
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "cipher_bits": 256,
        "cert_verified": True,
        "cert_subject": "CN=api.lab.local",
        "cert_issuer": "CN=Lab CA",
        "cert_days_until_expiry": 120,
        "cert_pubkey_type": "RSA",
        "cert_pubkey_bits": 2048,
        "cert_signature_alg": "sha256WithRSAEncryption",
        "hybrid_probe_status": "Probe unavailable",
        "hybrid_target_group": "X25519MLKEM768",
        "hybrid_probe_reason": "No OpenSSL binary configured.",
    }
    res = evaluate_scan_readiness(scan)
    assert res.overall_completeness == "Partial"
    assert "PQC-ready" not in res.summary_label
    by_cat = {f.category: f for f in res.findings}
    assert by_cat["TLS Protocol"].confidence == "Confirmed"
    assert "not PQC-ready" in by_cat["TLS Protocol"].finding
    assert by_cat["Key-Exchange Group"].confidence == "Unknown"


def test_tcp_only_failure_not_treated_as_tls_ready():
    scan = {
        "tcp_connected": True,
        "tls_success": False,
        "error_details": "TLS handshake error: wrong version number",
        "hybrid_probe_status": "Inconclusive",
        "hybrid_probe_reason": "No negotiated group",
    }
    res = evaluate_scan_readiness(scan)
    assert res.overall_completeness == "Incomplete"
    by_cat = {f.category: f for f in res.findings}
    assert by_cat["TLS Protocol"].confidence == "Unknown"
    assert "does not prove TLS or PQC readiness" in by_cat["TLS Protocol"].evidence
    assert "does not automatically prove the server lacks hybrid support" in by_cat["Key-Exchange Group"].limitations


def test_hybrid_confirmed_label_is_scoped_to_scan():
    scan = {
        "tcp_connected": True,
        "tls_success": True,
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "cipher_bits": 256,
        "cert_verified": True,
        "cert_subject": "CN=hybrid.lab",
        "cert_issuer": "CN=Lab CA",
        "cert_days_until_expiry": 90,
        "cert_pubkey_type": "ECDSA (secp256r1)",
        "cert_pubkey_bits": 256,
        "cert_signature_alg": "ecdsa-with-SHA256",
        "hybrid_probe_status": "Hybrid group confirmed",
        "hybrid_target_group": "X25519MLKEM768",
        "hybrid_observed_group": "X25519MLKEM768",
        "openssl_version": "OpenSSL 3.5.7",
    }
    res = evaluate_scan_readiness(scan)
    assert res.overall_completeness == "Complete"
    assert res.summary_label == "Hybrid observed for this scan"
    kex = [f for f in res.findings if f.category == "Key-Exchange Group"][0]
    assert kex.status == "Hybrid observed for this scan"
    assert kex.confidence == "Confirmed"
    assert "does NOT prove" in kex.finding


def test_openssl_parser_classifies_all_outcomes():
    h = parse_s_client_group_output(
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: X25519MLKEM768\n",
        openssl_version="OpenSSL 3.5.7",
    )
    assert h.status == "Hybrid group confirmed"
    assert h.observed_group == "X25519MLKEM768"

    # Temp key string with failed handshake / Cipher (NONE) must NEVER confirm hybrid
    failed_temp = parse_s_client_group_output(
        "Peer Temp Key: X25519MLKEM768\nCipher is (NONE)\n",
        openssl_version="OpenSSL 3.5.7",
    )
    assert failed_temp.status == "Inconclusive"

    # Temp key string alone without handshake completion marker must be Inconclusive
    uncorroborated_temp = parse_s_client_group_output(
        "Peer Temp Key: X25519MLKEM768\n",
        openssl_version="OpenSSL 3.5.7",
    )
    assert uncorroborated_temp.status == "Inconclusive"

    c = parse_s_client_group_output(
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: X25519\n",
        openssl_version="OpenSSL 3.5.7",
    )
    assert c.status == "Classical group negotiated"
    assert c.observed_group == "X25519"

    c2 = parse_s_client_group_output(
        "Peer Temp Key: X25519, 253 bits\n",
        openssl_version="OpenSSL 3.5.7",
    )
    assert c2.status == "Classical group negotiated"
    assert c2.observed_group == "X25519, 253 bits"


def test_symmetric_cipher_classification_distinguishes_aes128_aes256_and_chacha20():
    # Regression: SHA256 suffix in TLS_AES_128_GCM_SHA256 must never trigger AES-256 classification
    tier_128, label_128 = classify_symmetric_cipher("TLS_AES_128_GCM_SHA256", None)
    assert tier_128 == "moderate_128"
    assert "128" in label_128

    tier_256, label_256 = classify_symmetric_cipher("TLS_AES_256_GCM_SHA384", 256)
    assert tier_256 == "strong_256"
    assert "256" in label_256

    tier_chacha, label_chacha = classify_symmetric_cipher("TLS_CHACHA20_POLY1305_SHA256", None)
    assert tier_chacha == "strong_256"
    assert "ChaCha20" in label_chacha

    res_128 = evaluate_scan_readiness(
        {
            "tcp_connected": True,
            "tls_success": True,
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_128_GCM_SHA256",
            "cipher_bits": 128,
            "cert_verified": True,
            "cert_chain_verified": True,
            "cert_hostname_verified": True,
            "hybrid_probe_status": "Hybrid group confirmed",
            "hybrid_observed_group": "X25519MLKEM768",
        }
    )
    sym_finding = [f for f in res_128.findings if f.category == "Symmetric Cipher"][0]
    assert sym_finding.status == "128-bit Symmetric Cipher Observed"

    res_chacha = evaluate_scan_readiness(
        {
            "tcp_connected": True,
            "tls_success": True,
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_CHACHA20_POLY1305_SHA256",
            "cipher_bits": 256,
            "cert_verified": True,
            "cert_chain_verified": True,
            "cert_hostname_verified": True,
            "hybrid_probe_status": "Hybrid group confirmed",
            "hybrid_observed_group": "X25519MLKEM768",
        }
    )
    sym_chacha = [f for f in res_chacha.findings if f.category == "Symmetric Cipher"][0]
    assert sym_chacha.status == "Strong Symmetric Cipher (AES-256 / ChaCha20)"

    inc = parse_s_client_group_output("connect:errno=10061\n", openssl_version="OpenSSL 3.5.7")
    assert inc.status == "Inconclusive"
