"""Tests for honest scan history comparison."""

from __future__ import annotations

from history.comparison import compare_scans


def test_scan_comparison_detects_changed_unchanged_added_removed_unknown():
    baseline = {
        "tls_success": True,
        "tls_version": "TLSv1.2",
        "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256",
        "hybrid_probe_status": "Classical group negotiated",
        "hybrid_observed_group": "X25519",
        "cert_verified": True,
        "cert_subject": "CN=lab.local",
        "cert_pubkey_type": "RSA",
        "cert_pubkey_bits": 2048,
        "cert_signature_alg": None,
        "cert_days_until_expiry": 90,
        "overall_completeness": "Complete",
        "findings": [
            {"category": "TLS Protocol", "status": "TLS 1.2 Observed", "confidence": "Confirmed"},
        ],
    }
    target = {
        "tls_success": True,
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "hybrid_probe_status": "Probe unavailable",
        "hybrid_observed_group": None,
        "cert_verified": True,
        "cert_subject": "CN=lab.local",
        "cert_pubkey_type": "RSA",
        "cert_pubkey_bits": 2048,
        "cert_signature_alg": None,
        "cert_days_until_expiry": 89,
        "overall_completeness": "Partial",
        "findings": [
            {"category": "TLS Protocol", "status": "TLS 1.3 Observed", "confidence": "Confirmed"},
            {"category": "Certificate", "status": "Classical Certificate Valid", "confidence": "Confirmed"},
        ],
    }

    comp = compare_scans(baseline, target)
    by_attr = {r.attribute: r for r in comp["rows"]}
    assert by_attr["TLS Handshake Succeeded"].change_status == "Unchanged"
    assert by_attr["TLS Protocol Version"].change_status == "Changed"
    assert by_attr["Observed Key-Exchange Group"].change_status == "Removed"
    assert by_attr["Certificate Signature Alg"].change_status == "Unknown"
    assert "do not infer regression or improvement" in by_attr["Hybrid Probe Outcome"].notes

    by_domain = {r.attribute: r for r in comp["finding_rows"]}
    assert by_domain["TLS Protocol"].change_status == "Changed"
    assert by_domain["Certificate"].change_status == "Added"
