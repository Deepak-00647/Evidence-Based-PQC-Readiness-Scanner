"""Evidence-based PQC readiness classification from observed TLS and hybrid probe telemetry."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_WEAK_CIPHER_RE = re.compile(r"(?:^|[_-])(NULL|EXPORT|EXP|RC4|DES|3DES|RC2|IDEA|SEED|ANON)(?:$|[_-])")
_STRONG_256_TOKEN_RE = re.compile(r"(?:AES|CAMELLIA|ARIA)[_-]?256")
_MODERATE_128_TOKEN_RE = re.compile(r"(?:AES|CAMELLIA|ARIA)[_-]?128|SM4")


def classify_symmetric_cipher(cipher_suite: str | None, cipher_bits: int | None = None) -> tuple[str, str]:
    """Classify negotiated symmetric cipher accurately without confusing SHA256 hash suffix for AES-256.

    Returns (tier, human_label) where tier is one of: 'strong_256', 'moderate_128', 'weak', or 'unknown'.
    """
    cipher = (cipher_suite or "").strip()
    if not cipher:
        return "unknown", "Unknown"

    upper = cipher.upper()
    if _WEAK_CIPHER_RE.search(upper) or (cipher_bits is not None and cipher_bits < 112):
        return "weak", "Weak or Legacy Cipher"

    if "CHACHA20" in upper:
        return "strong_256", "ChaCha20-Poly1305 (256-bit)"

    if _STRONG_256_TOKEN_RE.search(upper):
        return "strong_256", "AES-256 / 256-bit Symmetric"

    if _MODERATE_128_TOKEN_RE.search(upper):
        return "moderate_128", "AES-128 / 128-bit Symmetric"

    if cipher_bits is not None:
        if cipher_bits >= 256:
            return "strong_256", f"{cipher_bits}-bit Symmetric"
        if 112 <= cipher_bits < 256:
            return "moderate_128", f"{cipher_bits}-bit Symmetric"

    return "weak", "Weak or Legacy Cipher"


@dataclass(frozen=True)
class FindingSpec:
    """Single domain readiness finding with evidence, confidence, and limitations."""

    category: str
    status: str
    finding: str
    evidence: str
    confidence: str  # Confirmed | Partial | Inferred | Unknown
    limitations: str


@dataclass(frozen=True)
class ReadinessAssessment:
    """Complete evidence-based readiness evaluation for one scan."""

    findings: list[FindingSpec]
    overall_completeness: str
    summary_label: str


def _assess_tls_protocol(scan: dict[str, Any]) -> FindingSpec:
    if not scan.get("tls_success"):
        err = scan.get("error_details") or "TLS handshake did not complete."
        tcp_note = (
            "TCP connection succeeded, but TCP reachability does not prove TLS or PQC readiness. "
            if scan.get("tcp_connected")
            else ""
        )
        return FindingSpec(
            category="TLS Protocol",
            status="Unobserved / Handshake Failed",
            finding="TLS protocol version could not be observed because the TLS handshake failed.",
            evidence=f"{tcp_note}Error: {err}",
            confidence="Unknown",
            limitations="Endpoint may block scanning host, require mutual TLS, or lack TLS on this port.",
        )

    ver = scan.get("tls_version")
    if not ver:
        return FindingSpec(
            category="TLS Protocol",
            status="Unknown",
            finding="TLS handshake succeeded, but negotiated protocol version string was not reported.",
            evidence="ssl.SSLSocket.version() returned None.",
            confidence="Unknown",
            limitations="Runtime SSL library did not expose negotiated protocol metadata.",
        )

    if ver == "TLSv1.3":
        return FindingSpec(
            category="TLS Protocol",
            status="TLS 1.3 Observed",
            finding="Endpoint negotiated TLSv1.3 (required baseline for modern hybrid key exchange, but not PQC-ready by itself).",
            evidence=f"Python ssl handshake negotiated protocol={ver} (SNI={scan.get('sni_used') or 'none'}).",
            confidence="Confirmed",
            limitations="Single client handshake only; server may still accept legacy TLS 1.2 or older in other negotiations.",
        )

    if ver == "TLSv1.2":
        return FindingSpec(
            category="TLS Protocol",
            status="TLS 1.2 Observed",
            finding="Endpoint negotiated TLSv1.2; standard TLS 1.3 hybrid PQC key exchange (e.g., X25519MLKEM768) requires TLS 1.3.",
            evidence=f"Python ssl handshake negotiated protocol={ver} (SNI={scan.get('sni_used') or 'none'}).",
            confidence="Confirmed",
            limitations="Endpoint might support TLS 1.3 if probed differently, or may be restricted to TLS 1.2.",
        )

    return FindingSpec(
        category="TLS Protocol",
        status="Legacy TLS Observed",
        finding=f"Endpoint negotiated legacy protocol {ver}, which is deprecated and unsuitable for PQC migration.",
        evidence=f"Python ssl handshake negotiated protocol={ver}.",
        confidence="Confirmed",
        limitations="Client/server policy details beyond this single negotiated session were not enumerated.",
    )


def _assess_symmetric_cipher(scan: dict[str, Any]) -> FindingSpec:
    if not scan.get("tls_success") or not scan.get("cipher_suite"):
        return FindingSpec(
            category="Symmetric Cipher",
            status="Unknown",
            finding="Negotiated symmetric cipher suite could not be observed.",
            evidence=scan.get("error_details") or "No completed TLS session.",
            confidence="Unknown",
            limitations="Cipher preference order across all server suites is not enumerated by a single handshake.",
        )

    cipher = str(scan["cipher_suite"])
    bits = scan.get("cipher_bits")
    bits_text = f"{bits}-bit" if bits is not None else "unknown key size"
    tier, label = classify_symmetric_cipher(cipher, bits)

    if tier == "strong_256":
        return FindingSpec(
            category="Symmetric Cipher",
            status="Strong Symmetric Cipher (AES-256 / ChaCha20)",
            finding=(
                f"Negotiated {cipher} ({label}, {bits_text}). Large symmetric keys provide higher security margin "
                "against Grover-style quantum speedups, though symmetric strength alone does not protect classical key exchange."
            ),
            evidence=f"Negotiated cipher={cipher}, classified={label}, reported secret_bits={bits}.",
            confidence="Confirmed",
            limitations="Reflects only the cipher selected for this connection, not full server cipher-suite policy.",
        )

    if tier == "moderate_128":
        return FindingSpec(
            category="Symmetric Cipher",
            status="128-bit Symmetric Cipher Observed",
            finding=(
                f"Negotiated {cipher} ({label}, {bits_text}). Acceptable for classical TLS today, but organizations often "
                "prefer 256-bit AEAD suites alongside PQC key exchange."
            ),
            evidence=f"Negotiated cipher={cipher}, classified={label}, reported secret_bits={bits}.",
            confidence="Confirmed",
            limitations="Reflects only the single negotiated suite; server may also support 256-bit suites.",
        )

    return FindingSpec(
        category="Symmetric Cipher",
        status="Weak or Legacy Cipher",
        finding=f"Negotiated cipher {cipher} ({bits_text}) appears weak or legacy.",
        evidence=f"Negotiated cipher={cipher}, reported secret_bits={bits}.",
        confidence="Confirmed",
        limitations="Single-session observation only.",
    )


def _assess_key_exchange(scan: dict[str, Any]) -> FindingSpec:
    probe_status = scan.get("hybrid_probe_status") or "Probe unavailable"
    target_group = scan.get("hybrid_target_group") or "X25519MLKEM768"
    observed_group = scan.get("hybrid_observed_group")
    reason = scan.get("hybrid_probe_reason") or ""
    openssl_ver = scan.get("openssl_version") or "not available"

    if probe_status == "Hybrid group confirmed":
        return FindingSpec(
            category="Key-Exchange Group",
            status="Hybrid observed for this scan",
            finding=(
                f"Hybrid post-quantum key exchange ({observed_group or target_group}) was confirmed in this scan's "
                "OpenSSL TLS 1.3 handshake. This does NOT prove the entire endpoint, load-balancer pool, or organization is quantum-safe."
            ),
            evidence=f"OpenSSL ({openssl_ver}) reported negotiated group {observed_group or target_group}. {reason}".strip(),
            confidence="Confirmed",
            limitations=(
                "Observed on a single probe handshake. Authentication certificates/signatures remain classical unless "
                "post-quantum authentication is separately deployed and verified."
            ),
        )

    if probe_status == "Classical group negotiated":
        grp = observed_group or "classical ECDHE/DH group"
        return FindingSpec(
            category="Key-Exchange Group",
            status="Classical Key Exchange Observed",
            finding=(
                f"Probe negotiated a classical key-exchange group ({grp}) instead of {target_group}. "
                "Traffic protected only by classical key exchange is exposed to Harvest-Now, Decrypt-Later (HNDL) risk."
            ),
            evidence=f"OpenSSL ({openssl_ver}) probe reported negotiated group={grp} when offering {target_group}. {reason}".strip(),
            confidence="Confirmed",
            limitations=(
                "Server might support another hybrid draft/group name not offered in this single probe, or may sit behind "
                "a TLS terminator without hybrid group support."
            ),
        )

    if probe_status == "Probe unavailable":
        return FindingSpec(
            category="Key-Exchange Group",
            status="Unknown (Hybrid Probe Unavailable)",
            finding=(
                "Key-exchange group could not be verified because a compatible PQ-capable OpenSSL binary "
                f"supporting {target_group} was unavailable."
            ),
            evidence=f"OpenSSL status: {reason or 'Compatible binary not configured/found.'}",
            confidence="Unknown",
            limitations=(
                "Standard Python ssl.SSLSocket does not reliably expose TLS 1.3 negotiated key-exchange group names; "
                "configure an OpenSSL 3.5+ binary to probe hybrid support."
            ),
        )

    # Inconclusive
    return FindingSpec(
        category="Key-Exchange Group",
        status="Inconclusive",
        finding=(
            f"Hybrid key-exchange probe ({target_group}) was inconclusive; server neither confirmed {target_group} "
            "nor completed a classical fallback handshake during the probe."
        ),
        evidence=f"OpenSSL ({openssl_ver}) outcome: {reason or 'Handshake did not yield a confirmed negotiated group.'}",
        confidence="Unknown",
        limitations=(
            "A failed hybrid-only or restricted-group handshake does not automatically prove the server lacks hybrid support; "
            "middleboxes, TLS 1.2 servers, ClientHello size limits, or timeouts can cause inconclusive probe failures."
        ),
    )


def _assess_certificate(scan: dict[str, Any]) -> FindingSpec:
    if not scan.get("tls_success"):
        return FindingSpec(
            category="Certificate",
            status="Unknown",
            finding="Peer X.509 certificate could not be inspected because the TLS handshake failed.",
            evidence=scan.get("error_details") or "No peer certificate captured.",
            confidence="Unknown",
            limitations="Certificate validity, algorithm, and expiry remain unverified.",
        )

    parse_error = scan.get("cert_parse_error")
    pk_type = scan.get("cert_pubkey_type")
    pk_bits = scan.get("cert_pubkey_bits")
    sig_alg = scan.get("cert_signature_alg")
    days_left = scan.get("cert_days_until_expiry")
    verified = scan.get("cert_verified")
    chain_verified = scan.get("cert_chain_verified")
    hostname_verified = scan.get("cert_hostname_verified")
    chain_err = scan.get("cert_chain_error")
    hostname_err = scan.get("cert_hostname_error")
    verify_err = scan.get("cert_verification_error")

    if parse_error and not pk_type:
        return FindingSpec(
            category="Certificate",
            status="Certificate Parse Error",
            finding=f"TLS session succeeded, but leaf certificate parsing failed: {parse_error}",
            evidence=f"ChainVerified={chain_verified}, HostnameVerified={hostname_verified}, ParseError={parse_error}.",
            confidence="Unknown",
            limitations="Malformed or non-X.509 certificate prevented full key and signature extraction.",
        )

    if not scan.get("cert_subject") and not pk_type:
        return FindingSpec(
            category="Certificate",
            status="Partial / Missing Certificate Fields",
            finding="TLS session succeeded, but peer certificate fields could not be parsed.",
            evidence="Leaf certificate metadata unavailable.",
            confidence="Unknown",
            limitations="Check whether the endpoint uses PSK or non-X.509 authentication.",
        )

    issues: list[str] = []
    if chain_verified is False:
        issues.append(f"trust chain validation failed ({chain_err or 'chain error'})")
    if hostname_verified is False:
        issues.append(f"hostname/SAN verification failed ({hostname_err or 'hostname mismatch/skipped'})")
    elif hostname_verified is None and verified is False:
        issues.append(f"verification incomplete ({verify_err or 'verification error'})")
    if parse_error:
        issues.append(f"certificate parsing warning ({parse_error})")
    if days_left is not None and days_left < 0:
        issues.append(f"certificate expired {abs(days_left)} day(s) ago")
    elif days_left is not None and days_left <= 30:
        issues.append(f"certificate expires soon ({days_left} day(s) remaining)")

    classical_auth = (pk_type or "").upper() in {"RSA", "EC", "ECDSA", "DSA", "ED25519", "ED448"}
    algo_desc = f"{pk_type or 'Unknown'}" + (f" {pk_bits}-bit" if pk_bits else "")
    sig_desc = sig_alg or "unknown signature algorithm"

    if issues:
        status = "Certificate Attention Required"
        finding = (
            f"Observed classical certificate ({algo_desc}, sig={sig_desc}) with verification or lifecycle issues: "
            + "; ".join(issues)
            + "."
        )
    elif classical_auth and verified is True:
        status = "Classical Certificate Valid (Not PQC Auth)"
        finding = (
            f"Observed trusted classical certificate ({algo_desc}, sig={sig_desc}, {days_left} days left) "
            "with both trust-chain and hostname/SAN verification passing. "
            "Standard X.509 RSA/ECDSA certificates remain classical and do not provide post-quantum authentication."
        )
    else:
        status = "Certificate Observed (Verification Partial)"
        finding = f"Observed certificate ({algo_desc}, sig={sig_desc}); full verification was not confirmed."

    evidence = (
        f"Subject={scan.get('cert_subject') or 'N/A'}; Issuer={scan.get('cert_issuer') or 'N/A'}; "
        f"PublicKey={algo_desc}; Signature={sig_desc}; DaysToExpiry={days_left}; "
        f"ChainVerified={chain_verified}; HostnameVerified={hostname_verified}; OverallVerified={verified}."
    )
    confidence = "Confirmed" if (pk_type and sig_alg and days_left is not None and not parse_error) else "Partial"

    return FindingSpec(
        category="Certificate",
        status=status,
        finding=finding,
        evidence=evidence,
        confidence=confidence,
        limitations=(
            "Inspects leaf certificate presented for this connection, separates CA chain trust from SAN/hostname "
            "matching, and flags missing IP SANs; intermediate chain policy and OCSP/CRL revocation are not deeply audited."
        ),
    )


def _assess_completeness(scan: dict[str, Any], sub_findings: list[FindingSpec]) -> tuple[FindingSpec, str, str]:
    tls_ok = bool(scan.get("tls_success"))
    probe_status = scan.get("hybrid_probe_status") or "Probe unavailable"

    if not tls_ok:
        spec = FindingSpec(
            category="Overall Assessment Completeness",
            status="Incomplete (TLS Handshake Failed)",
            finding="Baseline TLS observation failed; cryptographic posture could not be confirmed.",
            evidence=scan.get("error_details") or "Live TLS connection failed.",
            confidence="Unknown",
            limitations="Verify hostname, port, firewall rules, and endpoint availability before re-scanning.",
        )
        return spec, "Incomplete", "TLS Scan Failed"

    if probe_status == "Hybrid group confirmed":
        spec = FindingSpec(
            category="Overall Assessment Completeness",
            status="Complete (Live TLS + Hybrid Confirmed)",
            finding=(
                "Live TLS metadata and hybrid key-exchange probe completed. "
                "Hybrid observed for this scan; certificate authentication remains classical."
            ),
            evidence=(
                f"TLS={scan.get('tls_version')}, Cipher={scan.get('cipher_suite')}, "
                f"HybridProbe={probe_status} ({scan.get('hybrid_observed_group') or scan.get('hybrid_target_group')})."
            ),
            confidence="Confirmed",
            limitations=(
                "Point-in-time external observation only. Does not validate internal backends, other ports, "
                "data-at-rest cryptography, or full organizational PQC readiness."
            ),
        )
        return spec, "Complete", "Hybrid observed for this scan"

    if probe_status == "Classical group negotiated":
        spec = FindingSpec(
            category="Overall Assessment Completeness",
            status="Complete (Live TLS + Classical KEX Confirmed)",
            finding=(
                "Live TLS metadata and key-exchange probe completed. Classical key exchange was observed; "
                "no post-quantum hybrid key exchange was confirmed."
            ),
            evidence=(
                f"TLS={scan.get('tls_version')}, Cipher={scan.get('cipher_suite')}, "
                f"HybridProbe={probe_status} ({scan.get('hybrid_observed_group') or 'classical'})."
            ),
            confidence="Confirmed",
            limitations=(
                "Reflects observed behavior for the tested group/cipher preferences at scan time."
            ),
        )
        return spec, "Complete", "Classical TLS observed (Hybrid not confirmed)"

    # Probe unavailable or Inconclusive while TLS succeeded
    spec = FindingSpec(
        category="Overall Assessment Completeness",
        status=f"Partial ({probe_status})",
        finding=(
            "Baseline TLS protocol, cipher, and certificate were observed, but key-exchange PQC hybrid "
            f"support remains unverified ({probe_status})."
        ),
        evidence=(
            f"TLS={scan.get('tls_version')}, Cipher={scan.get('cipher_suite')}, "
            f"HybridProbe={probe_status}: {scan.get('hybrid_probe_reason') or 'N/A'}"
        ),
        confidence="Partial",
        limitations=(
            "Do not treat TLS 1.3 or AES-256 as PQC readiness without confirmed key-exchange telemetry."
        ),
    )
    return spec, "Partial", f"Baseline TLS observed ({probe_status})"


def evaluate_scan_readiness(scan_data: dict[str, Any]) -> ReadinessAssessment:
    """Produce structured, evidence-based findings across all five required categories."""
    tls_finding = _assess_tls_protocol(scan_data)
    cipher_finding = _assess_symmetric_cipher(scan_data)
    kex_finding = _assess_key_exchange(scan_data)
    cert_finding = _assess_certificate(scan_data)
    completeness_finding, completeness_short, summary_label = _assess_completeness(
        scan_data, [tls_finding, cipher_finding, kex_finding, cert_finding]
    )

    return ReadinessAssessment(
        findings=[
            tls_finding,
            cipher_finding,
            kex_finding,
            cert_finding,
            completeness_finding,
        ],
        overall_completeness=completeness_short,
        summary_label=summary_label,
    )
