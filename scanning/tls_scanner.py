"""Live TLS endpoint scanner using Python stdlib ssl/socket, DNS pinning, and cryptography X.509 parser."""

from __future__ import annotations

import ipaddress
import logging
import platform
import socket
import ssl
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from core.target_policy import ResolvedTarget, TargetPolicy, resolve_and_validate_target
from core.validation import ValidationError, is_ip_literal, validate_host, validate_port

logger = logging.getLogger("quantumaudit.tls_scanner")


@dataclass
class TlsScanObservation:
    """Observed telemetry from a live TLS handshake attempt."""

    tcp_connected: bool = False
    tls_success: bool = False
    resolved_ip: str | None = None
    sni_used: str | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    cipher_bits: int | None = None
    cert_verified: bool | None = None
    cert_chain_verified: bool | None = None
    cert_chain_error: str | None = None
    cert_hostname_verified: bool | None = None
    cert_hostname_error: str | None = None
    cert_verification_error: str | None = None
    cert_parse_error: str | None = None
    cert_subject: str | None = None
    cert_issuer: str | None = None
    cert_not_before: datetime | None = None
    cert_not_after: datetime | None = None
    cert_days_until_expiry: int | None = None
    cert_pubkey_type: str | None = None
    cert_pubkey_bits: int | None = None
    cert_signature_alg: str | None = None
    scanner_version: str = ""
    error_details: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _match_dns_pattern(pattern: str, hostname: str) -> bool:
    """Match a single RFC 6125-style DNS SAN pattern (supports a single left-most wildcard)."""
    pat = pattern.lower().rstrip(".")
    host = hostname.lower().rstrip(".")
    if pat == host:
        return True
    if pat.startswith("*.") and "." in host:
        suffix = pat[1:]
        left, rest = host.split(".", 1)
        return bool(left) and f".{rest}" == suffix
    return False


def _check_san_match(cert: x509.Certificate, target_host: str) -> tuple[bool, str | None]:
    """Verify target hostname or IP literal against X.509 SubjectAlternativeName extensions."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        if is_ip_literal(target_host):
            return (
                False,
                "Certificate lacks a SubjectAlternativeName IPAddress extension; IP hostname verification failed.",
            )
        return (
            False,
            "Certificate lacks a SubjectAlternativeName DNSName extension; modern hostname verification failed.",
        )

    if is_ip_literal(target_host):
        target_ip = ipaddress.ip_address(target_host)
        ip_sans = san.get_values_for_type(x509.IPAddress)
        if not ip_sans:
            return (
                False,
                "Certificate has no IPAddress SubjectAlternativeName entry for IP endpoint verification.",
            )
        if target_ip in ip_sans:
            return True, None
        return (
            False,
            f"Target IP {target_ip} does not match certificate IP SAN(s): {', '.join(str(ip) for ip in ip_sans)}.",
        )

    dns_sans = san.get_values_for_type(x509.DNSName)
    if not dns_sans:
        return False, "Certificate has no DNSName SubjectAlternativeName entries."
    if any(_match_dns_pattern(pattern, target_host) for pattern in dns_sans):
        return True, None
    return (
        False,
        f"Hostname '{target_host}' does not match certificate DNS SAN(s): {', '.join(dns_sans[:5])}.",
    )


def _extract_cert_metadata(der_bytes: bytes) -> tuple[x509.Certificate, dict[str, Any]]:
    """Parse X.509 DER certificate fields without fabricating missing attributes."""
    cert = x509.load_der_x509_certificate(der_bytes)
    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_left = (not_after - now).days

    pub_key = cert.public_key()
    pk_type = type(pub_key).__name__
    pk_bits: int | None = None

    if isinstance(pub_key, rsa.RSAPublicKey):
        pk_type = "RSA"
        pk_bits = pub_key.key_size
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        pk_type = f"ECDSA ({pub_key.curve.name})"
        pk_bits = pub_key.curve.key_size
    elif isinstance(pub_key, ed25519.Ed25519PublicKey):
        pk_type = "Ed25519"
        pk_bits = 256
    elif isinstance(pub_key, ed448.Ed448PublicKey):
        pk_type = "Ed448"
        pk_bits = 448
    elif isinstance(pub_key, dsa.DSAPublicKey):
        pk_type = "DSA"
        pk_bits = pub_key.key_size

    oid_name = getattr(cert.signature_algorithm_oid, "_name", None)
    if not oid_name or oid_name == "Unknown OID":
        sig_alg = cert.signature_algorithm_oid.dotted_string
    else:
        sig_alg = oid_name

    meta = {
        "cert_subject": cert.subject.rfc4514_string() or "(empty subject)",
        "cert_issuer": cert.issuer.rfc4514_string() or "(empty issuer)",
        "cert_not_before": not_before,
        "cert_not_after": not_after,
        "cert_days_until_expiry": days_left,
        "cert_pubkey_type": pk_type,
        "cert_pubkey_bits": pk_bits,
        "cert_signature_alg": sig_alg,
    }
    return cert, meta


def _open_tls_socket(
    connect_ip: str,
    port: int,
    *,
    sni: str | None,
    timeout: float,
    verify_chain: bool,
    check_hostname: bool,
) -> tuple[str | None, tuple[str, str, int] | None, bytes | None]:
    """Connect directly to pinned connect_ip while sending SNI and checking hostname when enabled."""
    ctx = ssl.create_default_context()
    if not verify_chain:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = bool(check_hostname and sni is not None)

    with socket.create_connection((connect_ip, port), timeout=timeout) as raw_sock:
        raw_sock.settimeout(timeout)
        with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
            version = tls_sock.version()
            cipher = tls_sock.cipher()
            der_cert = tls_sock.getpeercert(binary_form=True)
            return version, cipher, der_cert


def scan_tls_endpoint(
    raw_host: str,
    raw_port: int | str,
    *,
    timeout: float = 6.0,
    app_version: str = "1.1.1-phase1",
    target_policy: TargetPolicy | None = None,
    resolved_target: ResolvedTarget | None = None,
) -> TlsScanObservation:
    """Connect to a policy-validated TLS endpoint and record separated chain, hostname, and TLS telemetry."""
    host = validate_host(raw_host)
    port = validate_port(raw_port)
    ip_mode = is_ip_literal(host)
    sni = None if ip_mode else host

    scanner_version = (
        f"QuantumAudit/{app_version} (Python {platform.python_version()}; {ssl.OPENSSL_VERSION})"
    )
    obs = TlsScanObservation(sni_used=sni, scanner_version=scanner_version)

    # 0. Single-shot DNS resolution & SSRF policy validation
    if resolved_target is None:
        try:
            resolved_target = resolve_and_validate_target(host, port, policy=target_policy)
        except ValidationError as exc:
            # DNS resolution failures are recorded as scan failures; policy violations abort upstream.
            if "DNS resolution" in exc.message:
                obs.error_details = exc.message
                logger.info("TLS scan DNS failure for %s:%s", host, port)
                return obs
            raise

    connect_ip = resolved_target.resolved_ip
    obs.resolved_ip = connect_ip

    # 1. Explicit TCP reachability check against pinned IP
    try:
        with socket.create_connection((connect_ip, port), timeout=timeout):
            obs.tcp_connected = True
    except TimeoutError:
        obs.error_details = (
            f"TCP connection timed out after {timeout:g}s connecting to {host} ({connect_ip}):{port}."
        )
        logger.info("TLS scan timeout for %s:%s", host, port)
        return obs
    except OSError as exc:
        obs.error_details = f"TCP connection failed to {host} ({connect_ip}):{port}: {exc}"
        logger.info("TLS scan TCP failure for %s:%s: %s", host, port, exc)
        return obs

    version = None
    cipher = None
    der_cert = None

    # 2. Separate trust-chain + expiry verification (check_hostname=False first)
    try:
        version, cipher, der_cert = _open_tls_socket(
            connect_ip,
            port,
            sni=sni,
            timeout=timeout,
            verify_chain=True,
            check_hostname=False,
        )
        obs.tls_success = True
        obs.cert_chain_verified = True
    except ssl.SSLCertVerificationError as exc:
        obs.cert_chain_verified = False
        obs.cert_chain_error = str(exc)
        logger.info("Certificate chain validation failed for %s:%s; running unverified inspection", host, port)
        try:
            version, cipher, der_cert = _open_tls_socket(
                connect_ip,
                port,
                sni=sni,
                timeout=timeout,
                verify_chain=False,
                check_hostname=False,
            )
            obs.tls_success = True
        except (ssl.SSLError, TimeoutError, OSError) as inner_exc:
            obs.error_details = (
                f"Certificate chain validation failed ({exc}); fallback inspection failed ({inner_exc})."
            )
            return obs
    except ssl.SSLError as exc:
        obs.error_details = f"TLS handshake error: {exc}"
        return obs
    except TimeoutError:
        obs.error_details = f"TLS handshake timed out after {timeout:g}s."
        return obs
    except OSError as exc:
        obs.error_details = f"Socket error during TLS handshake: {exc}"
        return obs

    obs.tls_version = version
    if cipher:
        obs.cipher_suite = cipher[0]
        obs.cipher_bits = cipher[2]

    # 3. Parse X.509 certificate metadata and record parse errors explicitly
    parsed_cert: x509.Certificate | None = None
    if der_cert:
        try:
            parsed_cert, cert_meta = _extract_cert_metadata(der_cert)
            for k, v in cert_meta.items():
                setattr(obs, k, v)
        except Exception as exc:
            obs.cert_parse_error = f"Certificate DER parsing error: {exc}"
            obs.error_details = (
                f"{obs.error_details}; {obs.cert_parse_error}"
                if obs.error_details
                else obs.cert_parse_error
            )
    else:
        obs.cert_parse_error = "No peer leaf certificate was presented during the TLS handshake."

    # 4. Separate hostname / IP SAN verification (never claim verified when skipped)
    if parsed_cert is None:
        obs.cert_hostname_verified = False
        obs.cert_hostname_error = obs.cert_parse_error or "Peer certificate unavailable for hostname check."
    elif not ip_mode and obs.cert_chain_verified:
        try:
            _open_tls_socket(
                connect_ip,
                port,
                sni=sni,
                timeout=timeout,
                verify_chain=True,
                check_hostname=True,
            )
            obs.cert_hostname_verified = True
        except ssl.SSLCertVerificationError as exc:
            obs.cert_hostname_verified = False
            obs.cert_hostname_error = str(exc)
        except (ssl.SSLError, TimeoutError, OSError) as exc:
            obs.cert_hostname_verified = False
            obs.cert_hostname_error = f"Hostname verification check failed to complete: {exc}"
    else:
        matched, san_err = _check_san_match(parsed_cert, host)
        obs.cert_hostname_verified = matched
        obs.cert_hostname_error = san_err

    obs.cert_verified = bool(
        obs.cert_chain_verified is True
        and obs.cert_hostname_verified is True
        and obs.cert_parse_error is None
    )

    err_parts = [p for p in (obs.cert_chain_error, obs.cert_hostname_error, obs.cert_parse_error) if p]
    obs.cert_verification_error = "; ".join(err_parts) if err_parts else None

    return obs
