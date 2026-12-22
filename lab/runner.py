"""Controlled OpenSSL CLI handshake experiment runner with timing and auth separation."""

from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from core.target_policy import ResolvedTarget
from lab.profiles import LabProfile
from scanning.hybrid_probe import (
    MAX_SUBPROCESS_OUTPUT_CHARS,
    OUTCOME_CLASSICAL_NEGOTIATED,
    OUTCOME_HYBRID_CONFIRMED,
    OUTCOME_INCONCLUSIVE,
    OUTCOME_PROBE_UNAVAILABLE,
    _resolve_executable,
    inspect_openssl_capabilities,
    parse_s_client_group_output,
)
from scanning.tls_scanner import _extract_cert_metadata

OUTCOME_CLASSICAL_FALLBACK = "Classical fallback"
OUTCOME_HANDSHAKE_FAILED = "Handshake failed"

TLS_VER_RE = re.compile(r"(?:New,\s*(TLSv1\.\d)|Protocol\s*:\s*(TLSv1\.\d))", re.IGNORECASE)
CIPHER_SUITE_RE = re.compile(r"(?:Cipher is\s+|Cipher\s*:\s*)([^\s,\r\n]+)", re.IGNORECASE)
PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)


@dataclass(frozen=True)
class LabEnvironmentCapabilities:
    """Detected OpenSSL CLI version and set of supported TLS groups."""

    available: bool
    binary_path: str | None
    openssl_version: str | None
    supported_groups: frozenset[str]
    reason: str


@dataclass(frozen=True)
class TrialExecutionResult:
    """Structured outcome of a single controlled handshake trial."""

    profile_key: str
    profile_label: str
    profile_category: str
    trial_index: int
    offered_groups: str
    tls_flag: str
    outcome_status: str
    tls_version: str | None
    cipher_suite: str | None
    observed_kex_group: str | None
    kex_source: str
    cert_pubkey_type: str | None
    cert_pubkey_bits: int | None
    cert_signature_alg: str | None
    cert_auth_classification: str
    duration_ms: float | None
    evidence_confidence: str
    failure_reason: str | None
    raw_excerpt: str | None


def inspect_lab_environment(openssl_bin: str | None, *, timeout: float = 5.0) -> LabEnvironmentCapabilities:
    """Inspect installed OpenSSL CLI binary and enumerate actually supported TLS groups."""
    caps = inspect_openssl_capabilities(openssl_bin, target_group="X25519MLKEM768", timeout=timeout)
    if not caps.available or not caps.binary_path:
        return LabEnvironmentCapabilities(
            available=False,
            binary_path=caps.binary_path,
            openssl_version=caps.version,
            supported_groups=frozenset(),
            reason=caps.reason,
        )

    groups: set[str] = set()
    for subcmd in (["list", "-tls-groups"], ["list", "-groups"]):
        try:
            proc = subprocess.run(
                [caps.binary_path, *subcmd],
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode == 0 and proc.stdout.strip():
                for tok in re.split(r"[:\s,]+", proc.stdout[:MAX_SUBPROCESS_OUTPUT_CHARS]):
                    cleaned = tok.strip()
                    if cleaned and not cleaned.startswith("-"):
                        groups.add(cleaned)
                break
        except (OSError, subprocess.TimeoutExpired):
            continue

    return LabEnvironmentCapabilities(
        available=True,
        binary_path=caps.binary_path,
        openssl_version=caps.version,
        supported_groups=frozenset(groups),
        reason=caps.reason,
    )


def _extract_tls_and_cipher(output: str) -> tuple[str | None, str | None]:
    tls_ver: str | None = None
    m_ver = TLS_VER_RE.search(output)
    if m_ver:
        tls_ver = (m_ver.group(1) or m_ver.group(2) or "").strip() or None

    cipher: str | None = None
    for m_ciph in CIPHER_SUITE_RE.finditer(output):
        cand = m_ciph.group(1).strip()
        if cand and cand.upper() not in {"(NONE)", "0000", "NONE"}:
            cipher = cand
            break
    return tls_ver, cipher


def _extract_leaf_cert_auth(output: str) -> tuple[str | None, int | None, str | None, str]:
    """Parse leaf X.509 certificate and classify authentication strictly as Classical PKI."""
    m_pem = PEM_CERT_RE.search(output)
    if not m_pem:
        return None, None, None, "Unknown / Not observed"

    try:
        cert = x509.load_pem_x509_certificate(m_pem.group(0).encode("ascii"))
        _, meta = _extract_cert_metadata(cert.public_bytes(serialization.Encoding.DER))
        pk_type = meta.get("cert_pubkey_type")
        pk_bits = meta.get("cert_pubkey_bits")
        sig_alg = meta.get("cert_signature_alg")
        if pk_type:
            auth_cls = f"Classical PKI Authentication ({pk_type})"
        else:
            auth_cls = "Unknown / Not observed"
        return pk_type, pk_bits, sig_alg, auth_cls
    except Exception:
        return None, None, None, "Unknown / Parse error"


def classify_trial_output(
    combined_output: str,
    *,
    profile: LabProfile,
    trial_index: int,
    openssl_version: str | None,
    duration_ms: float | None,
    returncode: int | None = None,
) -> TrialExecutionResult:
    """Classify s_client output conservatively into confirmed hybrid, classical, fallback, failed, or inconclusive."""
    bounded = combined_output[:MAX_SUBPROCESS_OUTPUT_CHARS]
    tls_ver, cipher = _extract_tls_and_cipher(bounded)
    pk_type, pk_bits, sig_alg, auth_cls = _extract_leaf_cert_auth(bounded)

    target_group = profile.required_group or profile.offered_groups.split(":")[0]
    probe = parse_s_client_group_output(
        bounded,
        target_group=target_group,
        openssl_version=openssl_version,
    )

    if profile.category == "Hybrid":
        if probe.status == OUTCOME_HYBRID_CONFIRMED:
            outcome = OUTCOME_HYBRID_CONFIRMED
            confidence = "Confirmed"
            kex_src = "OpenSSL CLI probe"
            fail_reason = None
        elif probe.status == OUTCOME_CLASSICAL_NEGOTIATED:
            outcome = OUTCOME_CLASSICAL_FALLBACK
            confidence = "Confirmed"
            kex_src = "OpenSSL CLI probe"
            fail_reason = probe.reason
        else:
            if returncode not in (None, 0) or re.search(
                r"Cipher is \(NONE\)|handshake failure|ssl/tls alert|no protocols available|wrong version number|connect:",
                bounded,
                re.IGNORECASE,
            ):
                outcome = OUTCOME_HANDSHAKE_FAILED
            else:
                outcome = OUTCOME_INCONCLUSIVE
            confidence = "Unknown"
            kex_src = "Unavailable / Not observable"
            fail_reason = probe.reason
    else:
        # Classical profile
        if probe.status in {OUTCOME_CLASSICAL_NEGOTIATED, OUTCOME_HYBRID_CONFIRMED} and tls_ver and cipher:
            outcome = OUTCOME_CLASSICAL_NEGOTIATED
            confidence = "Confirmed"
            kex_src = "OpenSSL CLI probe"
            fail_reason = None
        elif probe.status == OUTCOME_CLASSICAL_NEGOTIATED:
            outcome = OUTCOME_CLASSICAL_NEGOTIATED
            confidence = "Confirmed" if cipher else "Partial"
            kex_src = "OpenSSL CLI probe"
            fail_reason = None
        else:
            outcome = (
                OUTCOME_HANDSHAKE_FAILED
                if (
                    returncode not in (None, 0)
                    or re.search(
                        r"Cipher is \(NONE\)|handshake failure|ssl/tls alert|connect:",
                        bounded,
                        re.IGNORECASE,
                    )
                )
                else OUTCOME_INCONCLUSIVE
            )
            confidence = "Unknown"
            kex_src = "Unavailable / Not observable"
            fail_reason = probe.reason

    return TrialExecutionResult(
        profile_key=profile.key,
        profile_label=profile.label,
        profile_category=profile.category,
        trial_index=trial_index,
        offered_groups=profile.offered_groups,
        tls_flag=profile.tls_flag,
        outcome_status=outcome,
        tls_version=tls_ver,
        cipher_suite=cipher,
        observed_kex_group=probe.observed_group,
        kex_source=kex_src,
        cert_pubkey_type=pk_type,
        cert_pubkey_bits=pk_bits,
        cert_signature_alg=sig_alg,
        cert_auth_classification=auth_cls,
        duration_ms=round(duration_ms, 2) if duration_ms is not None else None,
        evidence_confidence=confidence,
        failure_reason=fail_reason,
        raw_excerpt=probe.output_excerpt,
    )


def execute_lab_trial(
    resolved_target: ResolvedTarget,
    *,
    profile: LabProfile,
    trial_index: int,
    env_caps: LabEnvironmentCapabilities,
    timeout: float = 8.0,
) -> TrialExecutionResult:
    """Execute one controlled OpenSSL s_client trial against a DNS-pinned target."""
    exe = _resolve_executable(env_caps.binary_path)
    if not env_caps.available or not exe:
        return TrialExecutionResult(
            profile_key=profile.key,
            profile_label=profile.label,
            profile_category=profile.category,
            trial_index=trial_index,
            offered_groups=profile.offered_groups,
            tls_flag=profile.tls_flag,
            outcome_status=OUTCOME_PROBE_UNAVAILABLE,
            tls_version=None,
            cipher_suite=None,
            observed_kex_group=None,
            kex_source="Unavailable / Not observable",
            cert_pubkey_type=None,
            cert_pubkey_bits=None,
            cert_signature_alg=None,
            cert_auth_classification="Unknown / Not observed",
            duration_ms=None,
            evidence_confidence="Unknown",
            failure_reason=env_caps.reason,
            raw_excerpt=None,
        )

    if profile.required_group:
        supported_lower = {g.lower() for g in env_caps.supported_groups}
        if profile.required_group.lower() not in supported_lower:
            return TrialExecutionResult(
                profile_key=profile.key,
                profile_label=profile.label,
                profile_category=profile.category,
                trial_index=trial_index,
                offered_groups=profile.offered_groups,
                tls_flag=profile.tls_flag,
                outcome_status=OUTCOME_PROBE_UNAVAILABLE,
                tls_version=None,
                cipher_suite=None,
                observed_kex_group=None,
                kex_source="Unavailable / Not observable",
                cert_pubkey_type=None,
                cert_pubkey_bits=None,
                cert_signature_alg=None,
                cert_auth_classification="Unknown / Not observed",
                duration_ms=None,
                evidence_confidence="Unknown",
                failure_reason=(
                    f"{env_caps.openssl_version or 'Installed OpenSSL'} does not support requested group "
                    f"'{profile.required_group}'."
                ),
                raw_excerpt=None,
            )

    connect_target = (
        f"[{resolved_target.resolved_ip}]:{resolved_target.port}"
        if ":" in resolved_target.resolved_ip
        else f"{resolved_target.resolved_ip}:{resolved_target.port}"
    )
    cmd = [
        exe,
        "s_client",
        "-connect",
        connect_target,
        profile.tls_flag,
        "-groups",
        profile.offered_groups,
        "-showcerts",
    ]
    if resolved_target.sni:
        cmd.extend(["-servername", resolved_target.sni])

    t_start = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            input="Q\n",
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            encoding="utf-8",
            errors="replace",
        )
        duration_ms = (time.perf_counter() - t_start) * 1000.0
    except subprocess.TimeoutExpired:
        duration_ms = (time.perf_counter() - t_start) * 1000.0
        return TrialExecutionResult(
            profile_key=profile.key,
            profile_label=profile.label,
            profile_category=profile.category,
            trial_index=trial_index,
            offered_groups=profile.offered_groups,
            tls_flag=profile.tls_flag,
            outcome_status=OUTCOME_HANDSHAKE_FAILED,
            tls_version=None,
            cipher_suite=None,
            observed_kex_group=None,
            kex_source="Unavailable / Not observable",
            cert_pubkey_type=None,
            cert_pubkey_bits=None,
            cert_signature_alg=None,
            cert_auth_classification="Unknown / Not observed",
            duration_ms=round(duration_ms, 2),
            evidence_confidence="Unknown",
            failure_reason=f"OpenSSL trial timed out after {timeout:.1f}s.",
            raw_excerpt=None,
        )
    except OSError as exc:
        return TrialExecutionResult(
            profile_key=profile.key,
            profile_label=profile.label,
            profile_category=profile.category,
            trial_index=trial_index,
            offered_groups=profile.offered_groups,
            tls_flag=profile.tls_flag,
            outcome_status=OUTCOME_PROBE_UNAVAILABLE,
            tls_version=None,
            cipher_suite=None,
            observed_kex_group=None,
            kex_source="Unavailable / Not observable",
            cert_pubkey_type=None,
            cert_pubkey_bits=None,
            cert_signature_alg=None,
            cert_auth_classification="Unknown / Not observed",
            duration_ms=None,
            evidence_confidence="Unknown",
            failure_reason=f"Failed to execute OpenSSL CLI: {exc}",
            raw_excerpt=None,
        )

    combined = ((proc.stdout or "") + "\n" + (proc.stderr or ""))[:MAX_SUBPROCESS_OUTPUT_CHARS]
    return classify_trial_output(
        combined,
        profile=profile,
        trial_index=trial_index,
        openssl_version=env_caps.openssl_version,
        duration_ms=duration_ms,
        returncode=proc.returncode,
    )
