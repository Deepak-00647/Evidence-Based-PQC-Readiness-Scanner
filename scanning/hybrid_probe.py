"""Optional OpenSSL CLI probe for TLS 1.3 hybrid key-exchange groups (e.g. X25519MLKEM768)."""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from core.target_policy import ResolvedTarget, TargetPolicy, resolve_and_validate_target
from core.validation import ValidationError, is_ip_literal, validate_host, validate_port

logger = logging.getLogger("quantumaudit.hybrid_probe")

OUTCOME_HYBRID_CONFIRMED = "Hybrid group confirmed"
OUTCOME_CLASSICAL_NEGOTIATED = "Classical group negotiated"
OUTCOME_PROBE_UNAVAILABLE = "Probe unavailable"
OUTCOME_INCONCLUSIVE = "Inconclusive"

MAX_SUBPROCESS_OUTPUT_CHARS = 65536
NEGOTIATED_TLS13_GROUP_RE = re.compile(r"Negotiated TLS1\.3 group:\s*([^\r\n]+)", re.IGNORECASE)
SERVER_TEMP_KEY_RE = re.compile(r"(?:Server|Peer) Temp Key:\s*([^\r\n]+)", re.IGNORECASE)
CIPHER_NONE_RE = re.compile(r"(?:Cipher is \(NONE\)|Cipher\s*:\s*0000)", re.IGNORECASE)
HANDSHAKE_COMPLETE_RE = re.compile(
    r"(?:New,\s*TLSv1\.\d|Cipher is (?!\(NONE\))\S+|Protocol\s*:\s*TLSv1\.\d|SSL-Session:)",
    re.IGNORECASE,
)


@dataclass
class OpenSslCapabilities:
    """Detected OpenSSL binary availability, version, and group support."""

    available: bool
    binary_path: str | None
    version: str | None
    supports_target_group: bool
    target_group: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HybridProbeResult:
    """Result of an optional OpenSSL CLI hybrid key-exchange probe."""

    status: str  # One of the four OUTCOME_* constants
    target_group: str
    observed_group: str | None
    openssl_version: str | None
    reason: str
    output_excerpt: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _resolve_executable(openssl_bin: str | None) -> str | None:
    if not openssl_bin:
        return None
    if any(ch in openssl_bin for ch in (";", "|", "&", "$", "`", "\n", "\r")):
        return None
    candidate = Path(openssl_bin)
    if candidate.is_file():
        return str(candidate.resolve())
    found = shutil.which(openssl_bin)
    return str(Path(found).resolve()) if found else None


def inspect_openssl_capabilities(
    openssl_bin: str | None,
    *,
    target_group: str = "X25519MLKEM768",
    timeout: float = 5.0,
) -> OpenSslCapabilities:
    """Detect whether the configured OpenSSL CLI binary exists and lists target_group."""
    exe = _resolve_executable(openssl_bin)
    if not exe:
        return OpenSslCapabilities(
            available=False,
            binary_path=openssl_bin,
            version=None,
            supports_target_group=False,
            target_group=target_group,
            reason=(
                "No OpenSSL CLI binary found. Configure QUANTUM_AUDIT_OPENSSL_BIN to point to "
                "an OpenSSL 3.5+ executable to enable hybrid key-exchange probing."
            ),
        )

    try:
        ver_proc = subprocess.run(
            [exe, "version"],
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return OpenSslCapabilities(
            available=False,
            binary_path=exe,
            version=None,
            supports_target_group=False,
            target_group=target_group,
            reason=f"Failed to execute OpenSSL binary: {exc}",
        )

    if ver_proc.returncode != 0:
        return OpenSslCapabilities(
            available=False,
            binary_path=exe,
            version=None,
            supports_target_group=False,
            target_group=target_group,
            reason=f"OpenSSL 'version' exited with code {ver_proc.returncode}: {(ver_proc.stderr or '')[:300].strip()}",
        )

    version_str = ((ver_proc.stdout or ver_proc.stderr)[:512]).strip().splitlines()[0]

    # Query supported TLS groups (`list -tls-groups` in OpenSSL 3.x, fallback `list -groups`)
    groups_output = ""
    for subcmd in (["list", "-tls-groups"], ["list", "-groups"]):
        try:
            grp_proc = subprocess.run(
                [exe, *subcmd],
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
                encoding="utf-8",
                errors="replace",
            )
            if grp_proc.returncode == 0 and grp_proc.stdout.strip():
                groups_output = grp_proc.stdout[:MAX_SUBPROCESS_OUTPUT_CHARS]
                break
        except (OSError, subprocess.TimeoutExpired):
            continue

    if not groups_output:
        return OpenSslCapabilities(
            available=True,
            binary_path=exe,
            version=version_str,
            supports_target_group=False,
            target_group=target_group,
            reason=f"{version_str} did not return a supported TLS group list.",
        )

    tokens = [tok.strip() for tok in re.split(r"[:\s,]+", groups_output) if tok.strip()]
    supports_group = any(tok.lower() == target_group.lower() for tok in tokens)

    if not supports_group:
        return OpenSslCapabilities(
            available=True,
            binary_path=exe,
            version=version_str,
            supports_target_group=False,
            target_group=target_group,
            reason=(
                f"{version_str} is present, but does not advertise {target_group} "
                "in its supported TLS groups."
            ),
        )

    return OpenSslCapabilities(
        available=True,
        binary_path=exe,
        version=version_str,
        supports_target_group=True,
        target_group=target_group,
        reason=f"{version_str} supports {target_group}.",
    )


def parse_s_client_group_output(
    combined_output: str,
    *,
    target_group: str = "X25519MLKEM768",
    openssl_version: str | None = None,
) -> HybridProbeResult:
    """Classify OpenSSL s_client stdout/stderr into exactly one of the four allowed outcomes.

    Never relies on a temporary-key line alone if the handshake failed or negotiated Cipher (NONE).
    """
    bounded_output = combined_output[:MAX_SUBPROCESS_OUTPUT_CHARS]
    cleaned_output = re.sub(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        "[certificate PEM omitted]",
        bounded_output,
        flags=re.DOTALL,
    )
    excerpt_lines = [line for line in cleaned_output.splitlines() if line.strip()]
    excerpt = "\n".join(excerpt_lines[:45])[:1500]

    handshake_failed = bool(
        CIPHER_NONE_RE.search(bounded_output)
        or re.search(r"ssl/tls alert|handshake failure|no peer certificate available", bounded_output, re.IGNORECASE)
    )
    handshake_completed = bool(HANDSHAKE_COMPLETE_RE.search(bounded_output)) and not handshake_failed

    if handshake_failed:
        err_hint = "TLS handshake did not complete (Cipher is NONE or fatal alert)."
        for line in excerpt_lines:
            lower = line.lower()
            if any(k in lower for k in ("cipher is (none)", "alert", "handshake failure", "error", "errno")):
                err_hint = line.strip()
                break
        return HybridProbeResult(
            status=OUTCOME_INCONCLUSIVE,
            target_group=target_group,
            observed_group=None,
            openssl_version=openssl_version,
            reason=(
                f"Probe handshake failed before completion ({err_hint}). "
                "A failed or incomplete probe does not prove the server lacks hybrid support."
            ),
            output_excerpt=excerpt,
        )

    # 1. Check explicit TLS 1.3 negotiated group line
    m_tls13 = NEGOTIATED_TLS13_GROUP_RE.search(bounded_output)
    if m_tls13:
        group_name = m_tls13.group(1).strip()
        if target_group.lower() in group_name.lower():
            return HybridProbeResult(
                status=OUTCOME_HYBRID_CONFIRMED,
                target_group=target_group,
                observed_group=group_name,
                openssl_version=openssl_version,
                reason=f"OpenSSL handshake confirmed negotiated TLS 1.3 group '{group_name}'.",
                output_excerpt=excerpt,
            )
        return HybridProbeResult(
            status=OUTCOME_CLASSICAL_NEGOTIATED,
            target_group=target_group,
            observed_group=group_name,
            openssl_version=openssl_version,
            reason=(
                f"Offered {target_group} alongside classical fallbacks, and server negotiated "
                f"classical group '{group_name}'."
            ),
            output_excerpt=excerpt,
        )

    # 2. Check Server/Peer Temp Key line ONLY when handshake completion is corroborated
    m_temp = SERVER_TEMP_KEY_RE.search(bounded_output)
    if m_temp:
        temp_key_desc = m_temp.group(1).strip()
        primary_token = temp_key_desc.split(",")[0].strip()
        if target_group.lower() in temp_key_desc.lower():
            if handshake_completed:
                return HybridProbeResult(
                    status=OUTCOME_HYBRID_CONFIRMED,
                    target_group=target_group,
                    observed_group=primary_token,
                    openssl_version=openssl_version,
                    reason=f"OpenSSL completed handshake and Temp Key confirmed '{temp_key_desc}'.",
                    output_excerpt=excerpt,
                )
            return HybridProbeResult(
                status=OUTCOME_INCONCLUSIVE,
                target_group=target_group,
                observed_group=None,
                openssl_version=openssl_version,
                reason=(
                    f"Temporary key string '{temp_key_desc}' appeared without confirmed TLS 1.3 "
                    "handshake completion; treating result as inconclusive."
                ),
                output_excerpt=excerpt,
            )
        if handshake_completed or "Peer Temp Key" in m_temp.group(0) or "Server Temp Key" in m_temp.group(0):
            return HybridProbeResult(
                status=OUTCOME_CLASSICAL_NEGOTIATED,
                target_group=target_group,
                observed_group=temp_key_desc,
                openssl_version=openssl_version,
                reason=f"OpenSSL handshake negotiated classical temporary key '{temp_key_desc}'.",
                output_excerpt=excerpt,
            )

    # 3. No negotiated group observed -> Inconclusive
    err_hint = "Negotiated key-exchange group was not reported in OpenSSL output."
    for line in excerpt_lines:
        lower = line.lower()
        if any(k in lower for k in ("error", "errno", "alert", "handshake failure", "connect:")):
            err_hint = line.strip()
            break

    return HybridProbeResult(
        status=OUTCOME_INCONCLUSIVE,
        target_group=target_group,
        observed_group=None,
        openssl_version=openssl_version,
        reason=(
            f"Probe did not confirm a negotiated group ({err_hint}). "
            "A failed or incomplete probe does not prove the server lacks hybrid support."
        ),
        output_excerpt=excerpt,
    )


def probe_hybrid_group(
    raw_host: str,
    raw_port: int | str,
    *,
    openssl_bin: str | None,
    target_group: str = "X25519MLKEM768",
    timeout: float = 8.0,
    target_policy: TargetPolicy | None = None,
    resolved_target: ResolvedTarget | None = None,
) -> HybridProbeResult:
    """Run an optional, shell-safe OpenSSL CLI probe using pinned IP resolution."""
    host = validate_host(raw_host)
    port = validate_port(raw_port)

    caps = inspect_openssl_capabilities(openssl_bin, target_group=target_group, timeout=min(timeout, 5.0))
    if not caps.available or not caps.supports_target_group or not caps.binary_path:
        return HybridProbeResult(
            status=OUTCOME_PROBE_UNAVAILABLE,
            target_group=target_group,
            observed_group=None,
            openssl_version=caps.version,
            reason=caps.reason,
        )

    if resolved_target is None:
        try:
            resolved_target = resolve_and_validate_target(host, port, policy=target_policy)
        except ValidationError as exc:
            if "DNS resolution" in exc.message:
                return HybridProbeResult(
                    status=OUTCOME_INCONCLUSIVE,
                    target_group=target_group,
                    observed_group=None,
                    openssl_version=caps.version,
                    reason=exc.message,
                )
            raise

    connect_ip = resolved_target.resolved_ip
    connect_target = f"[{connect_ip}]:{port}" if ":" in connect_ip else f"{connect_ip}:{port}"
    groups_arg = f"{target_group}:X25519:prime256v1"
    cmd = [
        caps.binary_path,
        "s_client",
        "-connect",
        connect_target,
        "-groups",
        groups_arg,
    ]
    if not is_ip_literal(host):
        cmd.extend(["-servername", host])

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
    except subprocess.TimeoutExpired:
        logger.info("OpenSSL hybrid probe timed out for %s:%s", host, port)
        return HybridProbeResult(
            status=OUTCOME_INCONCLUSIVE,
            target_group=target_group,
            observed_group=None,
            openssl_version=caps.version,
            reason=f"OpenSSL probe timed out after {timeout:g}s.",
        )
    except OSError as exc:
        return HybridProbeResult(
            status=OUTCOME_INCONCLUSIVE,
            target_group=target_group,
            observed_group=None,
            openssl_version=caps.version,
            reason=f"Failed to invoke OpenSSL subprocess: {exc}",
        )

    stdout_safe = (proc.stdout or "")[:MAX_SUBPROCESS_OUTPUT_CHARS]
    stderr_safe = (proc.stderr or "")[:16384]
    combined = f"{stdout_safe}\n{stderr_safe}"
    return parse_s_client_group_output(
        combined,
        target_group=target_group,
        openssl_version=caps.version,
    )
