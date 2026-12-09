"""Input validation helpers for hosts, ports, numeric HNDL inputs, and uploads."""

from __future__ import annotations

import ipaddress
import math
import re
from pathlib import Path

HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

ALLOWED_ENVIRONMENTS = ("lab", "staging", "production", "other")
ALLOWED_SENSITIVITIES = ("low", "moderate", "high", "critical")
ALLOWED_PRIORITIES = ("low", "medium", "high", "critical")
ALLOWED_ACTION_STATUSES = ("Open", "Planned", "In Progress", "Verified")
ALLOWED_PCAP_EXTENSIONS = {".pcap", ".pcapng"}


class ValidationError(ValueError):
    """Raised when user-supplied input fails validation."""

    def __init__(self, message: str, field: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.field = field


def validate_required_text(value: str | None, field_name: str, max_len: int = 120) -> str:
    """Ensure a text field is present, stripped, and within max_len."""
    cleaned = (value or "").strip()
    if not cleaned:
        raise ValidationError(f"{field_name} is required.", field=field_name)
    if len(cleaned) > max_len:
        raise ValidationError(
            f"{field_name} must be at most {max_len} characters.",
            field=field_name,
        )
    return cleaned


def validate_optional_text(value: str | None, field_name: str, max_len: int = 2000) -> str:
    """Validate an optional text field."""
    cleaned = (value or "").strip()
    if len(cleaned) > max_len:
        raise ValidationError(
            f"{field_name} must be at most {max_len} characters.",
            field=field_name,
        )
    return cleaned


def validate_host(raw_host: str | None) -> str:
    """Validate a hostname or IPv4/IPv6 address without schemes, paths, or shell characters."""
    host = (raw_host or "").strip()
    if not host:
        raise ValidationError("Hostname or IP address is required.", field="host")
    if len(host) > 253:
        raise ValidationError("Hostname or IP address exceeds 253 characters.", field="host")

    if "://" in host or any(ch in host for ch in ("/", "\\", "?", "#", "@", " ", "\t", "\r", "\n")):
        raise ValidationError(
            "Enter only a hostname or IP address (no URL scheme, path, port, or spaces).",
            field="host",
        )

    # Strip IPv6 brackets if entered as [::1] and validate IP literal first
    candidate = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    try:
        ip_obj = ipaddress.ip_address(candidate)
        return str(ip_obj)
    except ValueError:
        pass

    # Reject shell/control characters defensively even though subprocess uses arg lists
    if any(ord(ch) < 32 or ch in ";|&$`<>\"'!*(){}[]" for ch in host):
        raise ValidationError("Hostname contains unsupported characters.", field="host")

    # If not an IP, reject colons (e.g. accidental host:port)
    if ":" in host:
        raise ValidationError(
            "Enter the port in the Port field rather than inside Hostname.",
            field="host",
        )

    stripped = host.rstrip(".")
    if not stripped:
        raise ValidationError("Hostname is invalid.", field="host")

    labels = stripped.split(".")
    for label in labels:
        if not HOSTNAME_LABEL_RE.match(label):
            raise ValidationError(
                "Hostname must contain valid DNS labels (letters, digits, hyphens).",
                field="host",
            )
    return stripped.lower()


def validate_port(raw_port: str | int | None) -> int:
    """Validate a TCP port number between 1 and 65535."""
    if raw_port is None or str(raw_port).strip() == "":
        raise ValidationError("Port is required.", field="port")
    try:
        port = int(str(raw_port).strip())
    except ValueError as exc:
        raise ValidationError("Port must be a whole number between 1 and 65535.", field="port") from exc

    if port < 1 or port > 65535:
        raise ValidationError("Port must be between 1 and 65535.", field="port")
    return port


def validate_years(
    raw_value: str | float | int | None,
    field_name: str,
    *,
    min_val: float = 0.0,
    max_val: float = 100.0,
) -> float:
    """Validate a finite numeric year parameter for HNDL calculations."""
    if raw_value is None or str(raw_value).strip() == "":
        raise ValidationError(f"{field_name} is required.", field=field_name)
    try:
        val = float(str(raw_value).strip())
    except ValueError as exc:
        raise ValidationError(f"{field_name} must be a valid number.", field=field_name) from exc

    if not math.isfinite(val):
        raise ValidationError(f"{field_name} must be a finite number.", field=field_name)
    if val < min_val or val > max_val:
        raise ValidationError(
            f"{field_name} must be between {min_val:g} and {max_val:g} years.",
            field=field_name,
        )
    return round(val, 2)


def validate_enum(value: str | None, allowed: tuple[str, ...], field_name: str) -> str:
    """Validate an enumerated string value."""
    cleaned = (value or "").strip()
    if cleaned not in allowed:
        opts = ", ".join(allowed)
        raise ValidationError(f"{field_name} must be one of: {opts}.", field=field_name)
    return cleaned


def validate_pcap_filename(filename: str | None) -> str:
    """Validate an uploaded capture filename extension."""
    cleaned = Path((filename or "").strip()).name
    if not cleaned:
        raise ValidationError("Please select a .pcap or .pcapng file to upload.", field="pcap_file")
    ext = Path(cleaned).suffix.lower()
    if ext not in ALLOWED_PCAP_EXTENSIONS:
        raise ValidationError(
            "Unsupported file type. Only .pcap and .pcapng files are accepted.",
            field="pcap_file",
        )
    return cleaned


def is_ip_literal(host: str) -> bool:
    """Return True if host parses as an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
