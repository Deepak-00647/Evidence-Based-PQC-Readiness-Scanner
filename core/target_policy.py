"""SSRF target policy, single-shot DNS resolution/pinning, and scan rate limiting."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass

from core.validation import ValidationError, is_ip_literal, validate_host, validate_port

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


@dataclass(frozen=True)
class TargetPolicy:
    """Explicit network policy for outbound TLS inspection targets."""

    allow_loopback: bool = True
    allow_private: bool = True
    allowed_hosts: tuple[str, ...] = ()

    @classmethod
    def from_config(cls, cfg: dict) -> "TargetPolicy":
        return cls(
            allow_loopback=bool(cfg.get("ALLOW_LOOPBACK_TARGETS", True)),
            allow_private=bool(cfg.get("ALLOW_PRIVATE_TARGETS", True)),
            allowed_hosts=tuple(cfg.get("ALLOWED_HOSTS", ())),
        )


@dataclass(frozen=True)
class ResolvedTarget:
    """Validated target with pinned IP address to prevent DNS rebinding."""

    host: str
    port: int
    resolved_ip: str
    family: int
    sni: str | None


def _is_host_in_allowlist(host: str, resolved_ip: str, allowlist: tuple[str, ...]) -> bool:
    if not allowlist:
        return True
    ip_obj = ipaddress.ip_address(resolved_ip)
    host_lower = host.lower()
    for entry in allowlist:
        rule = entry.strip().lower()
        if not rule:
            continue
        if "/" in rule:
            try:
                if ip_obj in ipaddress.ip_network(rule, strict=False):
                    return True
            except ValueError:
                continue
        elif rule == host_lower or rule == resolved_ip.lower():
            return True
    return False


def _validate_ip_object_rules(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ip_str: str,
    policy: TargetPolicy,
) -> None:
    """Apply loopback, CGNAT, link-local/metadata, unspecified/multicast, reserved, and private rules."""
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
    # so they cannot bypass IPv4 loopback, private, CGNAT, metadata, or reserved restrictions.
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        _validate_ip_object_rules(ip_obj.ipv4_mapped, ip_str, policy)
        return

    # Unconditionally block link-local (169.254.0.0/16 cloud metadata, fe80::/10),
    # unspecified (0.0.0.0, ::), multicast, and Carrier-Grade NAT (100.64.0.0/10) ranges.
    if ip_obj.is_link_local:
        raise ValidationError(
            f"Target IP {ip_str} is in a link-local / metadata range and is blocked by security policy.",
            field="host",
        )
    if ip_obj.is_unspecified or ip_obj.is_multicast:
        raise ValidationError(
            f"Target IP {ip_str} is in an unspecified or multicast range and cannot be scanned.",
            field="host",
        )
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        raise ValidationError(
            f"Target IP {ip_str} is in a Carrier-Grade NAT (100.64.0.0/10) range and cannot be scanned.",
            field="host",
        )

    # Check loopback before is_reserved (Python's IPv6Address('::1').is_reserved is True),
    # and check is_reserved before is_private (240.0.0.0/4 has is_private == True in Python 3.13).
    if ip_obj.is_loopback:
        if not policy.allow_loopback:
            raise ValidationError(
                f"Loopback target {ip_str} is disabled by policy (QUANTUM_AUDIT_ALLOW_LOOPBACK=false).",
                field="host",
            )
        return

    if ip_obj.is_reserved:
        raise ValidationError(
            f"Target IP {ip_str} is in a reserved range and cannot be scanned.",
            field="host",
        )

    if ip_obj.is_private:
        if not policy.allow_private:
            raise ValidationError(
                f"Private network target {ip_str} is disabled by policy (QUANTUM_AUDIT_ALLOW_PRIVATE=false).",
                field="host",
            )
        return


def validate_ip_against_policy(ip_str: str, host: str, policy: TargetPolicy) -> None:
    """Enforce explicit policy for loopback, private, CGNAT, link-local/metadata, and reserved IPs."""
    ip_obj = ipaddress.ip_address(ip_str)

    if policy.allowed_hosts and not _is_host_in_allowlist(host, ip_str, policy.allowed_hosts):
        raise ValidationError(
            f"Target '{host}' ({ip_str}) is not in the configured QUANTUM_AUDIT_ALLOWED_HOSTS allowlist.",
            field="host",
        )

    _validate_ip_object_rules(ip_obj, ip_str, policy)


def resolve_and_validate_target(
    raw_host: str,
    raw_port: int | str,
    *,
    policy: TargetPolicy | None = None,
) -> ResolvedTarget:
    """Resolve DNS once, validate every returned IP against policy, and pin one IP."""
    active_policy = policy or TargetPolicy()
    host = validate_host(raw_host)
    port = validate_port(raw_port)
    sni = None if is_ip_literal(host) else host

    if is_ip_literal(host):
        validate_ip_against_policy(host, host, active_policy)
        ip_obj = ipaddress.ip_address(host)
        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        return ResolvedTarget(
            host=host,
            port=port,
            resolved_ip=str(ip_obj),
            family=family,
            sni=sni,
        )

    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValidationError(f"DNS resolution failed for {host}: {exc}", field="host") from exc

    if not addr_infos:
        raise ValidationError(f"DNS resolution returned no addresses for {host}.", field="host")

    # Validate every returned IP so multi-record responses cannot smuggle a blocked address.
    validated_entries: list[tuple[int, str]] = []
    for fam, _, _, _, sockaddr in addr_infos:
        ip_candidate = sockaddr[0].split("%", 1)[0]
        validate_ip_against_policy(ip_candidate, host, active_policy)
        validated_entries.append((fam, ip_candidate))

    # Prefer IPv4 first when both A and AAAA exist for consistent Windows/local lab compatibility
    chosen_family, chosen_ip = validated_entries[0]
    for fam, ip_c in validated_entries:
        if fam == socket.AF_INET:
            chosen_family, chosen_ip = fam, ip_c
            break

    return ResolvedTarget(
        host=host,
        port=port,
        resolved_ip=chosen_ip,
        family=chosen_family,
        sni=sni,
    )


class ScanRateLimiter:
    """Thread-safe sliding-window scan rate limiter per user/key."""

    def __init__(self, max_scans_per_minute: int = 15) -> None:
        self.max_scans = max_scans_per_minute
        self._lock = threading.Lock()
        self._history: dict[str, deque[float]] = {}

    def check_and_record(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        if self.max_scans <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            bucket = self._history.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_scans:
                retry_after = max(1, int(60.0 - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0
