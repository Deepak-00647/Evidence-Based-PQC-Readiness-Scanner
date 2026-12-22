"""Whitelisted, immutable TLS and Hybrid PQC experiment profiles for Phase 5 Lab."""

from __future__ import annotations

from dataclasses import dataclass

from core.validation import ValidationError

MAX_PROFILES_PER_EXPERIMENT = 6
MAX_TRIALS_PER_PROFILE = 10


@dataclass(frozen=True)
class LabProfile:
    """Whitelisted OpenSSL s_client handshake experiment profile."""

    key: str
    label: str
    category: str  # Classical | Hybrid
    tls_flag: str  # -tls1_3 | -tls1_2
    offered_groups: str
    required_group: str | None
    description: str


LAB_PROFILES: tuple[LabProfile, ...] = (
    LabProfile(
        key="classical_x25519",
        label="Classical TLS 1.3 (X25519)",
        category="Classical",
        tls_flag="-tls1_3",
        offered_groups="X25519",
        required_group=None,
        description="Baseline classical ECDHE X25519 handshake over TLS 1.3.",
    ),
    LabProfile(
        key="classical_p256",
        label="Classical TLS 1.3 (P-256 / secp256r1)",
        category="Classical",
        tls_flag="-tls1_3",
        offered_groups="prime256v1",
        required_group=None,
        description="Baseline NIST P-256 classical ECDHE handshake over TLS 1.3.",
    ),
    LabProfile(
        key="hybrid_x25519mlkem768_strict",
        label="Hybrid PQC TLS 1.3 Strict (X25519MLKEM768 only)",
        category="Hybrid",
        tls_flag="-tls1_3",
        offered_groups="X25519MLKEM768",
        required_group="X25519MLKEM768",
        description="Strict hybrid ML-KEM-768 + X25519 offer with no classical fallback.",
    ),
    LabProfile(
        key="hybrid_x25519mlkem768_fallback",
        label="Hybrid PQC TLS 1.3 + Fallback (X25519MLKEM768:X25519:P-256)",
        category="Hybrid",
        tls_flag="-tls1_3",
        offered_groups="X25519MLKEM768:X25519:prime256v1",
        required_group="X25519MLKEM768",
        description="Offers X25519MLKEM768 first while permitting classical fallback to detect server downgrade/fallback.",
    ),
    LabProfile(
        key="hybrid_secp256r1mlkem768",
        label="Hybrid PQC TLS 1.3 (SecP256r1MLKEM768:P-256)",
        category="Hybrid",
        tls_flag="-tls1_3",
        offered_groups="SecP256r1MLKEM768:prime256v1",
        required_group="SecP256r1MLKEM768",
        description="Tests NIST P-256 + ML-KEM-768 hybrid key exchange with P-256 fallback.",
    ),
    LabProfile(
        key="tls12_classical",
        label="Legacy Baseline TLS 1.2 (ECDHE Classical)",
        category="Classical",
        tls_flag="-tls1_2",
        offered_groups="X25519:prime256v1",
        required_group=None,
        description="Legacy TLS 1.2 baseline comparison (ML-KEM hybrid groups require TLS 1.3).",
    ),
)

PROFILE_BY_KEY: dict[str, LabProfile] = {p.key: p for p in LAB_PROFILES}


def validate_selected_profiles(raw_keys: list[str] | tuple[str, ...]) -> list[LabProfile]:
    """Validate and deduplicate whitelisted profile keys (1..MAX_PROFILES_PER_EXPERIMENT)."""
    seen: set[str] = set()
    selected: list[LabProfile] = []
    for raw in raw_keys:
        key = (raw or "").strip()
        if not key or key in seen:
            continue
        if key not in PROFILE_BY_KEY:
            raise ValidationError(f"Unsupported lab profile '{key}'.", field="profiles")
        seen.add(key)
        selected.append(PROFILE_BY_KEY[key])

    if not selected:
        raise ValidationError("Select at least one experiment profile.", field="profiles")
    if len(selected) > MAX_PROFILES_PER_EXPERIMENT:
        raise ValidationError(
            f"At most {MAX_PROFILES_PER_EXPERIMENT} profiles may be run per experiment.",
            field="profiles",
        )
    return selected


def validate_trials_per_profile(raw_trials: str | int | None) -> int:
    """Validate integer trial count in 1..MAX_TRIALS_PER_PROFILE."""
    try:
        val = int(str(raw_trials if raw_trials is not None else "1").strip())
    except (TypeError, ValueError) as exc:
        raise ValidationError("Trials per profile must be a whole number.", field="trials_per_profile") from exc
    if val < 1 or val > MAX_TRIALS_PER_PROFILE:
        raise ValidationError(
            f"Trials per profile must be between 1 and {MAX_TRIALS_PER_PROFILE}.",
            field="trials_per_profile",
        )
    return val
