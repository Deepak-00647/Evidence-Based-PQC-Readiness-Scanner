"""Phase 5 Lab service: orchestration, RBAC/target validation, persistence, and notes."""

from __future__ import annotations

import ssl
from typing import Any

from sqlalchemy.orm import Session

from core.security import can_access_asset
from core.target_policy import ScanRateLimiter, TargetPolicy, resolve_and_validate_target
from core.validation import ValidationError, validate_optional_text, validate_required_text
from lab.profiles import validate_selected_profiles, validate_trials_per_profile
from lab.runner import (
    OUTCOME_HANDSHAKE_FAILED,
    execute_lab_trial,
    inspect_lab_environment,
)
from scanning.hybrid_probe import OUTCOME_PROBE_UNAVAILABLE
from storage.database import commit_with_rollback
from storage.models import Asset, LabExperiment, LabTrial, User


def can_access_experiment(user: User | None, exp: LabExperiment) -> bool:
    """Enforce RBAC + asset/creator isolation for Phase 5 Lab experiments."""
    if user is None:
        return True
    if user.role == "admin":
        return True
    if exp.asset is not None:
        return can_access_asset(user, exp.asset)
    if user.role == "viewer":
        return True
    return exp.created_by_user_id == user.id


def run_lab_experiment(
    db: Session,
    *,
    title_raw: str | None,
    asset_id: int | None,
    host_raw: str | None,
    port_raw: str | int | None,
    profile_keys: list[str] | tuple[str, ...],
    trials_raw: str | int | None,
    research_notes_raw: str | None,
    user: User | None,
    target_policy: TargetPolicy,
    rate_limiter: ScanRateLimiter | None,
    openssl_bin: str | None,
    openssl_timeout: float = 8.0,
) -> LabExperiment:
    """Validate target & profiles, execute controlled trials, and persist immutable LabExperiment/LabTrial rows."""
    title = validate_required_text(title_raw, "Experiment Title", max_len=160)
    profiles = validate_selected_profiles(profile_keys)
    trials_per_profile = validate_trials_per_profile(trials_raw)
    notes = validate_optional_text(research_notes_raw, "Research Observations", max_len=4000)

    asset: Asset | None = None
    if asset_id is not None:
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if not asset:
            raise ValidationError("Selected asset does not exist.", field="asset_id")
        if not can_access_asset(user, asset):
            raise ValidationError("Access denied for selected asset.", field="asset_id")
        target_host = asset.host
        target_port = asset.port
        env_mode = "authorized_endpoint"
    else:
        target_host = host_raw
        target_port = port_raw
        env_mode = "local_lab"

    resolved = resolve_and_validate_target(target_host, target_port, policy=target_policy)

    if rate_limiter is not None:
        rl_key = f"user:{user.id}" if user else "global"
        allowed, retry_after = rate_limiter.check_and_record(rl_key)
        if not allowed:
            raise ValidationError(
                f"Rate limit reached for controlled scans/experiments. Retry in {retry_after}s.",
                field="rate_limit",
            )

    env_caps = inspect_lab_environment(openssl_bin, timeout=min(5.0, openssl_timeout))

    trial_results = []
    for profile in profiles:
        for idx in range(1, trials_per_profile + 1):
            trial_results.append(
                execute_lab_trial(
                    resolved,
                    profile=profile,
                    trial_index=idx,
                    env_caps=env_caps,
                    timeout=openssl_timeout,
                )
            )

    if all(r.outcome_status in {OUTCOME_HANDSHAKE_FAILED, OUTCOME_PROBE_UNAVAILABLE} for r in trial_results):
        exp_status = "Failed" if any(r.outcome_status == OUTCOME_HANDSHAKE_FAILED for r in trial_results) else "Partial"
    elif any(r.outcome_status in {OUTCOME_HANDSHAKE_FAILED, OUTCOME_PROBE_UNAVAILABLE} for r in trial_results):
        exp_status = "Partial"
    else:
        exp_status = "Completed"

    experiment = LabExperiment(
        asset_id=asset.id if asset else None,
        created_by_user_id=user.id if user else None,
        title=title,
        target_host=resolved.host,
        target_port=resolved.port,
        resolved_ip=resolved.resolved_ip,
        sni_used=resolved.sni,
        environment_mode=env_mode,
        openssl_version=env_caps.openssl_version,
        python_ssl_version=ssl.OPENSSL_VERSION,
        trials_per_profile=trials_per_profile,
        status=exp_status,
        research_notes=notes,
    )
    db.add(experiment)
    db.flush()

    for res in trial_results:
        db.add(
            LabTrial(
                experiment_id=experiment.id,
                profile_key=res.profile_key,
                profile_label=res.profile_label,
                profile_category=res.profile_category,
                trial_index=res.trial_index,
                offered_groups=res.offered_groups,
                tls_flag=res.tls_flag,
                outcome_status=res.outcome_status,
                tls_version=res.tls_version,
                cipher_suite=res.cipher_suite,
                observed_kex_group=res.observed_kex_group,
                kex_source=res.kex_source,
                cert_pubkey_type=res.cert_pubkey_type,
                cert_pubkey_bits=res.cert_pubkey_bits,
                cert_signature_alg=res.cert_signature_alg,
                cert_auth_classification=res.cert_auth_classification,
                duration_ms=res.duration_ms,
                evidence_confidence=res.evidence_confidence,
                failure_reason=res.failure_reason,
                raw_excerpt=res.raw_excerpt,
            )
        )

    commit_with_rollback(db)
    db.refresh(experiment)
    return experiment


def update_experiment_notes(db: Session, experiment: LabExperiment, notes_raw: str | None) -> LabExperiment:
    """Update only the editable research_notes field without altering immutable LabTrial evidence."""
    experiment.research_notes = validate_optional_text(notes_raw, "Research Observations", max_len=4000)
    commit_with_rollback(db)
    db.refresh(experiment)
    return experiment
