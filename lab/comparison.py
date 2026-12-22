"""Deterministic Classical vs Hybrid PQC handshake comparison engine using real LabTrial records."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from lab.runner import (
    OUTCOME_CLASSICAL_FALLBACK,
    OUTCOME_HANDSHAKE_FAILED,
)
from scanning.hybrid_probe import (
    OUTCOME_CLASSICAL_NEGOTIATED,
    OUTCOME_HYBRID_CONFIRMED,
    OUTCOME_INCONCLUSIVE,
    OUTCOME_PROBE_UNAVAILABLE,
)
from storage.models import LabTrial

TIMING_METHODOLOGY_NOTE = (
    "Duration measurements (duration_ms) reflect end-to-end OpenSSL CLI probe execution "
    "recorded with time.perf_counter(), including subprocess startup overhead — not pure "
    "wire-level network handshake latency."
)


@dataclass(frozen=True)
class ProfileComparisonSummary:
    """Aggregated experimental statistics for a single LabProfile."""

    profile_key: str
    profile_label: str
    profile_category: str
    total_trials: int
    successful_trials: int
    failed_trials: int
    hybrid_confirmed_trials: int
    classical_negotiated_trials: int
    classical_fallback_trials: int
    unavailable_trials: int
    inconclusive_trials: int
    hybrid_confirmation_rate_pct: float
    classical_negotiation_rate_pct: float
    avg_duration_ms: float | None
    min_duration_ms: float | None
    max_duration_ms: float | None
    observed_tls_versions: tuple[str, ...]
    observed_ciphers: tuple[str, ...]
    observed_kex_groups: tuple[str, ...]
    cert_auth_classifications: tuple[str, ...]
    failure_reasons: tuple[str, ...]
    evidence_confidence: str


@dataclass(frozen=True)
class ExperimentComparison:
    """Side-by-side comparison across Classical and Hybrid trials in a LabExperiment."""

    profile_summaries: tuple[ProfileComparisonSummary, ...]
    classical_summary: ProfileComparisonSummary | None
    hybrid_summary: ProfileComparisonSummary | None
    avg_duration_delta_ms: float | None
    negotiated_group_differences: tuple[str, ...]
    compatibility_observations: tuple[str, ...]
    timing_note: str


def _aggregate_group(
    key: str,
    label: str,
    category: str,
    trials: list[LabTrial],
) -> ProfileComparisonSummary:
    total = len(trials)
    hybrid_ok = sum(1 for t in trials if t.outcome_status == OUTCOME_HYBRID_CONFIRMED)
    class_ok = sum(1 for t in trials if t.outcome_status == OUTCOME_CLASSICAL_NEGOTIATED)
    fallback_cnt = sum(1 for t in trials if t.outcome_status == OUTCOME_CLASSICAL_FALLBACK)
    failed_cnt = sum(1 for t in trials if t.outcome_status == OUTCOME_HANDSHAKE_FAILED)
    unavail_cnt = sum(1 for t in trials if t.outcome_status == OUTCOME_PROBE_UNAVAILABLE)
    inconc_cnt = sum(1 for t in trials if t.outcome_status == OUTCOME_INCONCLUSIVE)

    # Critical accuracy rule: classical fallback on a Hybrid profile is NEVER counted as hybrid success
    if category == "Hybrid":
        success_cnt = hybrid_ok
    else:
        success_cnt = class_ok

    # Count non-successful outcomes (failed + fallback-on-hybrid-strict? fallback is classified separately;
    # failed_trials tracks explicit handshake failures)
    durations = [float(t.duration_ms) for t in trials if t.duration_ms is not None]
    avg_ms = round(sum(durations) / len(durations), 2) if durations else None
    min_ms = round(min(durations), 2) if durations else None
    max_ms = round(max(durations), 2) if durations else None

    tls_vers = tuple(sorted({t.tls_version for t in trials if t.tls_version}))
    ciphers = tuple(sorted({t.cipher_suite for t in trials if t.cipher_suite}))
    kex_groups = tuple(sorted({t.observed_kex_group for t in trials if t.observed_kex_group}))
    cert_auths = tuple(
        sorted({t.cert_auth_classification for t in trials if t.cert_auth_classification})
    )
    failures = tuple(
        dict.fromkeys(t.failure_reason.strip() for t in trials if t.failure_reason and t.failure_reason.strip())
    )

    hybrid_rate = round((hybrid_ok / total) * 100.0, 1) if total else 0.0
    classical_rate = round(((class_ok + fallback_cnt) / total) * 100.0, 1) if total else 0.0

    if total == 0 or (unavail_cnt + inconc_cnt == total):
        confidence = "Unknown"
    elif unavail_cnt > 0 or inconc_cnt > 0:
        confidence = "Partial"
    else:
        confidence = "Confirmed"

    return ProfileComparisonSummary(
        profile_key=key,
        profile_label=label,
        profile_category=category,
        total_trials=total,
        successful_trials=success_cnt,
        failed_trials=failed_cnt,
        hybrid_confirmed_trials=hybrid_ok,
        classical_negotiated_trials=class_ok,
        classical_fallback_trials=fallback_cnt,
        unavailable_trials=unavail_cnt,
        inconclusive_trials=inconc_cnt,
        hybrid_confirmation_rate_pct=hybrid_rate,
        classical_negotiation_rate_pct=classical_rate,
        avg_duration_ms=avg_ms,
        min_duration_ms=min_ms,
        max_duration_ms=max_ms,
        observed_tls_versions=tls_vers,
        observed_ciphers=ciphers,
        observed_kex_groups=kex_groups,
        cert_auth_classifications=cert_auths,
        failure_reasons=failures,
        evidence_confidence=confidence,
    )


def compare_experiment_trials(trials: Iterable[LabTrial]) -> ExperimentComparison:
    """Compute side-by-side Classical vs Hybrid comparison strictly from persisted LabTrial records."""
    trial_list = list(trials)
    grouped: dict[str, list[LabTrial]] = {}
    for t in trial_list:
        grouped.setdefault(t.profile_key, []).append(t)

    profile_summaries: list[ProfileComparisonSummary] = []
    for key, rows in grouped.items():
        profile_summaries.append(
            _aggregate_group(key, rows[0].profile_label, rows[0].profile_category, rows)
        )

    classical_trials = [t for t in trial_list if t.profile_category == "Classical"]
    hybrid_trials = [t for t in trial_list if t.profile_category == "Hybrid"]

    classical_summary = (
        _aggregate_group("classical_all", "All Classical Profiles", "Classical", classical_trials)
        if classical_trials
        else None
    )
    hybrid_summary = (
        _aggregate_group("hybrid_all", "All Hybrid PQC Profiles", "Hybrid", hybrid_trials)
        if hybrid_trials
        else None
    )

    delta_ms: float | None = None
    if (
        classical_summary is not None
        and hybrid_summary is not None
        and classical_summary.avg_duration_ms is not None
        and hybrid_summary.avg_duration_ms is not None
    ):
        delta_ms = round(hybrid_summary.avg_duration_ms - classical_summary.avg_duration_ms, 2)

    group_diffs: list[str] = []
    if classical_summary and hybrid_summary:
        c_grps = ", ".join(classical_summary.observed_kex_groups) or "None observed"
        h_grps = ", ".join(hybrid_summary.observed_kex_groups) or "None observed"
        group_diffs.append(f"Classical profiles negotiated: {c_grps} | Hybrid profiles negotiated: {h_grps}.")
    elif hybrid_summary:
        group_diffs.append(
            f"Hybrid profiles negotiated: {', '.join(hybrid_summary.observed_kex_groups) or 'None observed'}."
        )
    elif classical_summary:
        group_diffs.append(
            f"Classical profiles negotiated: {', '.join(classical_summary.observed_kex_groups) or 'None observed'}."
        )

    observations: list[str] = []
    if hybrid_summary is not None:
        if hybrid_summary.hybrid_confirmed_trials > 0:
            observations.append(
                f"Hybrid PQC key exchange was confirmed in {hybrid_summary.hybrid_confirmed_trials}/"
                f"{hybrid_summary.total_trials} hybrid trial(s) ({hybrid_summary.hybrid_confirmation_rate_pct}%). "
                "This covers key exchange only and does NOT imply post-quantum certificate authentication."
            )
        if hybrid_summary.classical_fallback_trials > 0:
            observations.append(
                f"Server fell back to classical key exchange in {hybrid_summary.classical_fallback_trials}/"
                f"{hybrid_summary.total_trials} hybrid trial(s); fallback is never counted as hybrid success."
            )
        if hybrid_summary.unavailable_trials > 0:
            observations.append(
                f"{hybrid_summary.unavailable_trials} hybrid trial(s) recorded 'Probe unavailable' because "
                "the installed OpenSSL CLI lacked the requested hybrid group."
            )
        if hybrid_summary.failed_trials > 0:
            observations.append(
                f"{hybrid_summary.failed_trials} hybrid trial(s) failed handshake completion (e.g., strict "
                "hybrid group rejected or TLS 1.2 endpoint)."
            )

    if classical_summary is not None:
        observations.append(
            f"Classical baseline trials succeeded in {classical_summary.successful_trials}/"
            f"{classical_summary.total_trials} attempt(s)."
        )

    if delta_ms is not None:
        sign = "+" if delta_ms >= 0 else ""
        observations.append(
            f"Observed end-to-end probe duration delta (Hybrid avg - Classical avg): {sign}{delta_ms:.2f} ms."
        )

    return ExperimentComparison(
        profile_summaries=tuple(profile_summaries),
        classical_summary=classical_summary,
        hybrid_summary=hybrid_summary,
        avg_duration_delta_ms=delta_ms,
        negotiated_group_differences=tuple(group_diffs),
        compatibility_observations=tuple(observations),
        timing_note=TIMING_METHODOLOGY_NOTE,
    )
