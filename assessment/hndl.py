"""Mosca's X + Y > Z HNDL planning calculator and transparent prioritization score."""

from __future__ import annotations

import math
from dataclasses import dataclass

SENSITIVITY_POINTS = {
    "low": 5.0,
    "moderate": 12.0,
    "high": 20.0,
    "critical": 25.0,
}

ENVIRONMENT_POINTS = {
    "lab": 3.0,
    "other": 7.0,
    "staging": 10.0,
    "production": 15.0,
}

FORMULA_EXPLANATION = (
    "Planning Urgency Score (0-100) = Timeline Pressure (0-60) + Data Sensitivity (5-25) "
    "+ Environment Weight (3-15). "
    "Timeline Pressure uses ratio = (X + Y) / max(Z, 0.1): if X + Y > Z, "
    "40 + min(20, (ratio - 1) * 20); otherwise ratio * 35. "
    "This score is a deterministic planning prioritization index, NOT a probability of "
    "quantum decryption or compromise."
)

DISCLAIMER = (
    "Note: Z (quantum threat horizon) is a planning assumption selected by the user, not a "
    "scientific forecast. Mosca's inequality (X + Y > Z) provides a scheduling indicator for "
    "migration urgency, not a probability of compromise."
)


@dataclass(frozen=True)
class HndlAssessment:
    """Structured output of Mosca's HNDL planning calculation."""

    x_confidentiality_years: float
    y_migration_years: float
    z_quantum_horizon_years: float
    combined_years: float
    margin_years: float
    threshold_exceeded: bool
    verdict: str
    arithmetic_display: str
    timeline_points: float
    sensitivity_points: float
    environment_points: float
    urgency_score: float
    priority_tier: str
    formula_explanation: str
    disclaimer: str
    has_sufficient_inputs: bool = True
    missing_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class HndlInsufficientResult:
    """Returned when required user-supplied X, Y, or Z inputs are missing or invalid."""

    x_confidentiality_years: float | None
    y_migration_years: float | None
    z_quantum_horizon_years: float | None
    combined_years: float | None
    margin_years: float | None
    threshold_exceeded: bool | None
    verdict: str
    arithmetic_display: str
    timeline_points: float | None
    sensitivity_points: float
    environment_points: float
    urgency_score: float | None
    priority_tier: str
    formula_explanation: str
    disclaimer: str
    has_sufficient_inputs: bool = False
    missing_fields: tuple[str, ...] = ()


def _parse_optional_hndl_number(val: object, *, min_val: float, allow_zero: bool) -> float | None:
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    if allow_zero:
        if num < min_val:
            return None
    elif num <= min_val:
        return None
    return num


def evaluate_hndl_safe(
    x_years: float | str | None,
    y_years: float | str | None,
    z_years: float | str | None,
    *,
    data_sensitivity: str | None = "moderate",
    environment: str | None = "production",
) -> HndlAssessment | HndlInsufficientResult:
    """Evaluate Mosca HNDL urgency without inventing values when X, Y, or Z are missing."""
    x = _parse_optional_hndl_number(x_years, min_val=0.0, allow_zero=True)
    y = _parse_optional_hndl_number(y_years, min_val=0.0, allow_zero=True)
    z = _parse_optional_hndl_number(z_years, min_val=0.0, allow_zero=False)

    missing: list[str] = []
    if x is None:
        missing.append("X (confidentiality lifetime)")
    if y is None:
        missing.append("Y (migration lead time)")
    if z is None:
        missing.append("Z (quantum threat horizon > 0)")

    sens_key = (data_sensitivity or "moderate").strip().lower()
    env_key = (environment or "production").strip().lower()
    sens_pts = SENSITIVITY_POINTS.get(sens_key, 12.0)
    env_pts = ENVIRONMENT_POINTS.get(env_key, 7.0)

    if missing:
        return HndlInsufficientResult(
            x_confidentiality_years=x,
            y_migration_years=y,
            z_quantum_horizon_years=z,
            combined_years=None,
            margin_years=None,
            threshold_exceeded=None,
            verdict=f"Insufficient planning data: missing {', '.join(missing)}.",
            arithmetic_display="Insufficient data (X, Y, or Z missing/invalid — no invented defaults used)",
            timeline_points=None,
            sensitivity_points=sens_pts,
            environment_points=env_pts,
            urgency_score=None,
            priority_tier="Insufficient Data",
            formula_explanation=FORMULA_EXPLANATION,
            disclaimer=DISCLAIMER,
            has_sufficient_inputs=False,
            missing_fields=tuple(missing),
        )

    return calculate_hndl(
        x,
        y,
        z,
        data_sensitivity=sens_key,
        environment=env_key,
    )


def calculate_hndl(
    x_years: float,
    y_years: float,
    z_years: float,
    *,
    data_sensitivity: str = "moderate",
    environment: str = "production",
) -> HndlAssessment:
    """Compute Mosca's X + Y > Z planning status and transparent urgency score."""
    x = round(float(x_years), 2)
    y = round(float(y_years), 2)
    z = round(float(z_years), 2)

    combined = round(x + y, 2)
    margin = round(z - combined, 2)
    exceeded = combined > z

    verdict = (
        "Planning threshold exceeded."
        if exceeded
        else "Planning threshold not exceeded under these assumptions."
    )
    comparator = ">" if exceeded else "<="
    arithmetic_display = f"{x:g} + {y:g} = {combined:g} {comparator} {z:g} (margin: {margin:+g} years)"

    effective_z = max(z, 0.1)
    ratio = combined / effective_z
    if exceeded:
        timeline_pts = round(min(60.0, 40.0 + (ratio - 1.0) * 20.0), 1)
    else:
        timeline_pts = round(min(35.0, ratio * 35.0), 1)

    sens_pts = SENSITIVITY_POINTS.get(data_sensitivity.lower(), 12.0)
    env_pts = ENVIRONMENT_POINTS.get(environment.lower(), 7.0)
    urgency_score = round(min(100.0, timeline_pts + sens_pts + env_pts), 1)

    if urgency_score >= 75.0:
        tier = "Critical"
    elif urgency_score >= 55.0:
        tier = "High"
    elif urgency_score >= 35.0:
        tier = "Medium"
    else:
        tier = "Low"

    return HndlAssessment(
        x_confidentiality_years=x,
        y_migration_years=y,
        z_quantum_horizon_years=z,
        combined_years=combined,
        margin_years=margin,
        threshold_exceeded=exceeded,
        verdict=verdict,
        arithmetic_display=arithmetic_display,
        timeline_points=timeline_pts,
        sensitivity_points=sens_pts,
        environment_points=env_pts,
        urgency_score=urgency_score,
        priority_tier=tier,
        formula_explanation=FORMULA_EXPLANATION,
        disclaimer=DISCLAIMER,
    )
