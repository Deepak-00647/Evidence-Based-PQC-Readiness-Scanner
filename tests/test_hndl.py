"""Tests for Mosca's X + Y > Z HNDL planning calculation."""

from __future__ import annotations

from assessment.hndl import calculate_hndl


def test_mosca_threshold_exceeded():
    res = calculate_hndl(12, 3, 10, data_sensitivity="critical", environment="production")
    assert res.combined_years == 15.0
    assert res.margin_years == -5.0
    assert res.threshold_exceeded is True
    assert res.verdict == "Planning threshold exceeded."
    # ratio = 1.5 -> timeline = 40 + 0.5*20 = 50; sens=25; env=15 => 90.0
    assert res.urgency_score == 90.0
    assert res.priority_tier == "Critical"


def test_mosca_threshold_boundary_equality_not_exceeded():
    res = calculate_hndl(7, 3, 10, data_sensitivity="moderate", environment="lab")
    assert res.combined_years == 10.0
    assert res.margin_years == 0.0
    assert res.threshold_exceeded is False
    assert res.verdict == "Planning threshold not exceeded under these assumptions."
    # ratio = 1.0, not exceeded -> timeline = 35; sens=12; env=3 => 50.0
    assert res.urgency_score == 50.0
    assert res.priority_tier == "Medium"


def test_mosca_threshold_low_urgency():
    res = calculate_hndl(1, 1, 10, data_sensitivity="low", environment="lab")
    assert res.threshold_exceeded is False
    assert res.margin_years == 8.0
    assert res.urgency_score == 15.0  # 0.2*35=7 + 5 + 3 = 15
    assert res.priority_tier == "Low"
