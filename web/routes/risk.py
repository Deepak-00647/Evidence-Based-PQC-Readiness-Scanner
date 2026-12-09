"""Phase 4 routes: Cryptographic risk intelligence, migration prioritization, and risk history."""

from __future__ import annotations

import json
from typing import Any

from flask import Blueprint, flash, g, redirect, render_template, url_for
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import joinedload

from assessment.risk_intelligence import (
    CATEGORY_THRESHOLDS,
    RISK_FORMULA_DOC,
    RISK_FORMULA_VERSION,
    RISK_LIMITATIONS_DOC,
    compare_risk_assessments,
    evaluate_asset_risk,
    record_risk_assessment,
    select_latest_evidence_scan,
)
from core.security import can_access_asset, login_required, roles_required
from migration.prioritization import (
    PRIORITY_FORMULA_DOC,
    build_migration_roadmap,
    prioritize_assets,
    prioritize_single_asset,
)
from migration.recommendations import generate_recommendations
from assets.service import scan_to_dict
from storage.database import get_session
from storage.models import Asset, RiskAssessment, ScanResult, SecurityAlert

risk_bp = Blueprint("risk", __name__)


def build_risk_dashboard_context(db, assets: list[Asset]) -> dict[str, Any]:
    """Compute Phase 4 risk intelligence and prioritization metrics for Dashboard and /risk."""
    ranked = prioritize_assets(assets)

    critical_risk = [p for p in ranked if p.risk_evaluation.risk_category == "Critical"]
    high_risk = [p for p in ranked if p.risk_evaluation.risk_category == "High"]
    medium_risk = [p for p in ranked if p.risk_evaluation.risk_category == "Medium"]
    low_risk = [p for p in ranked if p.risk_evaluation.risk_category == "Low"]
    insufficient_assets = [
        p for p in ranked if p.risk_evaluation.risk_category == "Insufficient Evidence"
    ]
    incomplete_evidence_assets = [
        p for p in ranked if p.risk_evaluation.has_incomplete_evidence
    ]

    hndl_dist = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Insufficient Data": 0,
    }
    for prof in ranked:
        tier = prof.risk_evaluation.hndl.priority_tier
        hndl_dist[tier if tier in hndl_dist else "Insufficient Data"] += 1

    accessible_ids = {a.id for a in assets}
    recent_snapshots: list[dict[str, Any]] = []
    if accessible_ids:
        rows = (
            db.query(RiskAssessment)
            .options(joinedload(RiskAssessment.asset), joinedload(RiskAssessment.previous_assessment))
            .filter(RiskAssessment.asset_id.in_(accessible_ids))
            .order_by(RiskAssessment.assessed_at.desc(), RiskAssessment.id.desc())
            .limit(12)
            .all()
        )
        for row in rows:
            comp = compare_risk_assessments(row.previous_assessment, row)
            recent_snapshots.append({"snapshot": row, "comparison": comp})

    return {
        "risk_ranked_assets": ranked,
        "critical_risk_assets": critical_risk,
        "high_risk_assets": high_risk,
        "medium_risk_assets": medium_risk,
        "low_risk_assets": low_risk,
        "insufficient_evidence_assets": insufficient_assets,
        "incomplete_evidence_assets": incomplete_evidence_assets,
        "hndl_distribution": hndl_dist,
        "recent_risk_changes": recent_snapshots,
        "risk_formula_doc": RISK_FORMULA_DOC,
        "risk_formula_version": RISK_FORMULA_VERSION,
        "priority_formula_doc": PRIORITY_FORMULA_DOC,
        "category_thresholds": CATEGORY_THRESHOLDS,
    }


@risk_bp.route("/risk")
@login_required
def overview():
    """Fleet-wide Risk Intelligence and Migration Prioritization view."""
    db = get_session()
    user = getattr(g, "current_user", None)
    all_assets = (
        db.query(Asset)
        .options(
            joinedload(Asset.scans),
            joinedload(Asset.actions),
            joinedload(Asset.alerts),
            joinedload(Asset.monitoring_schedule),
        )
        .order_by(Asset.created_at.desc())
        .all()
    )
    assets = [a for a in all_assets if can_access_asset(user, a)]
    ctx = build_risk_dashboard_context(db, assets)

    readiness_dist = {
        "hybrid_confirmed": 0,
        "classical_only": 0,
        "partial_unverified": 0,
        "scan_failed": 0,
        "unscanned": 0,
    }
    for asset in assets:
        latest = asset.latest_scan
        if latest is None:
            readiness_dist["unscanned"] += 1
        elif not latest.tls_success:
            readiness_dist["scan_failed"] += 1
        elif latest.hybrid_probe_status == "Hybrid group confirmed":
            readiness_dist["hybrid_confirmed"] += 1
        elif latest.hybrid_probe_status == "Classical group negotiated":
            readiness_dist["classical_only"] += 1
        else:
            readiness_dist["partial_unverified"] += 1

    return render_template(
        "risk_overview.html",
        total_assets=len(assets),
        readiness_dist=readiness_dist,
        limitations_doc=RISK_LIMITATIONS_DOC,
        **ctx,
    )


@risk_bp.route("/assets/<int:asset_id>/risk")
@login_required
def asset_risk_detail(asset_id: int):
    """Asset-level explainable risk assessment, HNDL calculation, roadmap, alerts, and history."""
    db = get_session()
    user = getattr(g, "current_user", None)
    asset = (
        db.query(Asset)
        .options(
            joinedload(Asset.scans).joinedload(ScanResult.findings),
            joinedload(Asset.actions),
            joinedload(Asset.alerts),
            joinedload(Asset.monitoring_schedule),
            joinedload(Asset.risk_assessments).joinedload(RiskAssessment.previous_assessment),
        )
        .filter(Asset.id == asset_id)
        .first()
    )
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(user, asset):
        return (
            render_template(
                "error.html",
                message="Access denied: you do not have permission to view this asset's risk assessment.",
            ),
            403,
        )

    risk_eval = evaluate_asset_risk(asset)
    priority_profile = prioritize_single_asset(asset, risk_eval=risk_eval)
    roadmap = build_migration_roadmap(asset, risk_eval)
    evidence_scan, failed_attempt = select_latest_evidence_scan(asset)
    recs = generate_recommendations(
        scan_to_dict(evidence_scan) if evidence_scan else None,
        risk_eval.hndl,
    )

    alerts = sorted(
        list(asset.alerts or []),
        key=lambda al: (al.status == "Resolved", -al.id),
    )

    history_rows: list[dict[str, Any]] = []
    for snap in asset.risk_assessments or []:
        comp = compare_risk_assessments(snap.previous_assessment, snap)
        try:
            parsed_factors = json.loads(snap.factors_json or "[]")
        except ValueError:
            parsed_factors = []
        history_rows.append({"snapshot": snap, "comparison": comp, "factors": parsed_factors})

    latest_snapshot = asset.risk_assessments[0] if asset.risk_assessments else None
    live_vs_last_snapshot = (
        compare_risk_assessments(latest_snapshot, risk_eval) if latest_snapshot else None
    )

    return render_template(
        "asset_risk_detail.html",
        asset=asset,
        risk_eval=risk_eval,
        priority_profile=priority_profile,
        roadmap=roadmap,
        evidence_scan=evidence_scan,
        failed_attempt=failed_attempt,
        recommendations=recs,
        alerts=alerts,
        history_rows=history_rows,
        latest_snapshot=latest_snapshot,
        live_vs_last_snapshot=live_vs_last_snapshot,
        category_thresholds=CATEGORY_THRESHOLDS,
        priority_formula_doc=PRIORITY_FORMULA_DOC,
    )


@risk_bp.route("/assets/<int:asset_id>/risk/assess", methods=["POST"])
@roles_required("admin", "analyst")
def snapshot_asset_risk(asset_id: int):
    """Persist a new historical RiskAssessment snapshot using current asset evidence & HNDL parameters."""
    db = get_session()
    user = getattr(g, "current_user", None)
    asset = (
        db.query(Asset)
        .options(joinedload(Asset.scans), joinedload(Asset.alerts), joinedload(Asset.actions))
        .filter(Asset.id == asset_id)
        .first()
    )
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(user, asset):
        return (
            render_template(
                "error.html",
                message="Access denied: you cannot record risk assessments for another user's asset.",
            ),
            403,
        )

    try:
        snap = record_risk_assessment(db, asset, commit=True)
        flash(
            f"Recorded risk assessment snapshot #{snap.id}: {snap.risk_category} ({snap.risk_score}/100, trend: {snap.trend_status}).",
            "success",
        )
    except SQLAlchemyError:
        flash("Could not save risk assessment snapshot due to a database error.", "error")

    return redirect(url_for("risk.asset_risk_detail", asset_id=asset.id))
