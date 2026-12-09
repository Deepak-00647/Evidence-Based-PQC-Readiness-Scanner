"""Dashboard and demo/sample fixture routes."""

from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, url_for
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import joinedload

from assets.service import asset_hndl, seed_demo_sample_data
from core.security import can_access_asset, login_required, roles_required
from storage.database import commit_with_rollback, get_session
from storage.models import Asset, MigrationAction, ScanResult
from web.routes.alerts import build_alert_summary
from web.routes.monitoring import build_monitoring_context
from web.routes.risk import build_risk_dashboard_context

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
@login_required
def index():
    db = get_session()
    user = getattr(g, "current_user", None)
    all_assets = (
        db.query(Asset)
        .options(joinedload(Asset.scans), joinedload(Asset.actions), joinedload(Asset.alerts))
        .order_by(Asset.created_at.desc())
        .all()
    )
    assets = [a for a in all_assets if can_access_asset(user, a)]
    accessible_ids = {a.id for a in assets}

    total_assets = len(assets)
    demo_assets_count = sum(1 for a in assets if a.is_demo_sample)
    scanned_assets = [a for a in assets if a.latest_scan is not None]

    summary_counts = {
        "hybrid_confirmed": 0,
        "classical_only": 0,
        "partial_unverified": 0,
        "scan_failed": 0,
        "unscanned": 0,
    }
    expiring_certs = []

    for asset in assets:
        latest = asset.latest_scan
        if latest is None:
            summary_counts["unscanned"] += 1
            continue

        if not latest.tls_success:
            summary_counts["scan_failed"] += 1
        elif latest.hybrid_probe_status == "Hybrid group confirmed":
            summary_counts["hybrid_confirmed"] += 1
        elif latest.hybrid_probe_status == "Classical group negotiated":
            summary_counts["classical_only"] += 1
        else:
            summary_counts["partial_unverified"] += 1

        if latest.cert_days_until_expiry is not None and latest.cert_days_until_expiry <= 30:
            expiring_certs.append({"asset": asset, "scan": latest})

    expiring_certs.sort(key=lambda item: item["scan"].cert_days_until_expiry)

    prioritized_assets = sorted(
        [{"asset": a, "hndl": asset_hndl(a), "latest_scan": a.latest_scan} for a in assets],
        key=lambda row: row["hndl"].urgency_score,
        reverse=True,
    )[:6]

    all_open_actions = (
        db.query(MigrationAction)
        .options(joinedload(MigrationAction.asset))
        .filter(MigrationAction.status != "Verified")
        .order_by(MigrationAction.created_at.desc())
        .all()
    )
    open_actions_filtered = [act for act in all_open_actions if act.asset_id in accessible_ids]
    open_actions = open_actions_filtered[:8]
    open_actions_count = len(open_actions_filtered)

    all_recent_scans = (
        db.query(ScanResult)
        .options(joinedload(ScanResult.asset))
        .order_by(ScanResult.scanned_at.desc())
        .limit(30)
        .all()
    )
    recent_scans = [s for s in all_recent_scans if s.asset_id in accessible_ids][:8]
    monitoring_ctx = build_monitoring_context(user, execution_limit=6)
    alert_ctx = build_alert_summary(user)
    risk_ctx = build_risk_dashboard_context(db, assets)

    return render_template(
        "dashboard.html",
        total_assets=total_assets,
        demo_assets_count=demo_assets_count,
        scanned_count=len(scanned_assets),
        summary_counts=summary_counts,
        prioritized_assets=prioritized_assets,
        expiring_certs=expiring_certs,
        open_actions=open_actions,
        open_actions_count=open_actions_count,
        recent_scans=recent_scans,
        **monitoring_ctx,
        **alert_ctx,
        **risk_ctx,
    )


@dashboard_bp.route("/demo/seed", methods=["POST"])
@roles_required("admin", "analyst")
def seed_demo():
    db = get_session()
    try:
        added = seed_demo_sample_data(db)
        if added > 0:
            flash(
                f"Loaded {added} clearly labeled [DEMO SAMPLE] assets and illustrative scans for walkthrough use.",
                "info",
            )
        else:
            flash("Demo/sample assets are already present.", "info")
    except SQLAlchemyError:
        flash("Could not load demo sample assets due to a database error.", "error")
    return redirect(url_for("dashboard.index"))


@dashboard_bp.route("/demo/clear", methods=["POST"])
@roles_required("admin", "analyst")
def clear_demo():
    db = get_session()
    try:
        demo_assets = db.query(Asset).filter(Asset.is_demo_sample.is_(True)).all()
        count = len(demo_assets)
        for asset in demo_assets:
            db.delete(asset)
        commit_with_rollback(db)
        flash(f"Removed {count} demo/sample asset(s).", "success")
    except SQLAlchemyError:
        flash("Could not clear demo sample assets due to a database error.", "error")
    return redirect(url_for("dashboard.index"))
