"""Continuous cryptographic monitoring schedule and execution history routes."""

from __future__ import annotations

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import joinedload

from core.security import can_access_asset, login_required, roles_required, safe_redirect_target
from core.validation import ValidationError
from monitoring.service import (
    PRESET_INTERVALS,
    configure_schedule,
    disable_schedule,
    format_interval,
    pause_schedule,
    resume_schedule,
)
from storage.database import get_session
from storage.models import Asset, MonitoringExecution, MonitoringSchedule

monitoring_bp = Blueprint("monitoring", __name__)

FULL_SUCCESS_EXECUTION_STATUSES = {"Successful scan"}
PARTIAL_PQC_EXECUTION_STATUSES = {"Probe unavailable", "Inconclusive PQC result"}


def _deny_asset_access():
    return (
        render_template(
            "error.html",
            message="Access denied: you do not have permission to manage monitoring for this asset.",
        ),
        403,
    )


def build_monitoring_context(user, *, execution_limit: int = 40) -> dict:
    """Build filtered monitoring KPIs, asset rows, and execution history for dashboard/monitoring views."""
    db = get_session()
    all_assets = (
        db.query(Asset)
        .options(
            joinedload(Asset.scans),
            joinedload(Asset.monitoring_schedule),
        )
        .order_by(Asset.name.asc())
        .all()
    )
    assets = [a for a in all_assets if can_access_asset(user, a) and not a.is_demo_sample]
    accessible_ids = {a.id for a in assets}

    rows = []
    active_count = 0
    paused_count = 0
    monitored_count = 0

    for asset in assets:
        sched = asset.monitoring_schedule
        if sched is not None:
            if sched.status == "Active":
                active_count += 1
                monitored_count += 1
            elif sched.status == "Paused":
                paused_count += 1
                monitored_count += 1

        rows.append(
            {
                "asset": asset,
                "schedule": sched,
                "latest_scan": asset.latest_scan,
                "frequency_label": format_interval(sched.interval_minutes) if sched else "Not configured",
            }
        )

    all_executions = (
        db.query(MonitoringExecution)
        .options(joinedload(MonitoringExecution.asset), joinedload(MonitoringExecution.scan))
        .order_by(MonitoringExecution.started_at.desc())
        .limit(max(execution_limit * 2, 100))
        .all()
    )
    executions = [ex for ex in all_executions if ex.asset_id in accessible_ids]
    successful_exec_count = sum(
        1 for ex in executions if ex.status in FULL_SUCCESS_EXECUTION_STATUSES
    )
    partial_pqc_exec_count = sum(
        1 for ex in executions if ex.status in PARTIAL_PQC_EXECUTION_STATUSES
    )
    failed_exec_count = sum(
        1
        for ex in executions
        if ex.status not in FULL_SUCCESS_EXECUTION_STATUSES
        and ex.status not in PARTIAL_PQC_EXECUTION_STATUSES
    )

    return {
        "monitoring_rows": rows,
        "executions": executions[:execution_limit],
        "monitored_assets_count": monitored_count,
        "active_schedules_count": active_count,
        "paused_schedules_count": paused_count,
        "successful_executions_count": successful_exec_count,
        "partial_pqc_executions_count": partial_pqc_exec_count,
        "failed_executions_count": failed_exec_count,
        "preset_intervals": PRESET_INTERVALS,
    }


@monitoring_bp.route("/monitoring")
@login_required
def index():
    ctx = build_monitoring_context(getattr(g, "current_user", None), execution_limit=40)
    scheduler = getattr(current_app, "monitoring_scheduler", None)
    return render_template(
        "monitoring.html",
        **ctx,
        scheduler_running=bool(scheduler and scheduler.is_running),
        scheduler_enabled=bool(current_app.config.get("SCHEDULER_ENABLED", True)),
        poll_seconds=current_app.config.get("SCHEDULER_POLL_SECONDS", 30),
        min_interval=current_app.config.get("MIN_MONITORING_INTERVAL_MINUTES", 60),
        max_interval=current_app.config.get("MAX_MONITORING_INTERVAL_MINUTES", 43200),
    )


@monitoring_bp.route("/monitoring/asset/<int:asset_id>/configure", methods=["POST"])
@roles_required("admin", "analyst")
def configure_asset_schedule(asset_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(user, asset):
        return _deny_asset_access()

    next_url = safe_redirect_target(request.form.get("next_url"), url_for("monitoring.index"))

    # Allow preset dropdown or optional custom minutes input
    interval_raw = request.form.get("custom_interval_minutes") or request.form.get("interval_minutes")
    run_hybrid = request.form.get("run_hybrid_probe", "yes") == "yes"
    run_immediately = request.form.get("run_immediately") == "yes"
    next_run_raw = request.form.get("next_run_at")

    try:
        sched = configure_schedule(
            db,
            asset,
            owner_user_id=user.id if user else None,
            interval_raw=interval_raw,
            run_hybrid_probe=run_hybrid,
            next_run_raw=next_run_raw,
            run_immediately=run_immediately,
            min_interval_minutes=current_app.config.get("MIN_MONITORING_INTERVAL_MINUTES", 60),
            max_interval_minutes=current_app.config.get("MAX_MONITORING_INTERVAL_MINUTES", 43200),
            max_schedules_per_user=current_app.config.get("MAX_SCHEDULES_PER_USER", 20),
        )
        flash(
            f"Monitoring active for '{asset.name}' ({format_interval(sched.interval_minutes)}).",
            "success",
        )
    except ValidationError as exc:
        flash(exc.message, "error")
    except SQLAlchemyError:
        flash("Could not save monitoring schedule due to a database error.", "error")

    return redirect(next_url)


@monitoring_bp.route("/monitoring/asset/<int:asset_id>/pause", methods=["POST"])
@roles_required("admin", "analyst")
def pause_asset_schedule(asset_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(user, asset):
        return _deny_asset_access()

    next_url = safe_redirect_target(request.form.get("next_url"), url_for("monitoring.index"))
    sched = db.query(MonitoringSchedule).filter(MonitoringSchedule.asset_id == asset.id).first()
    if not sched:
        flash("No monitoring schedule configured for this asset.", "warning")
        return redirect(next_url)

    try:
        pause_schedule(db, sched)
        flash(f"Paused monitoring for '{asset.name}'.", "info")
    except SQLAlchemyError:
        flash("Could not pause schedule due to a database error.", "error")
    return redirect(next_url)


@monitoring_bp.route("/monitoring/asset/<int:asset_id>/resume", methods=["POST"])
@roles_required("admin", "analyst")
def resume_asset_schedule(asset_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(user, asset):
        return _deny_asset_access()

    next_url = safe_redirect_target(request.form.get("next_url"), url_for("monitoring.index"))
    sched = db.query(MonitoringSchedule).filter(MonitoringSchedule.asset_id == asset.id).first()
    if not sched:
        flash("No monitoring schedule configured for this asset.", "warning")
        return redirect(next_url)

    try:
        resume_schedule(db, sched)
        flash(f"Resumed monitoring for '{asset.name}'.", "success")
    except SQLAlchemyError:
        flash("Could not resume schedule due to a database error.", "error")
    return redirect(next_url)


@monitoring_bp.route("/monitoring/asset/<int:asset_id>/disable", methods=["POST"])
@roles_required("admin", "analyst")
def disable_asset_schedule(asset_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(user, asset):
        return _deny_asset_access()

    next_url = safe_redirect_target(request.form.get("next_url"), url_for("monitoring.index"))
    sched = db.query(MonitoringSchedule).filter(MonitoringSchedule.asset_id == asset.id).first()
    if not sched:
        flash("No monitoring schedule configured for this asset.", "warning")
        return redirect(next_url)

    try:
        disable_schedule(db, sched)
        flash(f"Disabled monitoring for '{asset.name}'.", "info")
    except SQLAlchemyError:
        flash("Could not disable schedule due to a database error.", "error")
    return redirect(next_url)
