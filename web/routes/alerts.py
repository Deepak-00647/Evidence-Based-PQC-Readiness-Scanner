"""Security alert dashboard, filtering, evidence inspection, and lifecycle routes."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import joinedload

from core.security import can_access_asset, login_required, roles_required, safe_redirect_target
from core.validation import ValidationError
from monitoring.alerts import (
    ALLOWED_ALERT_SEVERITIES,
    ALLOWED_ALERT_STATUSES,
    update_alert_state,
)
from storage.database import get_session
from storage.models import Asset, CryptographicChange, SecurityAlert

alerts_bp = Blueprint("alerts", __name__)


def _deny_alert_access():
    return (
        render_template(
            "error.html",
            message="Access denied: you do not have permission to access alerts for this asset.",
        ),
        403,
    )


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def build_alert_summary(user) -> dict:
    """Compute alert KPIs and recent alerts scoped strictly to user-accessible assets."""
    db = get_session()
    all_alerts = (
        db.query(SecurityAlert)
        .options(joinedload(SecurityAlert.asset))
        .order_by(SecurityAlert.last_seen_at.desc())
        .all()
    )
    alerts = [al for al in all_alerts if al.asset and can_access_asset(user, al.asset)]

    return {
        "total_alerts": len(alerts),
        "critical_alerts": sum(1 for a in alerts if a.severity == "Critical" and a.status != "Resolved"),
        "high_alerts": sum(1 for a in alerts if a.severity == "High" and a.status != "Resolved"),
        "medium_alerts": sum(1 for a in alerts if a.severity == "Medium" and a.status != "Resolved"),
        "informational_alerts": sum(1 for a in alerts if a.severity == "Informational"),
        "unread_alerts": sum(1 for a in alerts if not a.is_read),
        "resolved_alerts": sum(1 for a in alerts if a.status == "Resolved"),
        "recent_alerts": alerts[:6],
    }


@alerts_bp.route("/alerts")
@login_required
def list_alerts():
    db = get_session()
    user = getattr(g, "current_user", None)

    sev_filter = (request.args.get("severity") or "").strip()
    status_filter = (request.args.get("status") or "").strip()
    asset_filter = request.args.get("asset_id", type=int)
    date_filter = (request.args.get("date") or "").strip()

    parsed_date = None
    if date_filter:
        try:
            parsed_date = datetime.strptime(date_filter, "%Y-%m-%d").date()
        except ValueError:
            flash("Date filter must use YYYY-MM-DD format.", "warning")
            date_filter = ""

    all_alerts = (
        db.query(SecurityAlert)
        .options(
            joinedload(SecurityAlert.asset),
            joinedload(SecurityAlert.baseline_scan),
            joinedload(SecurityAlert.comparison_scan),
        )
        .order_by(SecurityAlert.last_seen_at.desc())
        .all()
    )
    accessible_alerts = [al for al in all_alerts if al.asset and can_access_asset(user, al.asset)]

    filtered = []
    for al in accessible_alerts:
        if sev_filter in ALLOWED_ALERT_SEVERITIES and al.severity != sev_filter:
            continue
        if status_filter == "Unread":
            if al.is_read:
                continue
        elif status_filter in ALLOWED_ALERT_STATUSES and al.status != status_filter:
            continue
        if asset_filter and al.asset_id != asset_filter:
            continue
        if parsed_date is not None:
            created_day = _as_utc(al.created_at).date()
            last_day = _as_utc(al.last_seen_at).date()
            if parsed_date < created_day or parsed_date > last_day:
                continue
        filtered.append(al)

    assets = [
        a for a in db.query(Asset).order_by(Asset.name.asc()).all()
        if can_access_asset(user, a) and not a.is_demo_sample
    ]

    all_changes = (
        db.query(CryptographicChange)
        .options(joinedload(CryptographicChange.asset))
        .order_by(CryptographicChange.detected_at.desc())
        .limit(60)
        .all()
    )
    recent_changes = [ch for ch in all_changes if ch.asset and can_access_asset(user, ch.asset)][:25]

    summary = build_alert_summary(user)
    return render_template(
        "alerts_list.html",
        alerts=filtered,
        assets=assets,
        recent_changes=recent_changes,
        severities=ALLOWED_ALERT_SEVERITIES,
        statuses=ALLOWED_ALERT_STATUSES,
        sev_filter=sev_filter,
        status_filter=status_filter,
        asset_filter=asset_filter,
        date_filter=date_filter,
        **summary,
    )


@alerts_bp.route("/alerts/<int:alert_id>")
@login_required
def alert_detail(alert_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    alert = (
        db.query(SecurityAlert)
        .options(
            joinedload(SecurityAlert.asset),
            joinedload(SecurityAlert.baseline_scan),
            joinedload(SecurityAlert.comparison_scan),
        )
        .filter(SecurityAlert.id == alert_id)
        .first()
    )
    if not alert:
        return render_template("error.html", message="Security alert not found."), 404
    if not alert.asset or not can_access_asset(user, alert.asset):
        return _deny_alert_access()

    related_changes = []
    if alert.comparison_scan_id is not None:
        related_changes = (
            db.query(CryptographicChange)
            .filter(
                CryptographicChange.asset_id == alert.asset_id,
                CryptographicChange.comparison_scan_id == alert.comparison_scan_id,
            )
            .order_by(CryptographicChange.id.asc())
            .all()
        )

    return render_template(
        "alert_detail.html",
        alert=alert,
        related_changes=related_changes,
    )


@alerts_bp.route("/alerts/<int:alert_id>/action", methods=["POST"])
@roles_required("admin", "analyst")
def perform_alert_action(alert_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    alert = (
        db.query(SecurityAlert)
        .options(joinedload(SecurityAlert.asset))
        .filter(SecurityAlert.id == alert_id)
        .first()
    )
    if not alert:
        return render_template("error.html", message="Security alert not found."), 404
    if not alert.asset or not can_access_asset(user, alert.asset):
        return _deny_alert_access()

    action = (request.form.get("action") or "").strip().lower()
    next_url = safe_redirect_target(
        request.form.get("next_url"),
        url_for("alerts.alert_detail", alert_id=alert.id),
    )

    try:
        update_alert_state(db, alert, action)
        flash(f"Alert #{alert.id} updated ({action}).", "success")
    except ValidationError as exc:
        flash(exc.message, "error")
    except SQLAlchemyError:
        flash("Could not update alert due to a database error.", "error")

    return redirect(next_url)
