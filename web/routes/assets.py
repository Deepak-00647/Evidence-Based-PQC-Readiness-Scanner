"""Asset inventory, live TLS scanning, scan details, comparison, and HNDL calculator routes."""

from __future__ import annotations

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import joinedload

from assessment.hndl import DISCLAIMER, FORMULA_EXPLANATION, calculate_hndl
from assets.service import (
    asset_hndl,
    create_asset,
    run_asset_scan,
    scan_to_dict,
    update_asset,
)
from config import resolve_openssl_binary
from core.security import can_access_asset, login_required, roles_required
from core.target_policy import TargetPolicy
from core.validation import (
    ALLOWED_ENVIRONMENTS,
    ALLOWED_SENSITIVITIES,
    ValidationError,
    validate_enum,
    validate_years,
)
from history.comparison import compare_scans
from migration.recommendations import generate_recommendations
from monitoring.engine import get_asset_scan_lock
from monitoring.service import PRESET_INTERVALS, format_interval
from scanning.hybrid_probe import inspect_openssl_capabilities
from storage.database import commit_with_rollback, get_session
from storage.models import Asset, MonitoringExecution, ScanResult

assets_bp = Blueprint("assets", __name__)


def _deny_access():
    return (
        render_template(
            "error.html",
            message="Access denied: you do not have permission to access this asset record.",
        ),
        403,
    )


@assets_bp.route("/assets")
@login_required
def list_assets():
    db = get_session()
    env_filter = (request.args.get("environment") or "").strip().lower()
    sens_filter = (request.args.get("sensitivity") or "").strip().lower()

    query = db.query(Asset).options(joinedload(Asset.scans))
    if env_filter in ALLOWED_ENVIRONMENTS:
        query = query.filter(Asset.environment == env_filter)
    if sens_filter in ALLOWED_SENSITIVITIES:
        query = query.filter(Asset.data_sensitivity == sens_filter)

    user = getattr(g, "current_user", None)
    assets = [a for a in query.order_by(Asset.created_at.desc()).all() if can_access_asset(user, a)]
    rows = [{"asset": a, "hndl": asset_hndl(a), "latest_scan": a.latest_scan} for a in assets]

    return render_template(
        "assets_list.html",
        rows=rows,
        env_filter=env_filter,
        sens_filter=sens_filter,
        environments=ALLOWED_ENVIRONMENTS,
        sensitivities=ALLOWED_SENSITIVITIES,
    )


@assets_bp.route("/assets/new", methods=["GET", "POST"])
@roles_required("admin", "analyst")
def new_asset():
    if request.method == "POST":
        db = get_session()
        user = getattr(g, "current_user", None)
        policy = TargetPolicy.from_config(current_app.config)
        try:
            asset = create_asset(
                db,
                request.form,
                created_by_user_id=user.id if user else None,
                target_policy=policy,
            )
            flash(f"Authorized asset '{asset.name}' ({asset.host}:{asset.port}) created.", "success")
            return redirect(url_for("assets.asset_detail", asset_id=asset.id))
        except ValidationError as exc:
            flash(exc.message, "error")
            return render_template(
                "asset_form.html",
                mode="create",
                form_data=request.form,
                environments=ALLOWED_ENVIRONMENTS,
                sensitivities=ALLOWED_SENSITIVITIES,
            ), 400
        except SQLAlchemyError:
            flash("Database error while saving asset.", "error")
            return render_template(
                "asset_form.html",
                mode="create",
                form_data=request.form,
                environments=ALLOWED_ENVIRONMENTS,
                sensitivities=ALLOWED_SENSITIVITIES,
            ), 500

    default_form = {
        "port": "443",
        "environment": "lab",
        "data_sensitivity": "moderate",
        "x_confidentiality_years": "5",
        "y_migration_years": "2",
        "z_quantum_horizon_years": "10",
    }
    return render_template(
        "asset_form.html",
        mode="create",
        form_data=default_form,
        environments=ALLOWED_ENVIRONMENTS,
        sensitivities=ALLOWED_SENSITIVITIES,
    )


@assets_bp.route("/assets/<int:asset_id>")
@login_required
def asset_detail(asset_id: int):
    db = get_session()
    asset = (
        db.query(Asset)
        .options(
            joinedload(Asset.scans).joinedload(ScanResult.findings),
            joinedload(Asset.actions),
            joinedload(Asset.monitoring_schedule),
        )
        .filter(Asset.id == asset_id)
        .first()
    )
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(getattr(g, "current_user", None), asset):
        return _deny_access()

    hndl = asset_hndl(asset)
    latest_scan = asset.latest_scan
    recs = generate_recommendations(scan_to_dict(latest_scan) if latest_scan else None, hndl)
    recent_executions = (
        db.query(MonitoringExecution)
        .filter(MonitoringExecution.asset_id == asset.id)
        .order_by(MonitoringExecution.started_at.desc())
        .limit(8)
        .all()
    )
    sched = asset.monitoring_schedule

    openssl_bin = resolve_openssl_binary()
    openssl_caps = inspect_openssl_capabilities(
        openssl_bin,
        target_group=current_app.config["HYBRID_TARGET_GROUP"],
        timeout=3.0,
    )

    return render_template(
        "asset_detail.html",
        asset=asset,
        hndl=hndl,
        latest_scan=latest_scan,
        recommendations=recs,
        openssl_caps=openssl_caps,
        schedule=sched,
        schedule_frequency=format_interval(sched.interval_minutes) if sched else "Not configured",
        preset_intervals=PRESET_INTERVALS,
        recent_executions=recent_executions,
    )


@assets_bp.route("/assets/<int:asset_id>/edit", methods=["GET", "POST"])
@roles_required("admin", "analyst")
def edit_asset(asset_id: int):
    db = get_session()
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(getattr(g, "current_user", None), asset):
        return _deny_access()

    if request.method == "POST":
        policy = TargetPolicy.from_config(current_app.config)
        try:
            update_asset(db, asset, request.form, target_policy=policy)
            flash(f"Updated asset '{asset.name}'.", "success")
            return redirect(url_for("assets.asset_detail", asset_id=asset.id))
        except ValidationError as exc:
            flash(exc.message, "error")
            return render_template(
                "asset_form.html",
                mode="edit",
                asset=asset,
                form_data=request.form,
                environments=ALLOWED_ENVIRONMENTS,
                sensitivities=ALLOWED_SENSITIVITIES,
            ), 400
        except SQLAlchemyError:
            flash("Database error while updating asset.", "error")
            return render_template(
                "asset_form.html",
                mode="edit",
                asset=asset,
                form_data=request.form,
                environments=ALLOWED_ENVIRONMENTS,
                sensitivities=ALLOWED_SENSITIVITIES,
            ), 500

    form_data = {
        "name": asset.name,
        "host": asset.host,
        "port": str(asset.port),
        "environment": asset.environment,
        "owner": asset.owner,
        "data_sensitivity": asset.data_sensitivity,
        "x_confidentiality_years": str(asset.x_confidentiality_years),
        "y_migration_years": str(asset.y_migration_years),
        "z_quantum_horizon_years": str(asset.z_quantum_horizon_years),
        "notes": asset.notes,
    }
    return render_template(
        "asset_form.html",
        mode="edit",
        asset=asset,
        form_data=form_data,
        environments=ALLOWED_ENVIRONMENTS,
        sensitivities=ALLOWED_SENSITIVITIES,
    )


@assets_bp.route("/assets/<int:asset_id>/delete", methods=["POST"])
@roles_required("admin", "analyst")
def delete_asset(asset_id: int):
    db = get_session()
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(getattr(g, "current_user", None), asset):
        return _deny_access()

    name = asset.name
    try:
        db.delete(asset)
        commit_with_rollback(db)
        flash(f"Deleted asset '{name}' and its stored scan history.", "success")
    except SQLAlchemyError:
        flash("Could not delete asset due to a database error.", "error")
        return redirect(url_for("assets.asset_detail", asset_id=asset_id))
    return redirect(url_for("assets.list_assets"))


@assets_bp.route("/assets/<int:asset_id>/scan", methods=["POST"])
@roles_required("admin", "analyst")
def trigger_scan(asset_id: int):
    db = get_session()
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(getattr(g, "current_user", None), asset):
        return _deny_access()

    if request.form.get("confirm_authorized") != "yes":
        flash("Please confirm you are authorized to scan this endpoint before running a scan.", "error")
        return redirect(url_for("assets.asset_detail", asset_id=asset.id))

    user = getattr(g, "current_user", None)
    rate_key = f"user:{user.id}" if user else f"ip:{request.remote_addr}"
    limiter = getattr(current_app, "scan_rate_limiter", None)
    if limiter is not None:
        allowed, retry_after = limiter.check_and_record(rate_key)
        if not allowed:
            flash(
                f"Scan rate limit reached ({limiter.max_scans}/minute). Try again in {retry_after}s.",
                "warning",
            )
            return redirect(url_for("assets.asset_detail", asset_id=asset.id))

    run_hybrid = request.form.get("run_hybrid_probe", "yes") == "yes"
    openssl_bin = resolve_openssl_binary()
    policy = TargetPolicy.from_config(current_app.config)

    asset_lock = get_asset_scan_lock(asset.id)
    if not asset_lock.acquire(blocking=False):
        flash("A scan for this asset is already in progress. Please wait for it to finish.", "warning")
        return redirect(url_for("assets.asset_detail", asset_id=asset.id))

    try:
        scan = run_asset_scan(
            db,
            asset,
            tls_timeout=current_app.config["TLS_TIMEOUT_SECONDS"],
            openssl_timeout=current_app.config["OPENSSL_TIMEOUT_SECONDS"],
            openssl_bin=openssl_bin,
            target_group=current_app.config["HYBRID_TARGET_GROUP"],
            run_hybrid_probe=run_hybrid,
            app_version=current_app.config["APP_VERSION"],
            target_policy=policy,
        )
    except ValidationError as exc:
        flash(f"Scan blocked by validation/target policy: {exc.message}", "error")
        return redirect(url_for("assets.asset_detail", asset_id=asset.id))
    except SQLAlchemyError:
        flash("Scan execution failed to persist results due to a database error.", "error")
        return redirect(url_for("assets.asset_detail", asset_id=asset.id))
    finally:
        asset_lock.release()

    if scan.tls_success:
        flash(f"Scan #{scan.id} completed: {scan.summary_label}.", "success")
    else:
        flash(f"Scan #{scan.id} recorded failure: {scan.error_details}", "warning")
    return redirect(url_for("assets.scan_detail", scan_id=scan.id))


@assets_bp.route("/scans/<int:scan_id>")
@login_required
def scan_detail(scan_id: int):
    db = get_session()
    scan = (
        db.query(ScanResult)
        .options(joinedload(ScanResult.asset), joinedload(ScanResult.findings))
        .filter(ScanResult.id == scan_id)
        .first()
    )
    if not scan:
        return render_template("error.html", message="Scan record not found."), 404
    if not can_access_asset(getattr(g, "current_user", None), scan.asset):
        return _deny_access()

    hndl = asset_hndl(scan.asset)
    recs = generate_recommendations(scan_to_dict(scan), hndl)
    return render_template(
        "scan_detail.html",
        scan=scan,
        asset=scan.asset,
        hndl=hndl,
        recommendations=recs,
    )


@assets_bp.route("/assets/<int:asset_id>/compare")
@login_required
def compare_asset_scans(asset_id: int):
    db = get_session()
    asset = (
        db.query(Asset)
        .options(joinedload(Asset.scans).joinedload(ScanResult.findings))
        .filter(Asset.id == asset_id)
        .first()
    )
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(getattr(g, "current_user", None), asset):
        return _deny_access()

    if len(asset.scans) < 2:
        flash("At least two scans for this asset are required to compare history.", "warning")
        return redirect(url_for("assets.asset_detail", asset_id=asset.id))

    baseline_id = request.args.get("baseline_id", type=int)
    target_id = request.args.get("target_id", type=int)

    scan_map = {s.id: s for s in asset.scans}
    if baseline_id not in scan_map or target_id not in scan_map:
        target_scan = asset.scans[0]
        baseline_scan = asset.scans[1]
    else:
        baseline_scan = scan_map[baseline_id]
        target_scan = scan_map[target_id]

    comparison = compare_scans(scan_to_dict(baseline_scan), scan_to_dict(target_scan))
    return render_template(
        "scan_compare.html",
        asset=asset,
        baseline_scan=baseline_scan,
        target_scan=target_scan,
        comparison=comparison,
    )


@assets_bp.route("/hndl", methods=["GET", "POST"])
@login_required
def hndl_calculator():
    db = get_session()
    user = getattr(g, "current_user", None)
    assets = [a for a in db.query(Asset).order_by(Asset.name.asc()).all() if can_access_asset(user, a)]
    asset_summaries = [{"asset": a, "hndl": asset_hndl(a)} for a in assets]

    values = {
        "x_years": request.form.get("x_years", "7"),
        "y_years": request.form.get("y_years", "3"),
        "z_years": request.form.get("z_years", "10"),
        "data_sensitivity": request.form.get("data_sensitivity", "high"),
        "environment": request.form.get("environment", "production"),
    }

    result = None
    try:
        x = validate_years(values["x_years"], "Data confidentiality lifetime (X)", min_val=0.0, max_val=100.0)
        y = validate_years(values["y_years"], "Estimated migration time (Y)", min_val=0.0, max_val=100.0)
        z = validate_years(values["z_years"], "Assumed quantum threat horizon (Z)", min_val=0.1, max_val=100.0)
        sens = validate_enum(values["data_sensitivity"].lower(), ALLOWED_SENSITIVITIES, "Data Sensitivity")
        env = validate_enum(values["environment"].lower(), ALLOWED_ENVIRONMENTS, "Environment")
        result = calculate_hndl(x, y, z, data_sensitivity=sens, environment=env)
    except ValidationError as exc:
        if request.method == "POST":
            flash(exc.message, "error")

    return render_template(
        "hndl_calculator.html",
        values=values,
        result=result,
        asset_summaries=asset_summaries,
        environments=ALLOWED_ENVIRONMENTS,
        sensitivities=ALLOWED_SENSITIVITIES,
        formula_explanation=FORMULA_EXPLANATION,
        disclaimer=DISCLAIMER,
    )
