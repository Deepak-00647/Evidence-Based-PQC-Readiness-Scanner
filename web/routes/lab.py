"""Phase 5 routes: Controlled PQC Research and Hybrid Handshake Testing Laboratory."""

from __future__ import annotations

from flask import Blueprint, Response, current_app, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import joinedload

from config import resolve_openssl_binary
from core.security import can_access_asset, login_required, roles_required
from core.target_policy import TargetPolicy
from core.validation import ValidationError
from lab.comparison import compare_experiment_trials
from lab.profiles import LAB_PROFILES, MAX_PROFILES_PER_EXPERIMENT, MAX_TRIALS_PER_PROFILE
from lab.runner import inspect_lab_environment
from lab.service import can_access_experiment, run_lab_experiment, update_experiment_notes
from reporting.pdf_report import build_lab_experiment_pdf
from storage.database import get_session
from storage.models import Asset, LabExperiment

lab_bp = Blueprint("lab", __name__, url_prefix="/lab")


def _deny_lab_access():
    return (
        render_template(
            "error.html",
            message="Access denied: you do not have permission to access this PQC Lab experiment.",
        ),
        403,
    )


@lab_bp.route("")
@login_required
def index():
    db = get_session()
    user = getattr(g, "current_user", None)
    openssl_bin = resolve_openssl_binary()
    env_caps = inspect_lab_environment(openssl_bin, timeout=4.0)

    assets = [
        a
        for a in db.query(Asset).filter(Asset.is_demo_sample.is_(False)).order_by(Asset.name.asc()).all()
        if can_access_asset(user, a)
    ]
    all_exps = (
        db.query(LabExperiment)
        .options(joinedload(LabExperiment.asset), joinedload(LabExperiment.trials))
        .order_by(LabExperiment.created_at.desc(), LabExperiment.id.desc())
        .limit(40)
        .all()
    )
    experiments = [e for e in all_exps if can_access_experiment(user, e)]

    return render_template(
        "lab_index.html",
        env_caps=env_caps,
        profiles=LAB_PROFILES,
        max_profiles=MAX_PROFILES_PER_EXPERIMENT,
        max_trials=MAX_TRIALS_PER_PROFILE,
        assets=assets,
        experiments=experiments,
    )


@lab_bp.route("/run", methods=["POST"])
@roles_required("admin", "analyst")
def run_experiment():
    db = get_session()
    user = getattr(g, "current_user", None)

    if request.form.get("confirm_authorized") != "yes":
        flash("Confirm explicit authorization before running a controlled TLS/PQC lab experiment.", "error")
        return redirect(url_for("lab.index"))

    asset_id = request.form.get("asset_id", type=int)
    host_raw = request.form.get("host")
    port_raw = request.form.get("port") or "8443"
    title_raw = request.form.get("title") or "Controlled PQC Handshake Experiment"
    profile_keys = request.form.getlist("profiles")
    trials_raw = request.form.get("trials_per_profile") or "1"
    notes_raw = request.form.get("research_notes") or ""

    policy = TargetPolicy.from_config(current_app.config)
    openssl_bin = resolve_openssl_binary()
    limiter = getattr(current_app, "scan_rate_limiter", None)

    try:
        exp = run_lab_experiment(
            db,
            title_raw=title_raw,
            asset_id=asset_id,
            host_raw=host_raw,
            port_raw=port_raw,
            profile_keys=profile_keys,
            trials_raw=trials_raw,
            research_notes_raw=notes_raw,
            user=user,
            target_policy=policy,
            rate_limiter=limiter,
            openssl_bin=openssl_bin,
            openssl_timeout=float(current_app.config.get("OPENSSL_TIMEOUT_SECONDS", 8.0)),
        )
        flash(f"Experiment #{exp.id} completed ({exp.status}) with {len(exp.trials)} trial(s).", "success")
        return redirect(url_for("lab.experiment_detail", experiment_id=exp.id))
    except ValidationError as exc:
        flash(exc.message, "error")
        return redirect(url_for("lab.index"))
    except SQLAlchemyError:
        flash("Could not save experiment results due to a database error.", "error")
        return redirect(url_for("lab.index"))


@lab_bp.route("/experiments/<int:experiment_id>")
@login_required
def experiment_detail(experiment_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    exp = (
        db.query(LabExperiment)
        .options(joinedload(LabExperiment.asset), joinedload(LabExperiment.trials))
        .filter(LabExperiment.id == experiment_id)
        .first()
    )
    if not exp:
        return render_template("error.html", message="Lab experiment not found."), 404
    if not can_access_experiment(user, exp):
        return _deny_lab_access()

    comparison = compare_experiment_trials(exp.trials)
    return render_template(
        "lab_experiment_detail.html",
        experiment=exp,
        comparison=comparison,
    )


@lab_bp.route("/experiments/<int:experiment_id>/notes", methods=["POST"])
@roles_required("admin", "analyst")
def save_notes(experiment_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    exp = (
        db.query(LabExperiment)
        .options(joinedload(LabExperiment.asset))
        .filter(LabExperiment.id == experiment_id)
        .first()
    )
    if not exp:
        return render_template("error.html", message="Lab experiment not found."), 404
    if not can_access_experiment(user, exp):
        return _deny_lab_access()

    try:
        update_experiment_notes(db, exp, request.form.get("research_notes"))
        flash("Research observations updated (trial evidence remains immutable).", "success")
    except ValidationError as exc:
        flash(exc.message, "error")
    except SQLAlchemyError:
        flash("Could not save research observations due to a database error.", "error")

    return redirect(url_for("lab.experiment_detail", experiment_id=exp.id))


@lab_bp.route("/experiments/<int:experiment_id>/report.pdf")
@login_required
def export_experiment_pdf(experiment_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    exp = (
        db.query(LabExperiment)
        .options(joinedload(LabExperiment.asset), joinedload(LabExperiment.trials))
        .filter(LabExperiment.id == experiment_id)
        .first()
    )
    if not exp:
        return render_template("error.html", message="Lab experiment not found."), 404
    if not can_access_experiment(user, exp):
        return _deny_lab_access()

    pdf_bytes = build_lab_experiment_pdf(
        exp,
        app_version=current_app.config["APP_VERSION"],
    )
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f"attachment; filename=quantumaudit_lab_experiment_{exp.id}.pdf"
        },
    )
