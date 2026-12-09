"""Migration action workflow and configuration template routes."""

from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import joinedload

from core.security import can_access_asset, login_required, roles_required, safe_redirect_target
from core.validation import ALLOWED_ACTION_STATUSES, ALLOWED_PRIORITIES, ValidationError
from migration.recommendations import CONFIG_TEMPLATES
from migration.service import create_migration_action, update_migration_action
from storage.database import commit_with_rollback, get_session
from storage.models import Asset, MigrationAction

actions_bp = Blueprint("actions", __name__)


@actions_bp.route("/actions")
@login_required
def list_actions():
    db = get_session()
    user = getattr(g, "current_user", None)
    status_filter = (request.args.get("status") or "").strip()

    query = db.query(MigrationAction).options(joinedload(MigrationAction.asset))
    if status_filter in ALLOWED_ACTION_STATUSES:
        query = query.filter(MigrationAction.status == status_filter)

    actions = [
        act for act in query.order_by(MigrationAction.created_at.desc()).all()
        if act.asset and can_access_asset(user, act.asset)
    ]
    assets = [a for a in db.query(Asset).order_by(Asset.name.asc()).all() if can_access_asset(user, a)]

    return render_template(
        "actions_list.html",
        actions=actions,
        assets=assets,
        status_filter=status_filter,
        statuses=ALLOWED_ACTION_STATUSES,
        priorities=ALLOWED_PRIORITIES,
        templates=CONFIG_TEMPLATES,
    )


@actions_bp.route("/actions/create", methods=["POST"])
@roles_required("admin", "analyst")
def create_action():
    db = get_session()
    user = getattr(g, "current_user", None)
    asset_id = request.form.get("asset_id", type=int)
    scan_id = request.form.get("scan_id", type=int)
    next_url = safe_redirect_target(request.form.get("next_url"), url_for("actions.list_actions"))

    asset = db.query(Asset).filter(Asset.id == asset_id).first() if asset_id else None
    if not asset:
        flash("Select a valid asset for the migration action.", "error")
        return redirect(next_url)
    if not can_access_asset(user, asset):
        return (
            render_template(
                "error.html",
                message="Access denied: you cannot create actions for another user's asset.",
            ),
            403,
        )

    try:
        create_migration_action(
            db,
            asset_id=asset.id,
            scan_id=scan_id,
            recommendation=request.form.get("recommendation", ""),
            evidence_source=request.form.get("evidence_source", ""),
            priority=request.form.get("priority", "medium"),
            owner=request.form.get("owner", asset.owner),
            target_date_raw=request.form.get("target_date"),
            status=request.form.get("status", "Open"),
            notes=request.form.get("notes", ""),
        )
        flash("Migration action created.", "success")
    except ValidationError as exc:
        flash(exc.message, "error")
    except SQLAlchemyError:
        flash("Could not save migration action due to a database error.", "error")

    return redirect(next_url)


@actions_bp.route("/actions/<int:action_id>/update", methods=["POST"])
@roles_required("admin", "analyst")
def update_action(action_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    action = (
        db.query(MigrationAction)
        .options(joinedload(MigrationAction.asset))
        .filter(MigrationAction.id == action_id)
        .first()
    )
    next_url = safe_redirect_target(request.form.get("next_url"), url_for("actions.list_actions"))
    if not action:
        flash("Migration action not found.", "error")
        return redirect(next_url)
    if not action.asset or not can_access_asset(user, action.asset):
        return (
            render_template(
                "error.html",
                message="Access denied: you cannot modify another user's migration action.",
            ),
            403,
        )

    try:
        update_migration_action(
            db,
            action,
            status=request.form.get("status", action.status),
            priority=request.form.get("priority", action.priority),
            owner=request.form.get("owner", action.owner),
            target_date_raw=request.form.get("target_date"),
            notes=request.form.get("notes", ""),
        )
        flash(f"Updated migration action #{action.id} ({action.status}).", "success")
    except ValidationError as exc:
        flash(exc.message, "error")
    except SQLAlchemyError:
        flash("Could not update migration action due to a database error.", "error")

    return redirect(next_url)


@actions_bp.route("/actions/<int:action_id>/delete", methods=["POST"])
@roles_required("admin", "analyst")
def delete_action(action_id: int):
    db = get_session()
    user = getattr(g, "current_user", None)
    action = (
        db.query(MigrationAction)
        .options(joinedload(MigrationAction.asset))
        .filter(MigrationAction.id == action_id)
        .first()
    )
    next_url = safe_redirect_target(request.form.get("next_url"), url_for("actions.list_actions"))
    if not action:
        flash("Migration action not found.", "error")
        return redirect(next_url)
    if not action.asset or not can_access_asset(user, action.asset):
        return (
            render_template(
                "error.html",
                message="Access denied: you cannot delete another user's migration action.",
            ),
            403,
        )

    try:
        db.delete(action)
        commit_with_rollback(db)
        flash("Migration action deleted.", "success")
    except SQLAlchemyError:
        flash("Could not delete migration action due to a database error.", "error")
    return redirect(next_url)
