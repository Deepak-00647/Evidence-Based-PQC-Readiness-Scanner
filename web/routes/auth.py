"""Authentication, initial setup, and role-based user management routes."""

from __future__ import annotations

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy.exc import SQLAlchemyError

from core.security import (
    ALLOWED_ROLES,
    hash_password,
    login_required,
    roles_required,
    safe_redirect_target,
    validate_password,
    validate_username,
    verify_password,
)
from core.validation import ValidationError, validate_enum
from storage.database import commit_with_rollback, get_session
from storage.models import User

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


@auth_bp.route("/setup", methods=["GET", "POST"])
def setup():
    """First-run initial administrator account creation when users table is empty."""
    db = get_session()
    if db.query(User.id).first() is not None:
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        try:
            username = validate_username(request.form.get("username"))
            password = validate_password(request.form.get("password"))
            confirm = request.form.get("confirm_password") or ""
            if password != confirm:
                raise ValidationError("Password and confirmation do not match.", field="confirm_password")

            admin = User(
                username=username,
                password_hash=hash_password(password),
                role="admin",
                is_active=True,
            )
            db.add(admin)
            commit_with_rollback(db)
        except ValidationError as exc:
            flash(exc.message, "error")
            return render_template("auth_setup.html", form_data=request.form), 400
        except SQLAlchemyError:
            flash("Could not create administrator account due to a database error.", "error")
            return render_template("auth_setup.html", form_data=request.form), 500

        session.clear()
        session.permanent = True
        session["user_id"] = admin.id
        flash(f"Administrator account '{admin.username}' created and signed in.", "success")
        return redirect(url_for("dashboard.index"))

    return render_template("auth_setup.html", form_data={})


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user and prevent session fixation."""
    db = get_session()
    if db.query(User.id).first() is None:
        return redirect(url_for("auth.setup"))

    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("dashboard.index"))

    next_arg = request.args.get("next") or request.form.get("next")

    if request.method == "POST":
        raw_user = (request.form.get("username") or "").strip().lower()
        raw_pass = request.form.get("password") or ""
        user = db.query(User).filter(User.username == raw_user).first()

        if user is None or not user.is_active or not verify_password(user.password_hash, raw_pass):
            flash("Invalid username or password, or account is inactive.", "error")
            return render_template("auth_login.html", next_url=next_arg, username=raw_user), 401

        session.clear()
        session.permanent = True
        session["user_id"] = user.id
        flash(f"Signed in as {user.username} ({user.role}).", "success")
        target = safe_redirect_target(next_arg, url_for("dashboard.index"))
        return redirect(target)

    return render_template("auth_login.html", next_url=next_arg, username="")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Clear user session safely."""
    session.clear()
    flash("You have been signed out.", "info")
    if current_app.config.get("AUTH_ENABLED", True):
        return redirect(url_for("auth.login"))
    return redirect(url_for("dashboard.index"))


@auth_bp.route("/users", methods=["GET", "POST"])
@roles_required("admin")
def manage_users():
    """Admin-only user management for creating analyst/viewer/admin accounts."""
    db = get_session()
    if request.method == "POST":
        try:
            username = validate_username(request.form.get("username"))
            password = validate_password(request.form.get("password"))
            role = validate_enum((request.form.get("role") or "").lower(), ALLOWED_ROLES, "Role")

            if db.query(User.id).filter(User.username == username).first() is not None:
                raise ValidationError(f"Username '{username}' already exists.", field="username")

            user = User(
                username=username,
                password_hash=hash_password(password),
                role=role,
                is_active=True,
            )
            db.add(user)
            commit_with_rollback(db)
            flash(f"Created user '{user.username}' with role '{user.role}'.", "success")
            return redirect(url_for("auth.manage_users"))
        except ValidationError as exc:
            flash(exc.message, "error")
        except SQLAlchemyError:
            flash("Database error while creating user.", "error")

    users = db.query(User).order_by(User.created_at.asc()).all()
    return render_template("auth_users.html", users=users, roles=ALLOWED_ROLES)


@auth_bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@roles_required("admin")
def toggle_user(user_id: int):
    """Enable or disable a user account (prevents self-lockout)."""
    db = get_session()
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        flash("User not found.", "error")
        return redirect(url_for("auth.manage_users"))

    if g.current_user and target.id == g.current_user.id:
        flash("You cannot deactivate your own currently signed-in administrator account.", "error")
        return redirect(url_for("auth.manage_users"))

    try:
        target.is_active = not target.is_active
        commit_with_rollback(db)
        state = "activated" if target.is_active else "deactivated"
        flash(f"Account '{target.username}' {state}.", "success")
    except SQLAlchemyError:
        flash("Database error while updating user status.", "error")
    return redirect(url_for("auth.manage_users"))
