"""Application security helpers: CSRF protection, safe redirects, RBAC, and security headers."""

from __future__ import annotations

import hmac
import re
import secrets
from functools import wraps
from urllib.parse import urlparse

from flask import (
    Flask,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from core.validation import ValidationError
from storage.database import get_session

ALLOWED_ROLES = ("admin", "analyst", "viewer")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,40}$")


def hash_password(password: str) -> str:
    """Hash a user password using Werkzeug's strong salted password hash."""
    return generate_password_hash(password)


def verify_password(password_hash: str, candidate: str) -> bool:
    """Verify candidate password against stored hash."""
    return check_password_hash(password_hash, candidate)


def validate_username(raw: str | None) -> str:
    username = (raw or "").strip()
    if not USERNAME_RE.match(username):
        raise ValidationError(
            "Username must be 3-40 characters (letters, digits, '.', '_', or '-').",
            field="username",
        )
    return username.lower()


def validate_password(raw: str | None) -> str:
    pw = raw or ""
    if len(pw) < 10:
        raise ValidationError("Password must be at least 10 characters long.", field="password")
    if len(pw) > 128:
        raise ValidationError("Password must be at most 128 characters.", field="password")
    if pw.strip() != pw or not any(ch.isalpha() for ch in pw) or not any(ch.isdigit() for ch in pw):
        raise ValidationError(
            "Password must contain at least one letter, one digit, and no leading/trailing spaces.",
            field="password",
        )
    return pw


def is_safe_redirect_url(target: str | None) -> bool:
    """Return True only for safe local relative URLs (blocks open redirects)."""
    if not target:
        return False
    cleaned = target.strip()
    if "\\" in cleaned or any(ord(ch) < 32 for ch in cleaned):
        return False
    parsed = urlparse(cleaned)
    if parsed.scheme or parsed.netloc:
        return False
    return cleaned.startswith("/") and not cleaned.startswith("//")


def safe_redirect_target(target: str | None, fallback: str) -> str:
    """Return target if it is a safe relative path; otherwise return fallback."""
    if is_safe_redirect_url(target):
        return str(target).strip()
    return fallback


def generate_csrf_token() -> str:
    """Return or initialize the per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(submitted: str | None) -> bool:
    expected = session.get("_csrf_token")
    if not expected or not submitted:
        return False
    return hmac.compare_digest(str(expected), str(submitted))


def load_current_user():
    """Load the authenticated active user into flask.g for the current request."""
    from storage.models import User

    g.current_user = None
    db = get_session()
    g.has_users = db.query(User.id).first() is not None
    uid = session.get("user_id")
    if uid is not None:
        user = db.query(User).filter(User.id == uid, User.is_active.is_(True)).first()
        if user is not None:
            g.current_user = user
        else:
            session.pop("user_id", None)
    return g.current_user


def login_required(view):
    """Require an authenticated user when AUTH_ENABLED is true."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_app.config.get("AUTH_ENABLED", True):
            return view(*args, **kwargs)

        if not getattr(g, "has_users", True):
            flash("Create the initial administrator account to secure QuantumAudit.", "info")
            return redirect(url_for("auth.setup"))

        if getattr(g, "current_user", None) is None:
            next_target = request.full_path.rstrip("?")
            flash("Please sign in to access QuantumAudit.", "info")
            if is_safe_redirect_url(next_target):
                return redirect(url_for("auth.login", next=next_target))
            return redirect(url_for("auth.login"))

        return view(*args, **kwargs)

    return wrapped


def roles_required(*roles: str):
    """Require an authenticated user holding one of the specified roles."""

    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if not current_app.config.get("AUTH_ENABLED", True):
                return view(*args, **kwargs)
            user = getattr(g, "current_user", None)
            if user is None or user.role not in roles:
                return (
                    render_template(
                        "error.html",
                        message="Access denied: your account role does not permit this operation.",
                    ),
                    403,
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator


def can_access_asset(user, asset) -> bool:
    """Enforce multi-user isolation: admins and read-only viewers see all; analysts only own or demo assets."""
    if not current_app.config.get("AUTH_ENABLED", True):
        return True
    if user is None:
        return False
    if user.role in {"admin", "viewer"}:
        return True
    if getattr(asset, "is_demo_sample", False):
        return True
    return asset.created_by_user_id == user.id


def can_access_pcap(user, pcap) -> bool:
    """Enforce multi-user isolation on uploaded PCAP analysis records."""
    if not current_app.config.get("AUTH_ENABLED", True):
        return True
    if user is None:
        return False
    if user.role in {"admin", "viewer"}:
        return True
    if pcap.uploaded_by_user_id == user.id:
        return True
    if pcap.asset is not None and can_access_asset(user, pcap.asset):
        return True
    return False


def register_security_hooks(app: Flask) -> None:
    """Register session user loading, CSRF verification, and HTTP security headers."""
    app.jinja_env.globals["csrf_token"] = generate_csrf_token

    @app.before_request
    def _security_before_request():
        load_current_user()

        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and app.config.get(
            "CSRF_ENABLED", True
        ):
            submitted = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token")
            if not validate_csrf_token(submitted):
                abort(403, description="Invalid or missing CSRF token.")

    @app.after_request
    def _security_after_request(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'",
        )
        return response
