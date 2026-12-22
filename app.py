"""Flask application factory and entrypoint for QuantumAudit."""

from __future__ import annotations

import logging
import os

from flask import Flask, render_template

from config import Config, get_or_create_secret_key
from core.logging_config import configure_logging
from core.security import hash_password, register_security_hooks, validate_password, validate_username
from core.target_policy import ScanRateLimiter
from core.validation import ValidationError
from monitoring.scheduler import MonitoringSchedulerService
from storage.database import commit_with_rollback, get_session, init_db, shutdown_session
from storage.models import User
from web.routes.actions import actions_bp
from web.routes.alerts import alerts_bp
from web.routes.assets import assets_bp
from web.routes.auth import auth_bp
from web.routes.dashboard import dashboard_bp
from web.routes.lab import lab_bp
from web.routes.monitoring import monitoring_bp
from web.routes.pcap import pcap_bp
from web.routes.reports import reports_bp
from web.routes.risk import risk_bp

logger = logging.getLogger("quantumaudit.app")


def _bootstrap_admin_from_env() -> None:
    """Optionally create the first admin account from env vars when DB has no users."""
    raw_user = (os.getenv("QUANTUM_AUDIT_ADMIN_USER") or "").strip()
    raw_pass = os.getenv("QUANTUM_AUDIT_ADMIN_PASSWORD") or ""
    if not raw_user or not raw_pass:
        return

    db = get_session()
    try:
        if db.query(User.id).first() is not None:
            return
        username = validate_username(raw_user)
        password = validate_password(raw_pass)
        db.add(User(username=username, password_hash=hash_password(password), role="admin", is_active=True))
        commit_with_rollback(db)
        logger.info("Bootstrapped initial admin user '%s' from environment configuration.", username)
    except ValidationError as exc:
        logger.warning("Skipped env admin bootstrap due to validation error: %s", exc.message)
    finally:
        shutdown_session()


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the QuantumAudit Flask application."""
    configure_logging()

    app = Flask(
        __name__,
        template_folder="web/templates",
        static_folder="web/static",
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    app.config["INSTANCE_DIR"].mkdir(parents=True, exist_ok=True)
    app.config["UPLOAD_DIR"].mkdir(parents=True, exist_ok=True)

    # Ensure SECRET_KEY is derived/persisted for custom INSTANCE_DIR if not explicitly overridden
    if not (test_config and "SECRET_KEY" in test_config):
        app.config["SECRET_KEY"] = get_or_create_secret_key(app.config["INSTANCE_DIR"])

    init_db(app.config["DATABASE_URL"])
    _bootstrap_admin_from_env()
    app.teardown_appcontext(shutdown_session)

    app.scan_rate_limiter = ScanRateLimiter(app.config.get("MAX_SCANS_PER_MINUTE", 15))
    if app.config.get("ENV_MODE") == "production":
        if app.config.get("DEBUG"):
            logger.warning("DEBUG is enabled while QUANTUM_AUDIT_ENV=production.")
        if not app.config.get("AUTH_ENABLED", True):
            logger.warning("AUTH_ENABLED is false while QUANTUM_AUDIT_ENV=production.")
        if not app.config.get("SESSION_COOKIE_SECURE"):
            logger.warning("SESSION_COOKIE_SECURE is false; use HTTPS in production.")

    register_security_hooks(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(assets_bp)
    app.register_blueprint(actions_bp)
    app.register_blueprint(monitoring_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(risk_bp)
    app.register_blueprint(lab_bp)
    app.register_blueprint(pcap_bp)
    app.register_blueprint(reports_bp)

    # Start single-instance background monitoring scheduler (reloader-safe, skipped during unit tests)
    scheduler_service = MonitoringSchedulerService(
        app.config,
        rate_limiter=app.scan_rate_limiter,
        lock_dir=app.config["INSTANCE_DIR"],
    )
    app.monitoring_scheduler = scheduler_service
    should_start_scheduler = (
        app.config.get("SCHEDULER_ENABLED", True)
        and not app.config.get("TESTING", False)
        and (not app.config.get("DEBUG", False) or os.environ.get("WERKZEUG_RUN_MAIN") == "true")
    )
    if should_start_scheduler:
        scheduler_service.start(run_immediately_on_start=True)

    @app.errorhandler(403)
    def forbidden(error):
        msg = getattr(error, "description", None) or "Access denied or invalid security token."
        return render_template("error.html", message=msg), 403

    @app.errorhandler(413)
    def request_entity_too_large(error):
        return (
            render_template(
                "error.html",
                message="Uploaded file exceeds the maximum allowed size limit.",
            ),
            413,
        )

    @app.errorhandler(404)
    def not_found(error):
        return render_template("error.html", message="The requested page was not found."), 404

    @app.errorhandler(500)
    def internal_error(error):
        logger.exception("Unhandled internal error")
        return (
            render_template(
                "error.html",
                message="An unexpected internal error occurred. Check application logs for details.",
            ),
            500,
        )

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(
        host=application.config["HOST"],
        port=application.config["PORT"],
        debug=application.config["DEBUG"],
    )
