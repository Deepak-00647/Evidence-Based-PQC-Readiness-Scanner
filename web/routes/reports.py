"""PDF audit report downloads and OpenSSL tooling diagnostics routes."""

from __future__ import annotations

import os
from datetime import datetime, timezone

from flask import Blueprint, Response, current_app, g, render_template
from sqlalchemy.orm import joinedload

from config import resolve_openssl_binary
from core.security import can_access_asset, login_required
from reporting.pdf_report import build_audit_pdf
from scanning.hybrid_probe import inspect_openssl_capabilities
from storage.database import get_session
from storage.models import Asset, ScanResult

reports_bp = Blueprint("reports", __name__)


@reports_bp.route("/reports/pdf")
@login_required
def download_full_report():
    db = get_session()
    user = getattr(g, "current_user", None)
    all_assets = (
        db.query(Asset)
        .options(
            joinedload(Asset.scans).joinedload(ScanResult.findings),
            joinedload(Asset.actions),
            joinedload(Asset.risk_assessments),
            joinedload(Asset.alerts),
            joinedload(Asset.monitoring_schedule),
        )
        .order_by(Asset.name.asc())
        .all()
    )
    assets = [a for a in all_assets if can_access_asset(user, a)]
    pdf_bytes = build_audit_pdf(
        assets,
        app_version=current_app.config["APP_VERSION"],
        scope_title="QuantumAudit Full Scope PQC Readiness & HNDL Assessment Report",
    )
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=quantumaudit_report_{stamp}.pdf"},
    )


@reports_bp.route("/assets/<int:asset_id>/report.pdf")
@login_required
def download_asset_report(asset_id: int):
    db = get_session()
    asset = (
        db.query(Asset)
        .options(
            joinedload(Asset.scans).joinedload(ScanResult.findings),
            joinedload(Asset.actions),
            joinedload(Asset.risk_assessments),
            joinedload(Asset.alerts),
            joinedload(Asset.monitoring_schedule),
        )
        .filter(Asset.id == asset_id)
        .first()
    )
    if not asset:
        return render_template("error.html", message="Asset not found."), 404
    if not can_access_asset(getattr(g, "current_user", None), asset):
        return (
            render_template(
                "error.html",
                message="Access denied: you do not have permission to export this asset report.",
            ),
            403,
        )

    pdf_bytes = build_audit_pdf(
        [asset],
        app_version=current_app.config["APP_VERSION"],
        scope_title=f"QuantumAudit Endpoint Assessment — {asset.name}",
    )
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=quantumaudit_asset_{asset.id}.pdf"},
    )


@reports_bp.route("/tools")
@login_required
def tools_status():
    configured_env = os.getenv("QUANTUM_AUDIT_OPENSSL_BIN")
    resolved_bin = resolve_openssl_binary()
    caps = inspect_openssl_capabilities(
        resolved_bin,
        target_group=current_app.config["HYBRID_TARGET_GROUP"],
        timeout=4.0,
    )
    return render_template(
        "tools_status.html",
        configured_env=configured_env,
        resolved_bin=resolved_bin,
        caps=caps,
        app_version=current_app.config["APP_VERSION"],
    )
