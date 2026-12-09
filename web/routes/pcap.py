"""PCAP upload and limited TLS handshake inspection routes."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import joinedload

from assessment.pcap_analyzer import analyze_pcap_file
from core.security import can_access_asset, can_access_pcap, login_required, roles_required
from core.validation import ValidationError, validate_pcap_filename
from storage.database import commit_with_rollback, get_session
from storage.models import Asset, PcapAnalysis

pcap_bp = Blueprint("pcap", __name__)

SAMPLE_FILES = {
    "sample_tls13_classical.pcap": "Synthetic TLS 1.3 handshake (ClientHello split across 2 TCP segments + classical X25519 ServerHello)",
    "sample_incomplete_capture.pcap": "Synthetic incomplete capture (ClientHello advertising X25519MLKEM768 with missing ServerHello)",
}

# Standard PCAP (nanosecond/microsecond LE/BE) and PCAPNG Section Header magic headers
VALID_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\x3c\x4d\x2b",
    b"\x0a\x0d\x0d\x0a",
}


def _has_valid_capture_header(file_path: Path) -> bool:
    try:
        with file_path.open("rb") as fh:
            header = fh.read(4)
        return header in VALID_PCAP_MAGICS
    except OSError:
        return False


def _persist_pcap_result(
    filename: str,
    size_bytes: int,
    result,
    *,
    asset_id: int | None = None,
    uploaded_by_user_id: int | None = None,
) -> PcapAnalysis:
    db = get_session()
    record = PcapAnalysis(
        asset_id=asset_id,
        uploaded_by_user_id=uploaded_by_user_id,
        filename=filename,
        file_size_bytes=size_bytes,
        parse_status=result.parse_status,
        packet_count=result.packet_count,
        tcp_stream_count=result.tcp_stream_count,
        client_hellos_json=json.dumps(result.client_hellos),
        server_hellos_json=json.dumps(result.server_hellos),
        completeness_notes=result.completeness_notes,
        limitations=result.limitations,
        error_message=result.error_message,
    )
    db.add(record)
    commit_with_rollback(db)
    db.refresh(record)
    return record


@pcap_bp.route("/pcap")
@login_required
def index():
    db = get_session()
    user = getattr(g, "current_user", None)
    all_analyses = (
        db.query(PcapAnalysis)
        .options(joinedload(PcapAnalysis.asset))
        .order_by(PcapAnalysis.uploaded_at.desc())
        .limit(40)
        .all()
    )
    analyses = [rec for rec in all_analyses if can_access_pcap(user, rec)][:20]
    assets = [a for a in db.query(Asset).order_by(Asset.name.asc()).all() if can_access_asset(user, a)]
    sample_dir = Path(current_app.root_path) / "sample_data"
    available_samples = [
        {
            "filename": fname,
            "description": desc,
            "exists": (sample_dir / fname).is_file(),
        }
        for fname, desc in SAMPLE_FILES.items()
    ]
    return render_template(
        "pcap_upload.html",
        analyses=analyses,
        assets=assets,
        samples=available_samples,
        max_mb=round(current_app.config["MAX_PCAP_BYTES"] / (1024 * 1024), 1),
    )


@pcap_bp.route("/pcap/upload", methods=["POST"])
@roles_required("admin", "analyst")
def upload_pcap():
    uploaded = request.files.get("pcap_file")
    asset_id = request.form.get("asset_id", type=int) or None
    user = getattr(g, "current_user", None)

    if asset_id is not None:
        db = get_session()
        linked_asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if linked_asset is None:
            flash("Selected linked asset does not exist.", "error")
            return redirect(url_for("pcap.index"))
        if not can_access_asset(user, linked_asset):
            return (
                render_template(
                    "error.html",
                    message="Access denied: you cannot link captures to another user's asset.",
                ),
                403,
            )

    if not uploaded:
        flash("No capture file was provided.", "error")
        return redirect(url_for("pcap.index"))

    try:
        clean_name = validate_pcap_filename(uploaded.filename)
    except ValidationError as exc:
        flash(exc.message, "error")
        return redirect(url_for("pcap.index"))

    upload_dir = Path(current_app.config["UPLOAD_DIR"]).resolve()
    upload_dir.mkdir(parents=True, exist_ok=True)
    temp_path = (upload_dir / f"{uuid.uuid4().hex}_{clean_name}").resolve()
    if temp_path.parent != upload_dir:
        flash("Invalid upload destination.", "error")
        return redirect(url_for("pcap.index"))

    try:
        uploaded.save(temp_path)
        size_bytes = temp_path.stat().st_size
        max_bytes = current_app.config["MAX_PCAP_BYTES"]
        if size_bytes == 0:
            flash("Uploaded capture file is empty (0 bytes).", "error")
            return redirect(url_for("pcap.index"))
        if size_bytes > max_bytes:
            flash(
                f"Capture file exceeds the {round(max_bytes / (1024 * 1024), 1)} MB limit.",
                "error",
            )
            return redirect(url_for("pcap.index"))
        if not _has_valid_capture_header(temp_path):
            flash(
                "Invalid capture header: uploaded file is not a recognized PCAP or PCAPNG file.",
                "error",
            )
            return redirect(url_for("pcap.index"))

        result = analyze_pcap_file(temp_path)
    finally:
        # Remove uploaded capture immediately after inspection so traffic files are not retained.
        if temp_path.exists():
            temp_path.unlink(missing_ok=True)

    try:
        record = _persist_pcap_result(
            clean_name,
            size_bytes,
            result,
            asset_id=asset_id,
            uploaded_by_user_id=user.id if user else None,
        )
    except SQLAlchemyError:
        flash("Could not store PCAP analysis due to a database error.", "error")
        return redirect(url_for("pcap.index"))

    if record.parse_status == "Malformed / Error":
        flash(f"PCAP parser could not decode '{clean_name}': {record.error_message}", "warning")
    else:
        flash(f"Analyzed '{clean_name}' ({record.parse_status}).", "success")
    return redirect(url_for("pcap.detail", analysis_id=record.id))


@pcap_bp.route("/pcap/analyze-sample/<sample_name>", methods=["POST"])
@roles_required("admin", "analyst")
def analyze_sample(sample_name: str):
    if sample_name not in SAMPLE_FILES:
        flash("Unknown sample capture requested.", "error")
        return redirect(url_for("pcap.index"))

    sample_path = Path(current_app.root_path) / "sample_data" / sample_name
    if not sample_path.is_file():
        flash(f"Sample file '{sample_name}' is not present on disk.", "error")
        return redirect(url_for("pcap.index"))

    user = getattr(g, "current_user", None)
    result = analyze_pcap_file(sample_path)
    try:
        record = _persist_pcap_result(
            sample_name,
            sample_path.stat().st_size,
            result,
            uploaded_by_user_id=user.id if user else None,
        )
    except SQLAlchemyError:
        flash("Could not store sample PCAP analysis due to a database error.", "error")
        return redirect(url_for("pcap.index"))

    flash(f"Analyzed synthetic sample '{sample_name}' ({record.parse_status}).", "info")
    return redirect(url_for("pcap.detail", analysis_id=record.id))


@pcap_bp.route("/pcap/<int:analysis_id>")
@login_required
def detail(analysis_id: int):
    db = get_session()
    record = (
        db.query(PcapAnalysis)
        .options(joinedload(PcapAnalysis.asset))
        .filter(PcapAnalysis.id == analysis_id)
        .first()
    )
    if not record:
        return render_template("error.html", message="PCAP analysis record not found."), 404
    if not can_access_pcap(getattr(g, "current_user", None), record):
        return (
            render_template(
                "error.html",
                message="Access denied: you do not have permission to view this PCAP record.",
            ),
            403,
        )

    client_hellos = json.loads(record.client_hellos_json or "[]")
    server_hellos = json.loads(record.server_hellos_json or "[]")
    return render_template(
        "pcap_detail.html",
        record=record,
        client_hellos=client_hellos,
        server_hellos=server_hellos,
    )
