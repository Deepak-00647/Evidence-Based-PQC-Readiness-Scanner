"""Migration action workflow service with relational validation and rollback safety."""

from __future__ import annotations

from datetime import date, datetime
from sqlalchemy.orm import Session

from core.validation import (
    ALLOWED_ACTION_STATUSES,
    ALLOWED_PRIORITIES,
    ValidationError,
    validate_enum,
    validate_optional_text,
    validate_required_text,
)
from storage.database import commit_with_rollback
from storage.models import Asset, MigrationAction, ScanResult


def parse_target_date(raw_date: str | None) -> date | None:
    cleaned = (raw_date or "").strip()
    if not cleaned:
        return None
    try:
        return datetime.strptime(cleaned, "%Y-%m-%d").date()
    except ValueError as exc:
        raise ValidationError("Target date must be in YYYY-MM-DD format.", field="target_date") from exc


def create_migration_action(
    db: Session,
    *,
    asset_id: int,
    scan_id: int | None,
    recommendation: str,
    evidence_source: str,
    priority: str,
    owner: str,
    target_date_raw: str | None,
    status: str = "Open",
    notes: str = "",
) -> MigrationAction:
    """Validate relational integrity and persist a new MigrationAction."""
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise ValidationError("Referenced asset does not exist.", field="asset_id")

    validated_scan_id: int | None = None
    if scan_id is not None:
        scan = db.query(ScanResult).filter(ScanResult.id == scan_id).first()
        if not scan:
            raise ValidationError("Referenced scan record does not exist.", field="scan_id")
        if scan.asset_id != asset.id:
            raise ValidationError(
                "Referenced scan record does not belong to the selected asset.",
                field="scan_id",
            )
        validated_scan_id = scan.id

    rec = validate_required_text(recommendation, "Recommendation", max_len=1000)
    evid = validate_required_text(evidence_source, "Evidence / source finding", max_len=1000)
    prio = validate_enum(priority.lower(), ALLOWED_PRIORITIES, "Priority")
    own = validate_required_text(owner, "Owner", max_len=120)
    stat = validate_enum(status, ALLOWED_ACTION_STATUSES, "Status")
    t_date = parse_target_date(target_date_raw)
    clean_notes = validate_optional_text(notes, "Notes", max_len=2000)

    action = MigrationAction(
        asset_id=asset.id,
        scan_id=validated_scan_id,
        recommendation=rec,
        evidence_source=evid,
        priority=prio,
        owner=own,
        target_date=t_date,
        status=stat,
        notes=clean_notes,
    )
    db.add(action)
    commit_with_rollback(db)
    db.refresh(action)
    return action


def update_migration_action(
    db: Session,
    action: MigrationAction,
    *,
    status: str,
    priority: str,
    owner: str,
    target_date_raw: str | None,
    notes: str,
) -> MigrationAction:
    """Update status, priority, owner, target date, and notes of an existing action."""
    action.status = validate_enum(status, ALLOWED_ACTION_STATUSES, "Status")
    action.priority = validate_enum(priority.lower(), ALLOWED_PRIORITIES, "Priority")
    action.owner = validate_required_text(owner, "Owner", max_len=120)
    action.target_date = parse_target_date(target_date_raw)
    action.notes = validate_optional_text(notes, "Notes", max_len=2000)
    commit_with_rollback(db)
    db.refresh(action)
    return action
