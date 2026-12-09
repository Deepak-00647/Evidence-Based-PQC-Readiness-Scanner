"""Monitoring schedule management, validation, and human-friendly formatting."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from core.validation import ValidationError
from storage.database import commit_with_rollback
from storage.models import Asset, MonitoringSchedule, utcnow

PRESET_INTERVALS: tuple[tuple[int, str], ...] = (
    (360, "Every 6 hours"),
    (720, "Every 12 hours"),
    (1440, "Every 24 hours"),
    (10080, "Every 7 days"),
)

ALLOWED_SCHEDULE_STATUSES = ("Active", "Paused", "Disabled")


def format_interval(minutes: int) -> str:
    """Return human-readable label for a schedule interval in minutes."""
    for preset_min, label in PRESET_INTERVALS:
        if minutes == preset_min:
            return label
    if minutes % 1440 == 0:
        days = minutes // 1440
        return f"Every {days} day(s)"
    if minutes % 60 == 0:
        hours = minutes // 60
        return f"Every {hours} hour(s)"
    return f"Every {minutes} minute(s)"


def validate_interval_minutes(
    raw_value: str | int | None,
    *,
    min_minutes: int = 60,
    max_minutes: int = 43200,
) -> int:
    """Validate recurring schedule frequency in minutes within administrator limits."""
    if raw_value is None or str(raw_value).strip() == "":
        raise ValidationError("Scan frequency is required.", field="interval_minutes")
    try:
        minutes = int(str(raw_value).strip())
    except ValueError as exc:
        raise ValidationError("Scan frequency must be an integer number of minutes.", field="interval_minutes") from exc

    if minutes < min_minutes or minutes > max_minutes:
        raise ValidationError(
            f"Scan frequency must be between {min_minutes} and {max_minutes} minutes.",
            field="interval_minutes",
        )
    return minutes


def parse_next_run_at(raw_value: str | None) -> datetime | None:
    """Parse optional ISO-like UTC datetime string (YYYY-MM-DDTHH:MM) for next scheduled run."""
    cleaned = (raw_value or "").strip()
    if not cleaned:
        return None
    for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    raise ValidationError(
        "Next scheduled scan must use YYYY-MM-DDTHH:MM (UTC) format.",
        field="next_run_at",
    )


def configure_schedule(
    db: Session,
    asset: Asset,
    *,
    owner_user_id: int | None,
    interval_raw: str | int | None,
    run_hybrid_probe: bool = True,
    next_run_raw: str | None = None,
    run_immediately: bool = False,
    min_interval_minutes: int = 60,
    max_interval_minutes: int = 43200,
    max_schedules_per_user: int = 20,
) -> MonitoringSchedule:
    """Enable or update a persistent monitoring schedule for an authorized non-demo asset."""
    if asset.is_demo_sample:
        raise ValidationError(
            "Continuous monitoring cannot be enabled for [DEMO SAMPLE] fixture assets.",
            field="asset_id",
        )

    interval_minutes = validate_interval_minutes(
        interval_raw,
        min_minutes=min_interval_minutes,
        max_minutes=max_interval_minutes,
    )
    parsed_next = parse_next_run_at(next_run_raw)
    now = utcnow()

    schedule = db.query(MonitoringSchedule).filter(MonitoringSchedule.asset_id == asset.id).first()
    activating_new = schedule is None or schedule.status != "Active"

    if activating_new and owner_user_id is not None and max_schedules_per_user > 0:
        active_count = (
            db.query(MonitoringSchedule)
            .filter(
                MonitoringSchedule.owner_user_id == owner_user_id,
                MonitoringSchedule.status == "Active",
            )
            .count()
        )
        if active_count >= max_schedules_per_user:
            raise ValidationError(
                f"Active monitoring schedule limit reached ({max_schedules_per_user} per user).",
                field="interval_minutes",
            )

    if parsed_next is not None:
        next_run_at = parsed_next
    elif run_immediately:
        next_run_at = now
    else:
        next_run_at = now + timedelta(minutes=interval_minutes)

    if schedule is None:
        schedule = MonitoringSchedule(
            asset_id=asset.id,
            owner_user_id=owner_user_id,
            status="Active",
            interval_minutes=interval_minutes,
            run_hybrid_probe=bool(run_hybrid_probe),
            is_running=False,
            next_run_at=next_run_at,
        )
        db.add(schedule)
    else:
        if schedule.owner_user_id is None and owner_user_id is not None:
            schedule.owner_user_id = owner_user_id
        schedule.status = "Active"
        schedule.interval_minutes = interval_minutes
        schedule.run_hybrid_probe = bool(run_hybrid_probe)
        schedule.next_run_at = next_run_at

    commit_with_rollback(db)
    db.refresh(schedule)
    return schedule


def pause_schedule(db: Session, schedule: MonitoringSchedule) -> MonitoringSchedule:
    schedule.status = "Paused"
    commit_with_rollback(db)
    db.refresh(schedule)
    return schedule


def resume_schedule(db: Session, schedule: MonitoringSchedule) -> MonitoringSchedule:
    now = utcnow()
    schedule.status = "Active"
    next_run = schedule.next_run_at
    if next_run is not None and next_run.tzinfo is None:
        next_run = next_run.replace(tzinfo=timezone.utc)
    if next_run is None or next_run < now:
        schedule.next_run_at = now
    commit_with_rollback(db)
    db.refresh(schedule)
    return schedule


def disable_schedule(db: Session, schedule: MonitoringSchedule) -> MonitoringSchedule:
    schedule.status = "Disabled"
    schedule.next_run_at = None
    commit_with_rollback(db)
    db.refresh(schedule)
    return schedule
