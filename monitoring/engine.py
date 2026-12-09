"""Continuous monitoring execution engine with per-asset locking and policy enforcement."""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, joinedload

from assets.service import run_asset_scan
from config import resolve_openssl_binary
from core.target_policy import ScanRateLimiter, TargetPolicy, resolve_and_validate_target
from core.validation import ValidationError
from storage.database import commit_with_rollback, get_session, shutdown_session
from storage.models import Asset, MonitoringExecution, MonitoringSchedule, ScanResult, User, utcnow

logger = logging.getLogger("quantumaudit.monitoring.engine")

_LOCKS_GUARD = threading.Lock()
_ASSET_SCAN_LOCKS: dict[int, threading.Lock] = {}


def get_asset_scan_lock(asset_id: int) -> threading.Lock:
    """Return process-local non-overlapping mutex for scanning a specific asset.

    Note: This lock coordinates threads within a single Python process only.
    Cross-process safety relies on the single-scheduler-instance lock file.
    """
    with _LOCKS_GUARD:
        lock = _ASSET_SCAN_LOCKS.get(asset_id)
        if lock is None:
            lock = threading.Lock()
            _ASSET_SCAN_LOCKS[asset_id] = lock
        return lock


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def classify_execution_status(
    scan: ScanResult | None,
    *,
    policy_error: str | None = None,
    runtime_error: str | None = None,
) -> tuple[str, str | None]:
    """Map actual scan outcome to a clear monitoring execution status."""
    if policy_error:
        return "Target policy rejection", policy_error
    if runtime_error:
        return "Error", runtime_error
    if scan is None:
        return "Error", "No scan record produced."

    if not scan.tls_success:
        err = scan.error_details or "TLS handshake failed."
        if "timed out" in err.lower():
            return "Timeout", err
        return "Failed connection", err

    if scan.hybrid_probe_status in {"Hybrid group confirmed", "Classical group negotiated"}:
        return "Successful scan", None
    if scan.hybrid_probe_status == "Probe unavailable":
        return "Probe unavailable", scan.hybrid_probe_reason
    return "Inconclusive PQC result", scan.hybrid_probe_reason


def execute_scheduled_scan(
    db: Session,
    schedule_id: int,
    app_config: dict[str, Any],
    *,
    rate_limiter: ScanRateLimiter | None = None,
) -> MonitoringExecution | None:
    """Execute one due MonitoringSchedule safely without bypassing policy or overlapping scans."""
    schedule = (
        db.query(MonitoringSchedule)
        .options(joinedload(MonitoringSchedule.asset))
        .filter(MonitoringSchedule.id == schedule_id)
        .first()
    )
    if schedule is None or schedule.status != "Active" or schedule.is_running:
        return None

    asset: Asset | None = schedule.asset
    if asset is None or asset.is_demo_sample:
        return None

    # Verify schedule owner account is still active when linked
    if schedule.owner_user_id is not None:
        owner = db.query(User).filter(User.id == schedule.owner_user_id).first()
        if owner is not None and not owner.is_active:
            logger.info(
                "Skipping scheduled scan for asset %s: owner user %s is inactive.",
                asset.id,
                owner.username,
            )
            return None

    asset_lock = get_asset_scan_lock(asset.id)
    if not asset_lock.acquire(blocking=False):
        logger.info("Skipping overlapping scan for asset %s (scan already in progress).", asset.id)
        return None

    started_at = utcnow()
    t0 = time.monotonic()
    execution: MonitoringExecution | None = None

    try:
        # Check rate limit before marking run; defer cleanly if throttled
        if rate_limiter is not None:
            rate_key = f"sched_owner:{schedule.owner_user_id or 'system'}"
            allowed, retry_after = rate_limiter.check_and_record(rate_key)
            if not allowed:
                schedule.next_run_at = started_at + timedelta(seconds=retry_after)
                commit_with_rollback(db)
                logger.warning(
                    "Rate limit deferred scheduled scan for asset %s by %ss.",
                    asset.id,
                    retry_after,
                )
                return None

        schedule.is_running = True
        schedule.last_attempted_at = started_at
        commit_with_rollback(db)

        policy = TargetPolicy.from_config(app_config)
        openssl_bin = resolve_openssl_binary()

        scan: ScanResult | None = None
        policy_err: str | None = None
        runtime_err: str | None = None

        try:
            # Explicit target-policy pre-validation before launching scanner
            try:
                resolve_and_validate_target(asset.host, asset.port, policy=policy)
            except ValidationError as exc:
                if "DNS resolution" not in exc.message:
                    policy_err = exc.message

            if policy_err is None:
                scan = run_asset_scan(
                    db,
                    asset,
                    tls_timeout=float(app_config.get("TLS_TIMEOUT_SECONDS", 6.0)),
                    openssl_timeout=float(app_config.get("OPENSSL_TIMEOUT_SECONDS", 8.0)),
                    openssl_bin=openssl_bin,
                    target_group=str(app_config.get("HYBRID_TARGET_GROUP", "X25519MLKEM768")),
                    run_hybrid_probe=bool(schedule.run_hybrid_probe),
                    app_version=str(app_config.get("APP_VERSION", "2.0.0-phase2")),
                    target_policy=policy,
                )
        except ValidationError as exc:
            policy_err = exc.message
        except SQLAlchemyError as exc:
            db.rollback()
            scan = None
            runtime_err = f"Database error during scheduled scan: {exc}"
            logger.exception("Database failure in scheduled scan for asset %s", asset.id)
        except Exception as exc:  # pragma: no cover - defensive guard for background thread
            db.rollback()
            scan = None
            runtime_err = f"Unexpected execution error: {exc}"
            logger.exception("Unexpected failure in scheduled scan for asset %s", asset.id)

        # Ensure scan_id is only linked if the ScanResult row genuinely exists in the DB
        verified_scan: ScanResult | None = None
        if scan is not None and scan.id is not None:
            verified_scan = db.query(ScanResult).filter(ScanResult.id == scan.id).first()

        completed_at = utcnow()
        duration_ms = max(0, int((time.monotonic() - t0) * 1000))
        exec_status, err_details = classify_execution_status(
            verified_scan,
            policy_error=policy_err,
            runtime_error=runtime_err,
        )

        execution = MonitoringExecution(
            schedule_id=schedule.id,
            asset_id=asset.id,
            scan_id=verified_scan.id if verified_scan is not None else None,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            status=exec_status,
            error_details=err_details,
        )
        db.add(execution)

        schedule.last_status = exec_status
        if verified_scan is not None and verified_scan.tls_success:
            schedule.last_success_at = completed_at
        schedule.next_run_at = completed_at + timedelta(minutes=schedule.interval_minutes)
        schedule.is_running = False
        commit_with_rollback(db)
        db.refresh(execution)
        return execution
    finally:
        try:
            if schedule.is_running:
                schedule.is_running = False
                commit_with_rollback(db)
        except SQLAlchemyError:
            db.rollback()
        asset_lock.release()


def run_due_schedules(
    app_config: dict[str, Any],
    *,
    rate_limiter: ScanRateLimiter | None = None,
    now: datetime | None = None,
) -> list[MonitoringExecution]:
    """Find and execute due Active schedules using isolated DB sessions (worker-ready)."""
    current_time = _as_utc(now) or utcnow()
    max_per_tick = int(app_config.get("MAX_SCHEDULED_SCANS_PER_TICK", 10))
    executions: list[MonitoringExecution] = []

    db = get_session()
    try:
        active_schedules = (
            db.query(MonitoringSchedule)
            .filter(
                MonitoringSchedule.status == "Active",
                MonitoringSchedule.is_running.is_(False),
                MonitoringSchedule.next_run_at.is_not(None),
            )
            .order_by(MonitoringSchedule.next_run_at.asc())
            .all()
        )
        due_ids = [
            s.id
            for s in active_schedules
            if (_as_utc(s.next_run_at) is not None and _as_utc(s.next_run_at) <= current_time)
        ][:max_per_tick]
    finally:
        shutdown_session()

    for sched_id in due_ids:
        exec_db = get_session()
        try:
            rec = execute_scheduled_scan(
                exec_db,
                sched_id,
                app_config,
                rate_limiter=rate_limiter,
            )
            if rec is not None:
                executions.append(rec)
        except Exception:
            logger.exception("Unhandled error executing schedule_id=%s", sched_id)
        finally:
            shutdown_session()

    return executions
