"""Alert management, deduplication, lifecycle state transitions, and scan integration."""

from __future__ import annotations

import hashlib
from sqlalchemy.orm import Session

from core.validation import ValidationError
from monitoring.change_detection import detect_scan_changes, evaluate_certificate_expiry
from storage.database import commit_with_rollback
from storage.models import CryptographicChange, ScanResult, SecurityAlert, utcnow

ALLOWED_ALERT_STATUSES = ("New", "Acknowledged", "Resolved")
ALLOWED_ALERT_SEVERITIES = ("Critical", "High", "Medium", "Informational", "Unknown")


def compute_alert_fingerprint(
    asset_id: int,
    alert_type: str,
    property_name: str,
    current_value: str,
) -> str:
    """Build deterministic deduplication fingerprint for an asset + alert type + property + value."""
    raw = f"{asset_id}|{alert_type}|{property_name}|{current_value}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def upsert_deduplicated_alert(
    db: Session,
    *,
    asset_id: int,
    baseline_scan_id: int | None,
    comparison_scan_id: int | None,
    alert_type: str,
    severity: str,
    property_name: str,
    current_value: str,
    title: str,
    description: str,
    evidence: str,
    confidence: str,
) -> tuple[SecurityAlert, bool]:
    """Create a new alert or deduplicate against an existing unresolved alert with the same fingerprint.

    Returns (alert, created_new_bool).
    Resolved historical alerts are preserved and never reopened implicitly; if the same
    condition reappears after resolution, a fresh alert record is created.
    """
    if baseline_scan_id is not None:
        base_scan = db.query(ScanResult).filter(ScanResult.id == baseline_scan_id).first()
        if base_scan is None or base_scan.asset_id != asset_id:
            raise ValidationError("Baseline scan does not belong to target asset.", field="baseline_scan_id")

    if comparison_scan_id is not None:
        comp_scan = db.query(ScanResult).filter(ScanResult.id == comparison_scan_id).first()
        if comp_scan is None or comp_scan.asset_id != asset_id:
            raise ValidationError("Comparison scan does not belong to target asset.", field="comparison_scan_id")

    fp = compute_alert_fingerprint(asset_id, alert_type, property_name, current_value)
    now = utcnow()

    existing = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.asset_id == asset_id,
            SecurityAlert.fingerprint == fp,
            SecurityAlert.status.in_(("New", "Acknowledged")),
        )
        .order_by(SecurityAlert.created_at.desc())
        .first()
    )

    if existing is not None:
        existing.last_seen_at = now
        existing.occurrence_count += 1
        existing.comparison_scan_id = comparison_scan_id
        existing.evidence = evidence
        return existing, False

    alert = SecurityAlert(
        asset_id=asset_id,
        baseline_scan_id=baseline_scan_id,
        comparison_scan_id=comparison_scan_id,
        alert_type=alert_type,
        severity=severity,
        title=title,
        description=description,
        evidence=evidence,
        confidence=confidence,
        fingerprint=fp,
        status="New",
        is_read=False,
        occurrence_count=1,
        created_at=now,
        last_seen_at=now,
    )
    db.add(alert)
    return alert, True


def process_scan_for_changes_and_alerts(db: Session, scan: ScanResult) -> dict[str, int]:
    """Evaluate a newly persisted ScanResult against the prior successful scan and cert expiry rules.

    Never generates regression alerts from failed scans or demo fixtures, and never alters ScanResult.
    """
    if scan.is_demo_sample or not scan.tls_success:
        return {"changes_recorded": 0, "alerts_created": 0, "alerts_deduplicated": 0}

    baseline = (
        db.query(ScanResult)
        .filter(
            ScanResult.asset_id == scan.asset_id,
            ScanResult.id < scan.id,
            ScanResult.tls_success.is_(True),
            ScanResult.is_demo_sample.is_(False),
        )
        .order_by(ScanResult.id.desc())
        .first()
    )

    changes_recorded = 0
    alerts_created = 0
    alerts_deduplicated = 0

    if baseline is not None:
        detected = detect_scan_changes(baseline, scan)
        for ch in detected:
            db.add(
                CryptographicChange(
                    asset_id=scan.asset_id,
                    baseline_scan_id=baseline.id,
                    comparison_scan_id=scan.id,
                    property_name=ch.property_name,
                    previous_value=ch.previous_value,
                    current_value=ch.current_value,
                    change_type=ch.change_type,
                    severity=ch.severity,
                    confidence=ch.confidence,
                    reasoning=ch.reasoning,
                )
            )
            changes_recorded += 1

            if ch.alert_type is not None and ch.severity != "Unknown":
                _, created = upsert_deduplicated_alert(
                    db,
                    asset_id=scan.asset_id,
                    baseline_scan_id=baseline.id,
                    comparison_scan_id=scan.id,
                    alert_type=ch.alert_type,
                    severity=ch.severity,
                    property_name=ch.property_name,
                    current_value=ch.current_value,
                    title=ch.title,
                    description=ch.description,
                    evidence=ch.evidence,
                    confidence=ch.confidence,
                )
                if created:
                    alerts_created += 1
                else:
                    alerts_deduplicated += 1

    expiry_info = evaluate_certificate_expiry(scan)
    if expiry_info is not None:
        _, created = upsert_deduplicated_alert(
            db,
            asset_id=scan.asset_id,
            baseline_scan_id=None,
            comparison_scan_id=scan.id,
            alert_type=expiry_info["alert_type"],
            severity=expiry_info["severity"],
            property_name=expiry_info["property_name"],
            current_value=expiry_info["current_value"],
            title=expiry_info["title"],
            description=expiry_info["description"],
            evidence=expiry_info["evidence"],
            confidence="Confirmed",
        )
        if created:
            alerts_created += 1
        else:
            alerts_deduplicated += 1

    if changes_recorded or alerts_created or alerts_deduplicated:
        commit_with_rollback(db)

    return {
        "changes_recorded": changes_recorded,
        "alerts_created": alerts_created,
        "alerts_deduplicated": alerts_deduplicated,
    }


def update_alert_state(db: Session, alert: SecurityAlert, action: str) -> SecurityAlert:
    """Apply explicit lifecycle transition (read, unread, acknowledge, resolve, reopen)."""
    now = utcnow()
    if action == "read":
        alert.is_read = True
        if alert.read_at is None:
            alert.read_at = now
    elif action == "unread":
        alert.is_read = False
        alert.read_at = None
    elif action == "acknowledge":
        if alert.status == "Resolved":
            raise ValidationError("Resolved alerts must be reopened before acknowledging.", field="status")
        alert.status = "Acknowledged"
        alert.is_read = True
        if alert.read_at is None:
            alert.read_at = now
    elif action == "resolve":
        alert.status = "Resolved"
        alert.is_read = True
        if alert.read_at is None:
            alert.read_at = now
        alert.resolved_at = now
    elif action == "reopen":
        if alert.status != "Resolved":
            raise ValidationError("Only resolved alerts can be reopened.", field="status")
        alert.status = "New"
        alert.resolved_at = None
    else:
        raise ValidationError("Unsupported alert action.", field="action")

    commit_with_rollback(db)
    db.refresh(alert)
    return alert
