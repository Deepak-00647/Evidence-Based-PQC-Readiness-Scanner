"""ORM models for users, TLS assets, scan history, findings, migration actions, and PCAP analyses."""

from __future__ import annotations

from datetime import date, datetime, timezone
from sqlalchemy import Boolean, Date, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from storage.database import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class SchemaMeta(Base):
    """Lightweight schema version metadata for idempotent upgrades."""

    __tablename__ = "schema_meta"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(128), nullable=False)


class User(Base):
    """Application user account with role-based access control."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False, default="analyst")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class Asset(Base):
    """Authorized TLS endpoint asset with business & HNDL planning parameters."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=443)
    environment: Mapped[str] = mapped_column(String(32), nullable=False, default="lab")
    owner: Mapped[str] = mapped_column(String(120), nullable=False)
    data_sensitivity: Mapped[str] = mapped_column(String(32), nullable=False, default="moderate")
    x_confidentiality_years: Mapped[float] = mapped_column(Float, nullable=False, default=5.0)
    y_migration_years: Mapped[float] = mapped_column(Float, nullable=False, default=2.0)
    z_quantum_horizon_years: Mapped[float] = mapped_column(Float, nullable=False, default=10.0)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_demo_sample: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    scans: Mapped[list["ScanResult"]] = relationship(
        "ScanResult",
        back_populates="asset",
        cascade="all, delete-orphan",
        order_by="desc(ScanResult.scanned_at)",
    )
    actions: Mapped[list["MigrationAction"]] = relationship(
        "MigrationAction",
        back_populates="asset",
        cascade="all, delete-orphan",
        order_by="desc(MigrationAction.created_at)",
    )
    pcap_analyses: Mapped[list["PcapAnalysis"]] = relationship(
        "PcapAnalysis",
        back_populates="asset",
        passive_deletes=True,
    )
    monitoring_schedule: Mapped["MonitoringSchedule | None"] = relationship(
        "MonitoringSchedule",
        back_populates="asset",
        uselist=False,
        cascade="all, delete-orphan",
    )
    monitoring_executions: Mapped[list["MonitoringExecution"]] = relationship(
        "MonitoringExecution",
        back_populates="asset",
        cascade="all, delete-orphan",
        order_by="desc(MonitoringExecution.started_at)",
    )
    alerts: Mapped[list["SecurityAlert"]] = relationship(
        "SecurityAlert",
        back_populates="asset",
        cascade="all, delete-orphan",
        order_by="desc(SecurityAlert.created_at)",
    )
    risk_assessments: Mapped[list["RiskAssessment"]] = relationship(
        "RiskAssessment",
        back_populates="asset",
        cascade="all, delete-orphan",
        order_by="desc(RiskAssessment.assessed_at), desc(RiskAssessment.id)",
    )

    @property
    def latest_scan(self) -> "ScanResult | None":
        return self.scans[0] if self.scans else None


class ScanResult(Base):
    """Point-in-time observed TLS and optional hybrid probe scan for an asset."""

    __tablename__ = "scan_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    is_demo_sample: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    tcp_connected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    tls_success: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    resolved_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sni_used: Mapped[str | None] = mapped_column(String(255), nullable=True)
    tls_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cipher_suite: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cipher_bits: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Separated certificate verification dimensions (Phase 1 accuracy upgrade)
    cert_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    cert_chain_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    cert_chain_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    cert_hostname_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    cert_hostname_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    cert_verification_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    cert_parse_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    cert_subject: Mapped[str | None] = mapped_column(Text, nullable=True)
    cert_issuer: Mapped[str | None] = mapped_column(Text, nullable=True)
    cert_not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cert_not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cert_days_until_expiry: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cert_pubkey_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cert_pubkey_bits: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cert_signature_alg: Mapped[str | None] = mapped_column(String(128), nullable=True)

    scanner_version: Mapped[str] = mapped_column(String(128), nullable=False)
    error_details: Mapped[str | None] = mapped_column(Text, nullable=True)

    hybrid_probe_status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="Probe unavailable"
    )
    hybrid_target_group: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hybrid_observed_group: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hybrid_probe_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    openssl_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    hybrid_probe_output_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    kex_source: Mapped[str | None] = mapped_column(String(64), nullable=True)

    overall_completeness: Mapped[str] = mapped_column(String(64), nullable=False, default="Unknown")
    summary_label: Mapped[str] = mapped_column(String(128), nullable=False, default="Not yet assessed")

    asset: Mapped["Asset"] = relationship("Asset", back_populates="scans")
    findings: Mapped[list["AssessmentFinding"]] = relationship(
        "AssessmentFinding",
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="AssessmentFinding.id",
    )


class AssessmentFinding(Base):
    """Evidence-based readiness finding per cryptographic dimension for a scan."""

    __tablename__ = "assessment_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_results.id", ondelete="CASCADE"), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(64), nullable=False)
    finding: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(String(32), nullable=False)
    limitations: Mapped[str] = mapped_column(Text, nullable=False)

    scan: Mapped["ScanResult"] = relationship("ScanResult", back_populates="findings")


class MigrationAction(Base):
    """Tracked PQC migration action linked to an asset and evidence source."""

    __tablename__ = "migration_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True
    )
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_source: Mapped[str] = mapped_column(Text, nullable=False)
    priority: Mapped[str] = mapped_column(String(32), nullable=False, default="medium")
    owner: Mapped[str] = mapped_column(String(120), nullable=False)
    target_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Open")
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    asset: Mapped["Asset"] = relationship("Asset", back_populates="actions")
    scan: Mapped["ScanResult | None"] = relationship("ScanResult")


class PcapAnalysis(Base):
    """Stored metadata from a limited Scapy TLS capture inspection."""

    __tablename__ = "pcap_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    uploaded_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    parse_status: Mapped[str] = mapped_column(String(64), nullable=False)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tcp_stream_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    client_hellos_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    server_hellos_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    completeness_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    limitations: Mapped[str] = mapped_column(Text, nullable=False, default="")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    asset: Mapped["Asset | None"] = relationship("Asset", back_populates="pcap_analyses")


class MonitoringSchedule(Base):
    """Persistent recurring scan schedule for a single authorized asset."""

    __tablename__ = "monitoring_schedules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    owner_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="Active")
    interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=1440)
    run_hybrid_probe: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_running: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(48), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    asset: Mapped["Asset"] = relationship("Asset", back_populates="monitoring_schedule")
    executions: Mapped[list["MonitoringExecution"]] = relationship(
        "MonitoringExecution",
        back_populates="schedule",
        cascade="all, delete-orphan",
        order_by="desc(MonitoringExecution.started_at)",
    )


class MonitoringExecution(Base):
    """Execution audit log for scheduled monitoring runs."""

    __tablename__ = "monitoring_executions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    schedule_id: Mapped[int] = mapped_column(
        ForeignKey("monitoring_schedules.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True
    )
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(48), nullable=False)
    error_details: Mapped[str | None] = mapped_column(Text, nullable=True)

    schedule: Mapped["MonitoringSchedule"] = relationship("MonitoringSchedule", back_populates="executions")
    asset: Mapped["Asset"] = relationship("Asset", back_populates="monitoring_executions")
    scan: Mapped["ScanResult | None"] = relationship("ScanResult")


class CryptographicChange(Base):
    """Detected cryptographic difference between consecutive successful scans of an asset."""

    __tablename__ = "cryptographic_changes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    baseline_scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True
    )
    comparison_scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True
    )
    property_name: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_value: Mapped[str] = mapped_column(Text, nullable=False)
    current_value: Mapped[str] = mapped_column(Text, nullable=False)
    change_type: Mapped[str] = mapped_column(String(24), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    confidence: Mapped[str] = mapped_column(String(32), nullable=False)
    reasoning: Mapped[str] = mapped_column(Text, nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    asset: Mapped["Asset"] = relationship("Asset")
    baseline_scan: Mapped["ScanResult | None"] = relationship(
        "ScanResult", foreign_keys=[baseline_scan_id]
    )
    comparison_scan: Mapped["ScanResult | None"] = relationship(
        "ScanResult", foreign_keys=[comparison_scan_id]
    )


class SecurityAlert(Base):
    """Persistent, deduplicated security alert generated from verified change or expiry evidence."""

    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    baseline_scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True
    )
    comparison_scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True
    )
    alert_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(String(32), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="New")
    is_read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    asset: Mapped["Asset"] = relationship("Asset", back_populates="alerts")
    baseline_scan: Mapped["ScanResult | None"] = relationship(
        "ScanResult", foreign_keys=[baseline_scan_id]
    )
    comparison_scan: Mapped["ScanResult | None"] = relationship(
        "ScanResult", foreign_keys=[comparison_scan_id]
    )


class RiskAssessment(Base):
    """Historical explainable cryptographic risk and migration priority snapshot for an asset."""

    __tablename__ = "risk_assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True
    )
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    formula_version: Mapped[str] = mapped_column(String(32), nullable=False, default="Phase4-v2")
    methodology_version: Mapped[str] = mapped_column(String(32), nullable=False, default="Phase4-v2")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_category: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_confidence: Mapped[str] = mapped_column(String(32), nullable=False)

    technical_risk_points: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    hndl_risk_points: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    alert_risk_points: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    hndl_urgency_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    hndl_tier: Mapped[str] = mapped_column(String(32), nullable=False, default="Insufficient Data")
    hndl_threshold_exceeded: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    priority_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    priority_category: Mapped[str] = mapped_column(String(48), nullable=False)

    trend_status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="Baseline assessment"
    )
    previous_assessment_id: Mapped[int | None] = mapped_column(
        ForeignKey("risk_assessments.id", ondelete="SET NULL"), nullable=True
    )
    factors_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")

    asset: Mapped["Asset"] = relationship("Asset", back_populates="risk_assessments")
    scan: Mapped["ScanResult | None"] = relationship("ScanResult", foreign_keys=[scan_id])
    previous_assessment: Mapped["RiskAssessment | None"] = relationship(
        "RiskAssessment", remote_side=[id], foreign_keys=[previous_assessment_id]
    )

    @property
    def effective_methodology_version(self) -> str:
        """Return stored methodology version, falling back to formula_version for legacy records."""
        return (self.methodology_version or self.formula_version or "Phase4-v1").strip()

    @property
    def is_current_methodology(self) -> bool:
        """True when this record was produced under the current Phase4-v2 methodology."""
        return self.effective_methodology_version == "Phase4-v2"

    @property
    def methodology_label(self) -> str:
        """User-facing methodology label preserving legacy vs current distinction."""
        return "Current Methodology" if self.is_current_methodology else "Legacy Methodology"


class LabExperiment(Base):
    """Phase 5: Controlled PQC research & hybrid handshake experiment batch."""

    __tablename__ = "lab_experiments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    target_host: Mapped[str] = mapped_column(String(255), nullable=False)
    target_port: Mapped[int] = mapped_column(Integer, nullable=False, default=443)
    resolved_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sni_used: Mapped[str | None] = mapped_column(String(255), nullable=True)
    environment_mode: Mapped[str] = mapped_column(
        String(32), nullable=False, default="authorized_endpoint"
    )
    openssl_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    python_ssl_version: Mapped[str] = mapped_column(String(128), nullable=False)
    trials_per_profile: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Completed")
    research_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    asset: Mapped["Asset | None"] = relationship("Asset")
    trials: Mapped[list["LabTrial"]] = relationship(
        "LabTrial",
        back_populates="experiment",
        cascade="all, delete-orphan",
        order_by="LabTrial.id",
    )


class LabTrial(Base):
    """Phase 5: Immutable individual TLS/PQC handshake trial recorded during a LabExperiment."""

    __tablename__ = "lab_trials"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    experiment_id: Mapped[int] = mapped_column(
        ForeignKey("lab_experiments.id", ondelete="CASCADE"), nullable=False
    )
    profile_key: Mapped[str] = mapped_column(String(64), nullable=False)
    profile_label: Mapped[str] = mapped_column(String(128), nullable=False)
    profile_category: Mapped[str] = mapped_column(String(32), nullable=False)  # Classical | Hybrid
    trial_index: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    offered_groups: Mapped[str] = mapped_column(String(128), nullable=False)
    tls_flag: Mapped[str] = mapped_column(String(24), nullable=False)

    outcome_status: Mapped[str] = mapped_column(String(64), nullable=False)
    tls_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cipher_suite: Mapped[str | None] = mapped_column(String(128), nullable=True)
    observed_kex_group: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kex_source: Mapped[str] = mapped_column(
        String(64), nullable=False, default="Unavailable / Not observable"
    )

    cert_pubkey_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cert_pubkey_bits: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cert_signature_alg: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cert_auth_classification: Mapped[str] = mapped_column(
        String(64), nullable=False, default="Unknown / Not observed"
    )

    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    evidence_confidence: Mapped[str] = mapped_column(String(32), nullable=False, default="Unknown")
    failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    experiment: Mapped["LabExperiment"] = relationship("LabExperiment", back_populates="trials")

    @property
    def effective_methodology_version(self) -> str:
        """Return stored methodology version, falling back to formula_version for legacy records."""
        return (self.methodology_version or self.formula_version or "Phase4-v1").strip()

    @property
    def is_current_methodology(self) -> bool:
        """True when this record was produced under the current Phase4-v2 methodology."""
        return self.effective_methodology_version == "Phase4-v2"

    @property
    def methodology_label(self) -> str:
        """User-facing methodology label preserving legacy vs current distinction."""
        return "Current Methodology" if self.is_current_methodology else "Legacy Methodology"
