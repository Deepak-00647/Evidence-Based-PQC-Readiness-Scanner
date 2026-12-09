"""Phase 4: Deterministic migration prioritization engine and evidence-based PQC roadmap."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from assessment.risk_intelligence import (
    RiskEvaluation,
    evaluate_asset_risk,
    select_latest_evidence_scan,
)
from storage.models import Asset, MigrationAction, ScanResult, SecurityAlert

PRIORITY_FORMULA_DOC = (
    "Priority Score (0-100) = (0.45 * Risk Score) + (0.35 * HNDL Urgency Score) "
    "+ Critical/High Alert Escalation (0-10) + Readiness Gap (0-10). "
    "When HNDL inputs (X/Y/Z) are unavailable while TLS telemetry exists, priority is "
    "calculated directly from independently supported observable evidence: "
    "Risk Score + Critical/High Alert Escalation + Readiness Gap (no invented X/Y/Z values, "
    "no 0.80 scaling reduction, and no uncertainty penalty), paired with an explicit assessment "
    "requirement. Assets lacking essential baseline TLS telemetry remain 'Assess Baseline First'."
)


@dataclass(frozen=True)
class AssetPriorityProfile:
    """Ranked migration prioritization output for an individual Asset."""

    asset_id: int
    asset_name: str
    host: str
    port: int
    environment: str
    data_sensitivity: str
    priority_score: float
    priority_category: str  # Immediate (P1) | Near-Term (P2) | Planned (P3) | Monitor (P4) | Assess Baseline First
    recommended_migration_urgency: str
    suggested_next_action: str
    main_risk_reasons: tuple[str, ...]
    evidence_references: tuple[str, ...]
    risk_evaluation: RiskEvaluation
    open_actions_count: int
    readiness_label: str
    uncertainty_notes: tuple[str, ...] = ()
    has_incomplete_evidence: bool = False
    assessment_requirement: str = ""


@dataclass(frozen=True)
class RoadmapStage:
    """Single stage in an endpoint's evidence-grounded PQC migration roadmap."""

    step_number: int
    title: str
    status: str  # Completed (Observed) | Action Required | Pending Evidence | Planned | Standard Advisory
    basis_type: str  # Confirmed Endpoint Finding | Pending Evidence | General Advisory Guidance
    guidance: str
    evidence_reference: str


def _derive_readiness_label(scan: ScanResult | None, eval_res: RiskEvaluation) -> str:
    if scan is None:
        return "Unscanned / Baseline Required"
    if scan.hybrid_probe_status == "Hybrid group confirmed":
        return "Hybrid Observed (This Scan)"
    if scan.hybrid_probe_status == "Classical group negotiated":
        return "Classical Only"
    return "Partial / Probe Unavailable"


def _compute_priority_components(
    asset: Asset,
    eval_res: RiskEvaluation,
    scan: ScanResult | None,
) -> tuple[float, str, str, str, tuple[str, ...], str]:
    """Return (priority_score, priority_category, urgency_text, suggested_next_action, uncertainty_notes, assessment_req)."""
    hndl = eval_res.hndl
    uncertainty: list[str] = []
    if eval_res.missing_evidence:
        uncertainty.extend(eval_res.missing_evidence)

    # Preserve 'Assess Baseline First' whenever essential technical TLS telemetry is missing
    if eval_res.technical_risk_category == "Insufficient Evidence" or eval_res.risk_category == "Insufficient Evidence":
        partial_base = round(min(45.0, (eval_res.hndl_risk_points * 0.8) + (eval_res.alert_risk_points * 0.5)), 1)
        if scan is None:
            next_act = "Run an authorized baseline TLS scan (with X25519MLKEM768 probe when OpenSSL 3.5+ is available)."
            urgency = "Establish technical baseline first"
            assessment_req = "Assessment Required: Run an authorized baseline live TLS scan to establish technical posture."
        else:
            next_act = (
                f"Complete missing essential TLS evidence ({'; '.join(eval_res.missing_evidence[:2])}) "
                "before committing PQC migration resources."
            )
            urgency = "Complete missing TLS evidence"
            assessment_req = f"Assessment Required: Capture missing essential TLS telemetry ({'; '.join(eval_res.missing_evidence[:2])})."
        return partial_base, "Assess Baseline First", urgency, next_act, tuple(dict.fromkeys(uncertainty)), assessment_req

    alert_component = min(10.0, eval_res.active_critical_high_alerts * 5.0)
    readiness_gap = 0.0
    if scan is not None:
        if scan.tls_version != "TLSv1.3" or scan.hybrid_probe_status == "Classical group negotiated":
            readiness_gap = 10.0
        elif (
            scan.hybrid_probe_status in {"Probe unavailable", "Inconclusive"}
            or (scan.cert_days_until_expiry is not None and scan.cert_days_until_expiry <= 30)
            or scan.cert_chain_verified is False
            or scan.cert_hostname_verified is False
        ):
            readiness_gap = 5.0

    # Calculate priority purely from available, independently supported evidence without any 0.80 or negative penalty
    if hndl.has_sufficient_inputs and hndl.urgency_score is not None:
        base_priority = (0.45 * eval_res.risk_score) + (0.35 * hndl.urgency_score)
        assessment_req = (
            "Assessment Required: Verify X25519MLKEM768 capability with OpenSSL 3.5+ probe."
            if scan and scan.hybrid_probe_status in {"Probe unavailable", "Inconclusive"}
            else ""
        )
    else:
        base_priority = eval_res.risk_score
        uncertainty.append(
            "HNDL inputs unavailable — priority calculated from independently supported technical, sensitivity, alert, and readiness evidence without inventing X/Y/Z."
        )
        assessment_req = (
            "Assessment Required: Provide missing HNDL planning inputs (X confidentiality lifetime, "
            "Y migration time, Z quantum threat horizon) to finalize timeline-based prioritization."
        )

    priority_score = round(
        max(0.0, min(100.0, base_priority + alert_component + readiness_gap)),
        1,
    )

    if priority_score >= 75.0:
        category = "Immediate (P1)"
        urgency = "Immediate remediation & hybrid PQC staging pilot"
    elif priority_score >= 55.0:
        category = "Near-Term (P2)"
        urgency = "Prioritize in near-term quarterly migration wave"
    elif priority_score >= 30.0:
        category = "Planned (P3)"
        urgency = "Include in standard planned PQC transition schedule"
    else:
        category = "Monitor (P4)"
        urgency = "Maintain continuous monitoring and reassess on changes"

    # Grounded next action from concrete findings
    if scan and scan.cert_days_until_expiry is not None and scan.cert_days_until_expiry < 0:
        next_act = "Renew expired peer X.509 certificate immediately and re-scan to verify trust."
    elif scan and scan.tls_version and scan.tls_version != "TLSv1.3":
        next_act = f"Plan TLS 1.3 enablement (currently {scan.tls_version}) to unblock ML-KEM hybrid key exchange."
    elif scan and (scan.cert_chain_verified is False or scan.cert_hostname_verified is False):
        next_act = "Remediate certificate CA chain or hostname/IP SAN mismatch and verify in a follow-up scan."
    elif scan and scan.hybrid_probe_status == "Classical group negotiated":
        next_act = (
            "Evaluate TLS terminator support for X25519MLKEM768 and test hybrid key exchange in a controlled staging lab."
        )
    elif scan and scan.hybrid_probe_status in {"Probe unavailable", "Inconclusive"}:
        next_act = "Verify X25519MLKEM768 handshake capability using a compatible OpenSSL 3.5+ probe."
    elif eval_res.active_critical_high_alerts > 0:
        next_act = "Triage active Critical/High cryptographic alerts in Alerts view before closing migration tasks."
    elif not hndl.has_sufficient_inputs:
        next_act = "Supply missing HNDL planning parameters (X, Y, Z) while tracking technical findings."
    elif hndl.threshold_exceeded:
        next_act = (
            "Maintain hybrid PQC monitoring and plan long-term certificate/PKI transition separately for Mosca exceedance."
        )
    else:
        next_act = "Continue periodic scheduled scanning and track vendor PKI roadmap updates."

    return priority_score, category, urgency, next_act, tuple(dict.fromkeys(uncertainty)), assessment_req


def prioritize_single_asset(
    asset: Asset,
    *,
    risk_eval: RiskEvaluation | None = None,
    alerts: list[SecurityAlert] | None = None,
    actions: list[MigrationAction] | None = None,
) -> AssetPriorityProfile:
    """Build deterministic priority ranking profile for a single Asset (assessment/planning only)."""
    eval_res = risk_eval or evaluate_asset_risk(asset, alerts=alerts)
    evidence_scan, _ = select_latest_evidence_scan(asset)
    priority_score, priority_cat, urgency, next_act, uncertainty, assessment_req = _compute_priority_components(
        asset, eval_res, evidence_scan
    )

    sorted_drivers = sorted(eval_res.positive_drivers, key=lambda f: f.contribution, reverse=True)
    main_reasons = [f"{f.factor} (+{f.contribution:g})" for f in sorted_drivers[:4]]
    if not main_reasons and eval_res.missing_evidence:
        main_reasons = list(eval_res.missing_evidence[:3])

    refs: list[str] = []
    if evidence_scan is not None:
        refs.append(
            f"Scan #{evidence_scan.id} ({evidence_scan.scanned_at.strftime('%Y-%m-%d %H:%M UTC')})"
        )
    elif eval_res.latest_attempt_failed and eval_res.latest_failed_scan_id:
        refs.append(f"Latest attempt Scan #{eval_res.latest_failed_scan_id} failed (excluded as baseline)")
    else:
        refs.append("No successful TLS scan recorded")

    if eval_res.hndl.has_sufficient_inputs:
        refs.append(f"Mosca HNDL: {eval_res.hndl.arithmetic_display}")
    else:
        refs.append("HNDL: Insufficient inputs")

    if eval_res.active_critical_high_alerts > 0:
        refs.append(f"{eval_res.active_critical_high_alerts} active Critical/High alert(s)")

    asset_actions = list(actions if actions is not None else (asset.actions or []))
    open_actions = sum(1 for a in asset_actions if a.status != "Verified")

    return AssetPriorityProfile(
        asset_id=asset.id,
        asset_name=asset.name,
        host=asset.host,
        port=asset.port,
        environment=asset.environment,
        data_sensitivity=asset.data_sensitivity,
        priority_score=priority_score,
        priority_category=priority_cat,
        recommended_migration_urgency=urgency,
        suggested_next_action=next_act,
        main_risk_reasons=tuple(main_reasons),
        evidence_references=tuple(refs),
        risk_evaluation=eval_res,
        open_actions_count=open_actions,
        readiness_label=_derive_readiness_label(evidence_scan, eval_res),
        uncertainty_notes=uncertainty,
        has_incomplete_evidence=bool(uncertainty),
        assessment_requirement=assessment_req,
    )


def prioritize_assets(assets: list[Asset]) -> list[AssetPriorityProfile]:
    """Deterministically rank a list of assets by migration priority without altering configs."""
    profiles = [prioritize_single_asset(asset) for asset in assets]
    # Deterministic sort: Assessable P1-P4 ordered by descending priority_score then risk_score then id,
    # with Assess Baseline First grouped after active P1/P2 or cleanly sorted by urgency_score/id.
    category_rank = {
        "Immediate (P1)": 0,
        "Near-Term (P2)": 1,
        "Assess Baseline First": 2,
        "Planned (P3)": 3,
        "Monitor (P4)": 4,
    }
    profiles.sort(
        key=lambda p: (
            category_rank.get(p.priority_category, 9),
            -p.priority_score,
            -p.risk_evaluation.risk_score,
            p.asset_id,
        )
    )
    return profiles


def build_migration_roadmap(
    asset: Asset,
    eval_res: RiskEvaluation,
) -> list[RoadmapStage]:
    """Build an 8-stage evidence-based migration roadmap separating endpoint findings from general advice."""
    scan, failed = select_latest_evidence_scan(asset)
    actions = list(asset.actions or [])
    verified_actions = [a for a in actions if a.status == "Verified"]
    has_monitoring = asset.monitoring_schedule is not None and asset.monitoring_schedule.status == "Active"

    # Stage 1: Inventory cryptographic dependencies
    if scan is not None:
        s1_status = "Completed (Observed)"
        s1_basis = "Confirmed Endpoint Finding"
        s1_detail = (
            f"Asset registered ({asset.host}:{asset.port}, {asset.environment}) with baseline telemetry from "
            f"Scan #{scan.id} ({scan.tls_version or 'unknown TLS'}, {scan.cipher_suite or 'unknown cipher'})."
        )
        s1_ref = f"Asset #{asset.id}, Scan #{scan.id}"
    else:
        s1_status = "Action Required"
        s1_basis = "Pending Evidence"
        s1_detail = (
            "Asset is registered in inventory, but no successful live TLS handshake has been recorded yet "
            f"({'last attempt failed' if failed else 'unscanned'}). Execute an authorized baseline scan."
        )
        s1_ref = f"Asset #{asset.id}"

    # Stage 2: Identify classical key-exchange usage
    if scan is None:
        s2_status = "Pending Evidence"
        s2_basis = "Pending Evidence"
        s2_detail = "Classical vs. hybrid key exchange cannot be determined without a successful TLS scan."
        s2_ref = "No successful TLS scan"
    elif scan.hybrid_probe_status == "Classical group negotiated":
        s2_status = "Action Required"
        s2_basis = "Confirmed Endpoint Finding"
        s2_detail = (
            f"Observed classical key exchange ({scan.hybrid_observed_group or 'classical'}) — traffic is exposed "
            "to Harvest-Now, Decrypt-Later collection if data confidentiality exceeds quantum threat horizon Z."
        )
        s2_ref = f"Scan #{scan.id} ({scan.hybrid_probe_status})"
    elif scan.hybrid_probe_status == "Hybrid group confirmed":
        s2_status = "Completed (Observed)"
        s2_basis = "Confirmed Endpoint Finding"
        s2_detail = (
            f"Probe observed hybrid key exchange ({scan.hybrid_observed_group or scan.hybrid_target_group}) "
            "for this handshake; no classical-only KEX fallback occurred on the probed offer."
        )
        s2_ref = f"Scan #{scan.id} ({scan.hybrid_observed_group})"
    else:
        s2_status = "Pending Evidence"
        s2_basis = "Pending Evidence"
        s2_detail = (
            f"Key-exchange usage remains unverified ({scan.hybrid_probe_status}). Do not infer hybrid support "
            "from TLS 1.3 or AES-256 cipher status alone."
        )
        s2_ref = f"Scan #{scan.id} ({scan.hybrid_probe_status})"

    # Stage 3: Verify PQC-capable TLS infrastructure
    if scan is not None and scan.tls_version == "TLSv1.3":
        if scan.hybrid_probe_status == "Hybrid group confirmed":
            s3_status = "Completed (Observed)"
            s3_basis = "Confirmed Endpoint Finding"
            s3_detail = "Endpoint supports TLS 1.3 and negotiated X25519MLKEM768 with QuantumAudit's OpenSSL 3.5+ probe."
        else:
            s3_status = "Action Required"
            s3_basis = "Confirmed Endpoint Finding"
            s3_detail = (
                "Endpoint negotiates TLS 1.3, so the protocol layer supports hybrid groups, but TLS library/terminator "
                "support for ML-KEM (e.g., OpenSSL 3.5+ / BoringSSL) must be verified."
            )
        s3_ref = f"Scan #{scan.id} TLSv1.3"
    elif scan is not None and scan.tls_version:
        s3_status = "Action Required"
        s3_basis = "Confirmed Endpoint Finding"
        s3_detail = (
            f"Endpoint negotiated {scan.tls_version}; upgrade load balancers/TLS terminators to support TLS 1.3 "
            "plus PQ-capable cryptographic providers before attempting hybrid KEX deployment."
        )
        s3_ref = f"Scan #{scan.id} {scan.tls_version}"
    else:
        s3_status = "Pending Evidence"
        s3_basis = "General Advisory Guidance"
        s3_detail = "Verify vendor/OS TLS stacks (e.g., OpenSSL 3.5+, Nginx/Apache/proxy versions) for ML-KEM capability."
        s3_ref = "Infrastructure review"

    # Stage 4: Evaluate hybrid key exchange compatibility
    if scan is not None and scan.hybrid_probe_status == "Hybrid group confirmed":
        s4_status = "Completed (Observed)"
        s4_basis = "Confirmed Endpoint Finding"
        s4_detail = "Hybrid X25519MLKEM768 negotiation succeeded on direct probe; verify legacy client fallback compatibility."
        s4_ref = f"Scan #{scan.id}"
    else:
        s4_status = "Planned"
        s4_basis = "General Advisory Guidance"
        s4_detail = (
            "Evaluate ClientHello/ServerHello MTU size limits, middleboxes, firewalls, and legacy client compatibility "
            "before enabling hybrid groups globally."
        )
        s4_ref = f"Mosca urgency: {eval_res.hndl.priority_tier}"

    # Stage 5: Plan certificate and PKI modernization separately
    cert_note = (
        f"Leaf cert uses {scan.cert_pubkey_type} ({scan.cert_pubkey_bits}-bit), sig={scan.cert_signature_alg}"
        if scan and scan.cert_pubkey_type
        else "Certificate algorithms unverified"
    )
    if scan and (
        (scan.cert_days_until_expiry is not None and scan.cert_days_until_expiry <= 30)
        or scan.cert_chain_verified is False
        or scan.cert_hostname_verified is False
    ):
        s5_status = "Action Required"
        s5_basis = "Confirmed Endpoint Finding"
        s5_detail = (
            f"Remediate classical X.509 trust/expiry issues immediately ({cert_note}), and track CA/PKI "
            "agility separately — hybrid TLS key exchange does NOT provide PQ certificate signatures."
        )
    else:
        s5_status = "Standard Advisory"
        s5_basis = "General Advisory Guidance"
        s5_detail = (
            f"Keep certificate/PKI modernization on an independent track ({cert_note}). Hybrid KEX protects key "
            "exchange today, whereas PQ X.509 authentication requires CA ecosystem & automation readiness."
        )
    s5_ref = f"Scan #{scan.id}" if scan else "PKI Governance"

    # Stage 6: Perform controlled hybrid TLS testing
    if scan is not None and scan.hybrid_probe_status == "Hybrid group confirmed" and asset.environment == "lab":
        s6_status = "Completed (Observed)"
        s6_basis = "Confirmed Endpoint Finding"
        s6_detail = "Controlled lab endpoint already verified with X25519MLKEM768 probe."
    else:
        s6_status = "Planned"
        s6_basis = "General Advisory Guidance"
        s6_detail = (
            "Stage a non-production endpoint with administrator-reviewed TLS config templates and confirm negotiation "
            "with QuantumAudit's live probe or OpenSSL 3.5+ s_client."
        )
    s6_ref = "Staging / Lab pilot"

    # Stage 7: Validate compatibility before production migration
    s7_status = "Planned"
    s7_basis = "General Advisory Guidance"
    s7_detail = (
        "Confirm telemetry, certificate SANs, chain validation, and error budgets in staging before rolling out "
        "to production load balancers. QuantumAudit never modifies endpoint configurations automatically."
    )
    s7_ref = "Change Control Gate"

    # Stage 8: Reassess after migration
    if has_monitoring and verified_actions:
        s8_status = "Completed (Observed)"
        s8_basis = "Confirmed Endpoint Finding"
        s8_detail = (
            f"Active continuous monitoring and {len(verified_actions)} verified migration action(s) maintain ongoing verification."
        )
        s8_ref = "Monitoring + Migration Actions"
    else:
        s8_status = "Planned" if has_monitoring else "Action Required"
        s8_basis = "General Advisory Guidance"
        s8_detail = (
            "After any configuration change, run a fresh authorized QuantumAudit scan (and enable scheduled monitoring) "
            "to verify risk reduction in historical Risk Assessments and clear alerts."
        )
        s8_ref = "Post-change verification"

    return [
        RoadmapStage(1, "Inventory cryptographic dependencies", s1_status, s1_basis, s1_detail, s1_ref),
        RoadmapStage(2, "Identify classical key-exchange usage", s2_status, s2_basis, s2_detail, s2_ref),
        RoadmapStage(3, "Verify PQC-capable TLS infrastructure", s3_status, s3_basis, s3_detail, s3_ref),
        RoadmapStage(4, "Evaluate hybrid key exchange compatibility", s4_status, s4_basis, s4_detail, s4_ref),
        RoadmapStage(5, "Plan certificate and PKI modernization separately", s5_status, s5_basis, s5_detail, s5_ref),
        RoadmapStage(6, "Perform controlled hybrid TLS testing", s6_status, s6_basis, s6_detail, s6_ref),
        RoadmapStage(7, "Validate compatibility before production migration", s7_status, s7_basis, s7_detail, s7_ref),
        RoadmapStage(8, "Reassess after migration", s8_status, s8_basis, s8_detail, s8_ref),
    ]
