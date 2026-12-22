"""ReportLab PDF audit report generator for QuantumAudit."""

from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
import json
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from assessment.hndl import evaluate_hndl_safe
from assessment.risk_intelligence import (
    CURRENT_METHODOLOGY_VERSION,
    RISK_LIMITATIONS_DOC,
    evaluate_asset_risk,
)
from assets.service import scan_to_dict
from history.comparison import compare_scans
from lab.comparison import compare_experiment_trials
from migration.prioritization import (
    PRIORITY_FORMULA_DOC,
    build_migration_roadmap,
    prioritize_single_asset,
)
from migration.recommendations import generate_recommendations
from storage.models import Asset, LabExperiment, RiskAssessment


def _safe_asset_hndl(asset: Asset):
    """Evaluate Mosca HNDL safely for an Asset without inventing missing X/Y/Z values."""
    return evaluate_hndl_safe(
        asset.x_confidentiality_years,
        asset.y_migration_years,
        asset.z_quantum_horizon_years,
        data_sensitivity=asset.data_sensitivity,
        environment=asset.environment,
    )


def _format_hndl_summary(hndl: Any) -> str:
    if not getattr(hndl, "has_sufficient_inputs", True):
        return (
            f"HNDL Status: Insufficient Data ({hndl.verdict}) "
            "No invented defaults were substituted."
        )
    return (
        f"HNDL Planning Calculation: X={hndl.x_confidentiality_years:g}y (confidentiality) + "
        f"Y={hndl.y_migration_years:g}y (migration) = {hndl.combined_years:g}y vs "
        f"Z={hndl.z_quantum_horizon_years:g}y (assumed horizon). Verdict: {hndl.verdict} "
        f"Planning Urgency Score: {hndl.urgency_score}/100 ({hndl.priority_tier}). "
        "(Note: Z is an assumption, not a forecast; score is not an attack probability.)"
    )


def _parse_stored_factors(raw_json: str | None) -> list[dict[str, Any]]:
    if not raw_json:
        return []
    try:
        parsed = json.loads(raw_json)
        return parsed if isinstance(parsed, list) else []
    except (ValueError, TypeError):
        return []


def _latest_risk_assessment(asset: Asset) -> RiskAssessment | None:
    assessments = list(getattr(asset, "risk_assessments", None) or [])
    if not assessments:
        return None
    assessments.sort(
        key=lambda r: (
            r.assessed_at or datetime.min.replace(tzinfo=timezone.utc),
            r.id or 0,
        ),
        reverse=True,
    )
    return assessments[0]


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    safe = (
        str(text if text is not None else "N/A")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return Paragraph(safe, style)


def build_audit_pdf(
    assets: list[Asset],
    *,
    app_version: str = "1.0.0",
    scope_title: str = "QuantumAudit Evidence-Based PQC Readiness & HNDL Assessment Report",
) -> bytes:
    """Generate a structured PDF report covering inventory, scan evidence, HNDL, actions, and comparisons."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=scope_title,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "QA_Title",
        parent=styles["Heading1"],
        fontSize=17,
        leading=21,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "QA_H2",
        parent=styles["Heading2"],
        fontSize=12.5,
        leading=16,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=10,
        spaceAfter=4,
    )
    h3_style = ParagraphStyle(
        "QA_H3",
        parent=styles["Heading3"],
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=6,
        spaceAfter=3,
    )
    body_style = ParagraphStyle(
        "QA_Body",
        parent=styles["BodyText"],
        fontSize=8.8,
        leading=12,
        textColor=colors.HexColor("#1F2937"),
    )
    cell_style = ParagraphStyle(
        "QA_Cell",
        parent=styles["BodyText"],
        fontSize=7.8,
        leading=10,
        textColor=colors.HexColor("#1F2937"),
    )
    cell_bold = ParagraphStyle(
        "QA_CellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )
    disclaimer_style = ParagraphStyle(
        "QA_Disclaimer",
        parent=body_style,
        backColor=colors.HexColor("#FEF3C7"),
        borderColor=colors.HexColor("#D97706"),
        borderWidth=0.6,
        borderPadding=6,
        textColor=colors.HexColor("#78350F"),
    )

    story: list[Any] = []
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    story.append(_p(scope_title, title_style))
    story.append(_p(f"Generated: {generated_at} | Tool: QuantumAudit v{app_version}", body_style))
    story.append(Spacer(1, 5))
    story.append(
        _p(
            "ACADEMIC ASSESSMENT NOTICE: This report is produced by an academic prototype "
            "(QuantumAudit) based strictly on point-in-time TLS observations and user-supplied HNDL "
            "planning parameters. It is NOT a formal security certification or guarantee of quantum safety.",
            disclaimer_style,
        )
    )
    story.append(Spacer(1, 8))

    # 1. Scope & Inventory Summary
    story.append(_p("1. Assessment Scope & Endpoint Inventory", h2_style))
    if not assets:
        story.append(_p("No authorized assets are currently registered in scope.", body_style))
    else:
        inv_rows = [
            [
                _p("Asset", cell_bold),
                _p("Endpoint", cell_bold),
                _p("Env / Sensitivity", cell_bold),
                _p("HNDL (X+Y vs Z)", cell_bold),
                _p("Latest Scan Summary", cell_bold),
            ]
        ]
        for asset in assets:
            hndl = _safe_asset_hndl(asset)
            latest = asset.latest_scan
            latest_ra = _latest_risk_assessment(asset)
            demo_tag = " [DEMO SAMPLE]" if asset.is_demo_sample else ""
            scan_txt = (
                f"{latest.summary_label} ({latest.scanned_at.strftime('%Y-%m-%d %H:%M UTC')})"
                if latest
                else "Not yet scanned"
            )
            if latest_ra is not None:
                scan_txt += (
                    f"\nRisk: {latest_ra.risk_score}/100 ({latest_ra.risk_category})"
                    f" | {latest_ra.priority_category}"
                )
            hndl_cell_txt = (
                f"{hndl.arithmetic_display}\nUrgency: {hndl.urgency_score}/100 ({hndl.priority_tier})"
                if getattr(hndl, "has_sufficient_inputs", True)
                else f"{hndl.arithmetic_display}\nStatus: {hndl.priority_tier}"
            )
            inv_rows.append(
                [
                    _p(f"{asset.name}{demo_tag}\nOwner: {asset.owner}", cell_style),
                    _p(f"{asset.host}:{asset.port}", cell_style),
                    _p(f"{asset.environment} / {asset.data_sensitivity}", cell_style),
                    _p(hndl_cell_txt, cell_style),
                    _p(scan_txt, cell_style),
                ]
            )
        inv_table = Table(inv_rows, colWidths=[38 * mm, 32 * mm, 26 * mm, 42 * mm, 40 * mm], repeatRows=1)
        inv_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(inv_table)

    # 2. Per-Endpoint Detailed Findings, HNDL, Recommendations, Actions, Comparison
    story.append(_p("2. Per-Endpoint Observed Findings, HNDL & Migration Status", h2_style))
    scanner_versions: set[str] = set()
    openssl_versions: set[str] = set()

    for idx, asset in enumerate(assets, start=1):
        hndl = _safe_asset_hndl(asset)
        demo_banner = " [DEMO / SAMPLE RECORD]" if asset.is_demo_sample else ""
        story.append(
            _p(f"2.{idx} {asset.name} ({asset.host}:{asset.port}){demo_banner}", h3_style)
        )
        story.append(_p(_format_hndl_summary(hndl), body_style))
        story.append(Spacer(1, 3))

        # Phase 4 Risk Intelligence & Migration Prioritization (persisted RiskAssessment preserved verbatim)
        latest_ra = _latest_risk_assessment(asset)
        if latest_ra is None:
            story.append(
                _p(
                    "Phase 4 Risk Intelligence: Unavailable — no persisted RiskAssessment snapshot "
                    "has been recorded for this asset yet.",
                    body_style,
                )
            )
            story.append(Spacer(1, 3))
        else:
            stored_ver = latest_ra.effective_methodology_version
            meth_label = latest_ra.methodology_label
            assessed_str = (
                latest_ra.assessed_at.strftime("%Y-%m-%d %H:%M UTC")
                if latest_ra.assessed_at
                else "N/A"
            )
            hndl_ra_status = (
                f"{latest_ra.hndl_tier} (Urgency: {latest_ra.hndl_urgency_score}/100, "
                f"Mosca Exceeded: {'Yes' if latest_ra.hndl_threshold_exceeded else 'No'})"
                if latest_ra.hndl_urgency_score is not None
                else f"{latest_ra.hndl_tier} (missing/invalid X, Y, or Z inputs)"
            )

            # Derive technical risk score/category & roadmap only from existing evaluators when appropriate;
            # never overwrite or recalculate the persisted RiskAssessment's score, category, priority, or version.
            live_eval = evaluate_asset_risk(asset)
            if latest_ra.is_current_methodology:
                tech_line = (
                    f"{live_eval.technical_risk_score}/100 ({live_eval.technical_risk_category}; "
                    f"raw tech points={latest_ra.technical_risk_points:+g})"
                )
                prio_profile = prioritize_single_asset(asset, risk_eval=live_eval)
                roadmap = build_migration_roadmap(asset, live_eval)
                uncertainty_items = list(prio_profile.uncertainty_notes or live_eval.missing_evidence)
                next_action_txt = prio_profile.suggested_next_action
                assess_req_txt = prio_profile.assessment_requirement
            else:
                tech_line = (
                    f"{latest_ra.technical_risk_points:+g} stored technical points "
                    "(legacy snapshot; separate technical category not stored in Phase4-v1)"
                )
                roadmap = build_migration_roadmap(asset, live_eval)
                uncertainty_items = list(live_eval.missing_evidence)
                next_action_txt = ""
                assess_req_txt = ""

            story.append(
                _p(
                    f"Phase 4 Risk Intelligence (Snapshot #{latest_ra.id}, Assessed: {assessed_str}):",
                    body_style,
                )
            )
            ra_rows = [
                [_p("Risk Intelligence Field", cell_bold), _p("Stored Assessment Value", cell_bold)],
                [
                    _p("Methodology Version", cell_style),
                    _p(f"{stored_ver} ({meth_label})", cell_style),
                ],
                [
                    _p("Overall Risk Score & Category", cell_style),
                    _p(
                        f"{latest_ra.risk_score}/100 ({latest_ra.risk_category}) | "
                        f"Evidence Confidence: {latest_ra.evidence_confidence}",
                        cell_style,
                    ),
                ],
                [_p("Technical Risk", cell_style), _p(tech_line, cell_style)],
                [_p("HNDL Assessment Status", cell_style), _p(hndl_ra_status, cell_style)],
                [
                    _p("Migration Priority", cell_style),
                    _p(
                        f"{latest_ra.priority_score}/100 ({latest_ra.priority_category}) | "
                        f"Trend: {latest_ra.trend_status}",
                        cell_style,
                    ),
                ],
                [
                    _p("Prioritization Methodology", cell_style),
                    _p(PRIORITY_FORMULA_DOC, cell_style),
                ],
            ]
            if next_action_txt:
                ra_rows.append([_p("Suggested Next Action", cell_style), _p(next_action_txt, cell_style)])
            if assess_req_txt:
                ra_rows.append([_p("Assessment Requirement", cell_style), _p(assess_req_txt, cell_style)])
            if uncertainty_items:
                ra_rows.append(
                    [
                        _p("Incomplete Evidence & Limitations", cell_style),
                        _p("; ".join(uncertainty_items), cell_style),
                    ]
                )

            ra_table = Table(ra_rows, colWidths=[52 * mm, 126 * mm], repeatRows=1)
            ra_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                        ("PADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(ra_table)
            story.append(Spacer(1, 3))

            stored_factors = _parse_stored_factors(latest_ra.factors_json)
            if stored_factors:
                story.append(_p("Stored Risk Factor Breakdown:", body_style))
                rf_rows = [
                    [
                        _p("Dimension", cell_bold),
                        _p("Factor & Evidence", cell_bold),
                        _p("Points", cell_bold),
                        _p("Confidence", cell_bold),
                    ]
                ]
                for fac in stored_factors:
                    contrib = fac.get("contribution", 0.0)
                    sign_txt = f"{float(contrib):+g}" if isinstance(contrib, (int, float)) else str(contrib)
                    ev_txt = fac.get("evidence") or ""
                    lim_txt = fac.get("limitations") or ""
                    detail = f"{fac.get('factor', 'N/A')}"
                    if ev_txt:
                        detail += f"\nEvidence: {ev_txt}"
                    if lim_txt:
                        detail += f"\nLimitations: {lim_txt}"
                    rf_rows.append(
                        [
                            _p(fac.get("dimension", "N/A"), cell_style),
                            _p(detail, cell_style),
                            _p(sign_txt, cell_style),
                            _p(fac.get("confidence", "Unknown"), cell_style),
                        ]
                    )
                rf_table = Table(rf_rows, colWidths=[32 * mm, 102 * mm, 18 * mm, 26 * mm], repeatRows=1)
                rf_table.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("PADDING", (0, 0), (-1, -1), 3),
                        ]
                    )
                )
                story.append(rf_table)
                story.append(Spacer(1, 3))

            # Relevant Migration Roadmap Recommendations (top actionable / pending stages)
            relevant_stages = [
                st for st in roadmap if st.status in {"Action Required", "Pending Evidence", "Planned"}
            ][:4]
            if relevant_stages:
                story.append(_p("Relevant Migration Roadmap Recommendations:", body_style))
                for st in relevant_stages:
                    story.append(
                        _p(
                            f"- Stage {st.step_number} ({st.title}) [{st.status} — {st.basis_type}]: "
                            f"{st.guidance} (Ref: {st.evidence_reference})",
                            cell_style,
                        )
                    )
                story.append(Spacer(1, 3))

        latest = asset.latest_scan
        scan_dict = scan_to_dict(latest) if latest else None

        if latest:
            scanner_versions.add(latest.scanner_version)
            if latest.openssl_version:
                openssl_versions.add(latest.openssl_version)

            story.append(
                _p(
                    f"Observed Telemetry ({latest.scanned_at.strftime('%Y-%m-%d %H:%M UTC')}): "
                    f"TLS={latest.tls_version or 'N/A'}, Cipher={latest.cipher_suite or 'N/A'}, "
                    f"Hybrid Probe={latest.hybrid_probe_status} "
                    f"(Group={latest.hybrid_observed_group or 'N/A'}, Source={latest.kex_source or 'N/A'}), "
                    f"Cert Verified={latest.cert_verified} (Chain={latest.cert_chain_verified}, "
                    f"Hostname/SAN={latest.cert_hostname_verified}), "
                    f"DaysToExpiry={latest.cert_days_until_expiry}.",
                    body_style,
                )
            )
            story.append(Spacer(1, 3))

            f_rows = [
                [
                    _p("Domain", cell_bold),
                    _p("Status / Confidence", cell_bold),
                    _p("Finding & Evidence", cell_bold),
                    _p("Limitations", cell_bold),
                ]
            ]
            for f in latest.findings:
                f_rows.append(
                    [
                        _p(f.category, cell_style),
                        _p(f"{f.status}\nConfidence: {f.confidence}", cell_style),
                        _p(f"{f.finding}\nEvidence: {f.evidence}", cell_style),
                        _p(f.limitations, cell_style),
                    ]
                )
            ft = Table(f_rows, colWidths=[28 * mm, 36 * mm, 66 * mm, 48 * mm], repeatRows=1)
            ft.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(ft)
        else:
            story.append(_p("No scans recorded yet for this endpoint.", body_style))

        # Recommendations
        recs = generate_recommendations(scan_dict, hndl)
        if recs:
            story.append(Spacer(1, 3))
            story.append(_p("Prioritized Recommendations:", body_style))
            for r in recs:
                story.append(
                    _p(
                        f"- [{r.priority.upper()}] {r.title}: {r.recommendation} (Basis: {r.evidence_source})",
                        cell_style,
                    )
                )

        # Tracked Migration Actions
        if asset.actions:
            story.append(Spacer(1, 3))
            story.append(_p("Tracked Migration Actions:", body_style))
            a_rows = [
                [
                    _p("Action", cell_bold),
                    _p("Priority", cell_bold),
                    _p("Owner", cell_bold),
                    _p("Status", cell_bold),
                    _p("Target Date", cell_bold),
                ]
            ]
            for act in asset.actions:
                a_rows.append(
                    [
                        _p(f"{act.recommendation}\nEvidence: {act.evidence_source}", cell_style),
                        _p(act.priority.title(), cell_style),
                        _p(act.owner, cell_style),
                        _p(act.status, cell_style),
                        _p(act.target_date.isoformat() if act.target_date else "Not set", cell_style),
                    ]
                )
            at = Table(a_rows, colWidths=[78 * mm, 20 * mm, 32 * mm, 24 * mm, 24 * mm], repeatRows=1)
            at.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#475569")),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 3),
                    ]
                )
            )
            story.append(at)

        # Scan history comparison (latest vs previous) when >= 2 scans exist
        if len(asset.scans) >= 2:
            newest = scan_to_dict(asset.scans[0])
            previous = scan_to_dict(asset.scans[1])
            comp = compare_scans(previous, newest)
            story.append(Spacer(1, 3))
            story.append(
                _p(
                    f"Scan History Comparison (Scan #{previous['id']} -> Scan #{newest['id']}): "
                    f"Changed={comp['counts']['Changed']}, Unchanged={comp['counts']['Unchanged']}, "
                    f"Added={comp['counts']['Added']}, Removed={comp['counts']['Removed']}, "
                    f"Unknown={comp['counts']['Unknown']}.",
                    body_style,
                )
            )
            c_rows = [
                [
                    _p("Attribute", cell_bold),
                    _p("Previous", cell_bold),
                    _p("Latest", cell_bold),
                    _p("Change", cell_bold),
                ]
            ]
            for row in comp["rows"]:
                if row.change_status != "Unchanged":
                    c_rows.append(
                        [
                            _p(row.attribute, cell_style),
                            _p(row.baseline_value, cell_style),
                            _p(row.target_value, cell_style),
                            _p(row.change_status, cell_style),
                        ]
                    )
            if len(c_rows) > 1:
                ct = Table(c_rows, colWidths=[44 * mm, 52 * mm, 52 * mm, 30 * mm], repeatRows=1)
                ct.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
                            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("PADDING", (0, 0), (-1, -1), 3),
                        ]
                    )
                )
                story.append(ct)

        story.append(Spacer(1, 6))

    # 3. Tool Versions & Methodological Limitations
    story.append(_p("3. Tool Versions & Assessment Limitations", h2_style))
    sv_text = ", ".join(sorted(scanner_versions)) if scanner_versions else f"QuantumAudit v{app_version}"
    ov_text = ", ".join(sorted(openssl_versions)) if openssl_versions else "Not invoked or unavailable in recorded scans"
    story.append(_p(f"Scanner Versions Recorded: {sv_text}", body_style))
    story.append(_p(f"OpenSSL CLI Versions Recorded: {ov_text}", body_style))
    story.append(_p(f"Current Risk Intelligence Methodology: {CURRENT_METHODOLOGY_VERSION}", body_style))
    story.append(_p(RISK_LIMITATIONS_DOC, body_style))
    story.append(
        _p(
            "Limitations: Live TLS checks observe a single handshake per scan and do not enumerate every "
            "cipher suite or internal backend behind a reverse proxy. Hybrid key exchange (e.g. X25519MLKEM768) "
            "requires a compatible OpenSSL CLI binary; an unavailable or inconclusive probe does not prove lack "
            "of server support. A confirmed hybrid group proves only that the tested handshake used hybrid key "
            "exchange, not that certificates or the entire organization are quantum-safe.",
            body_style,
        )
    )

    doc.build(story)
    return buffer.getvalue()


def build_lab_experiment_pdf(
    experiment: LabExperiment,
    *,
    app_version: str = "5.0.0-phase5",
) -> bytes:
    """Generate a structured PDF report for a Phase 5 Controlled PQC Lab experiment."""
    buffer = BytesIO()
    title = f"QuantumAudit PQC Lab Experiment #{experiment.id} — {experiment.title}"
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=title,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "QA_LabTitle",
        parent=styles["Heading1"],
        fontSize=16,
        leading=20,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "QA_LabH2",
        parent=styles["Heading2"],
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=8,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "QA_LabBody",
        parent=styles["BodyText"],
        fontSize=8.8,
        leading=12,
        textColor=colors.HexColor("#1F2937"),
    )
    cell_style = ParagraphStyle(
        "QA_LabCell",
        parent=styles["BodyText"],
        fontSize=7.8,
        leading=10,
        textColor=colors.HexColor("#1F2937"),
    )
    cell_bold = ParagraphStyle(
        "QA_LabCellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )
    disclaimer_style = ParagraphStyle(
        "QA_LabDisclaimer",
        parent=body_style,
        backColor=colors.HexColor("#FEF3C7"),
        borderColor=colors.HexColor("#D97706"),
        borderWidth=0.6,
        borderPadding=6,
        textColor=colors.HexColor("#78350F"),
    )

    comparison = compare_experiment_trials(experiment.trials)
    created_str = (
        experiment.created_at.strftime("%Y-%m-%d %H:%M UTC") if experiment.created_at else "N/A"
    )

    story: list[Any] = [
        _p(title, title_style),
        _p(
            f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} | "
            f"Experiment Created: {created_str} | Tool: QuantumAudit v{app_version}",
            body_style,
        ),
        Spacer(1, 5),
        _p(
            "CONTROLLED RESEARCH NOTICE: Hybrid PQC key exchange confirmation covers key exchange "
            "only and NEVER implies post-quantum certificate authentication. "
            + comparison.timing_note,
            disclaimer_style,
        ),
        Spacer(1, 6),
        _p("1. Experiment Scope & Environment", h2_style),
        _p(
            f"Target: {experiment.target_host}:{experiment.target_port} "
            f"(Pinned IP: {experiment.resolved_ip or 'N/A'}, Mode: {experiment.environment_mode}) | "
            f"Status: {experiment.status} | Trials/Profile: {experiment.trials_per_profile}",
            body_style,
        ),
        _p(
            f"OpenSSL CLI: {experiment.openssl_version or 'Unavailable'} | "
            f"Python SSL: {experiment.python_ssl_version}",
            body_style,
        ),
        Spacer(1, 6),
        _p("2. Classical vs. Hybrid Profile Comparison", h2_style),
    ]

    comp_rows = [
        [
            _p("Profile", cell_bold),
            _p("OK / Total", cell_bold),
            _p("Hybrid / Fallback", cell_bold),
            _p("Avg / Min / Max (ms)", cell_bold),
            _p("Observed KEX & Cert Auth", cell_bold),
        ]
    ]
    for s in comparison.profile_summaries:
        dur_txt = (
            f"{s.avg_duration_ms} / {s.min_duration_ms} / {s.max_duration_ms}"
            if s.avg_duration_ms is not None
            else "N/A"
        )
        rate_txt = (
            f"{s.hybrid_confirmation_rate_pct}% hybrid ({s.classical_fallback_trials} fallback)"
            if s.profile_category == "Hybrid"
            else f"{s.classical_negotiation_rate_pct}% classical"
        )
        kex_cert = (
            f"TLS: {', '.join(s.observed_tls_versions) or 'N/A'}\n"
            f"KEX: {', '.join(s.observed_kex_groups) or 'None'}\n"
            f"Auth: {', '.join(s.cert_auth_classifications) or 'Unknown'}"
        )
        comp_rows.append(
            [
                _p(f"{s.profile_label} [{s.profile_category}]", cell_style),
                _p(f"{s.successful_trials}/{s.total_trials} ({s.failed_trials} fail)", cell_style),
                _p(rate_txt, cell_style),
                _p(dur_txt, cell_style),
                _p(kex_cert, cell_style),
            ]
        )

    ct = Table(comp_rows, colWidths=[46 * mm, 24 * mm, 32 * mm, 28 * mm, 48 * mm], repeatRows=1)
    ct.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(ct)

    if comparison.compatibility_observations:
        story.append(Spacer(1, 5))
        story.append(_p("Compatibility & Research Findings:", body_style))
        for obs in comparison.compatibility_observations:
            story.append(_p(f"- {obs}", cell_style))

    story.append(Spacer(1, 6))
    story.append(_p(f"3. Individual Trial Evidence ({len(experiment.trials)} Trials)", h2_style))
    t_rows = [
        [
            _p("#", cell_bold),
            _p("Profile", cell_bold),
            _p("Outcome", cell_bold),
            _p("TLS / Cipher / KEX", cell_bold),
            _p("Cert Auth (Separated)", cell_bold),
            _p("Duration", cell_bold),
        ]
    ]
    for t in experiment.trials:
        dur_cell = f"{t.duration_ms} ms" if t.duration_ms is not None else "N/A"
        tech_cell = (
            f"{t.tls_version or 'N/A'} / {t.cipher_suite or 'N/A'}\n"
            f"KEX: {t.observed_kex_group or 'Not observed'}"
        )
        cert_cell = (
            f"{t.cert_pubkey_type or 'Unknown'} ({t.cert_pubkey_bits or '?'}-bit) · "
            f"{t.cert_signature_alg or 'Unknown'}\n{t.cert_auth_classification}"
        )
        t_rows.append(
            [
                _p(str(t.trial_index), cell_style),
                _p(t.profile_key, cell_style),
                _p(t.outcome_status, cell_style),
                _p(tech_cell, cell_style),
                _p(cert_cell, cell_style),
                _p(dur_cell, cell_style),
            ]
        )
    tt = Table(t_rows, colWidths=[10 * mm, 34 * mm, 30 * mm, 44 * mm, 42 * mm, 18 * mm], repeatRows=1)
    tt.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    story.append(tt)

    if experiment.research_notes:
        story.append(Spacer(1, 6))
        story.append(_p("4. Analyst Research Observations", h2_style))
        story.append(_p(experiment.research_notes, body_style))

    doc.build(story)
    return buffer.getvalue()
