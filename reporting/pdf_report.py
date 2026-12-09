"""ReportLab PDF audit report generator for QuantumAudit."""

from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from assets.service import asset_hndl, scan_to_dict
from history.comparison import compare_scans
from migration.recommendations import generate_recommendations
from storage.models import Asset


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
            hndl = asset_hndl(asset)
            latest = asset.latest_scan
            demo_tag = " [DEMO SAMPLE]" if asset.is_demo_sample else ""
            scan_txt = (
                f"{latest.summary_label} ({latest.scanned_at.strftime('%Y-%m-%d %H:%M UTC')})"
                if latest
                else "Not yet scanned"
            )
            inv_rows.append(
                [
                    _p(f"{asset.name}{demo_tag}\nOwner: {asset.owner}", cell_style),
                    _p(f"{asset.host}:{asset.port}", cell_style),
                    _p(f"{asset.environment} / {asset.data_sensitivity}", cell_style),
                    _p(
                        f"{hndl.arithmetic_display}\nUrgency: {hndl.urgency_score}/100 ({hndl.priority_tier})",
                        cell_style,
                    ),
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
        hndl = asset_hndl(asset)
        demo_banner = " [DEMO / SAMPLE RECORD]" if asset.is_demo_sample else ""
        story.append(
            _p(f"2.{idx} {asset.name} ({asset.host}:{asset.port}){demo_banner}", h3_style)
        )
        story.append(
            _p(
                f"HNDL Planning Calculation: X={hndl.x_confidentiality_years:g}y (confidentiality) + "
                f"Y={hndl.y_migration_years:g}y (migration) = {hndl.combined_years:g}y vs "
                f"Z={hndl.z_quantum_horizon_years:g}y (assumed horizon). Verdict: {hndl.verdict} "
                f"Planning Urgency Score: {hndl.urgency_score}/100 ({hndl.priority_tier}). "
                "(Note: Z is an assumption, not a forecast; score is not an attack probability.)",
                body_style,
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
