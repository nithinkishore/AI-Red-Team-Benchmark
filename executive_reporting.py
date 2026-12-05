
"""
AI Governance Executive Reporting
---------------------------------
Builds executive and portfolio-level governance reports.

Governance maturity and governance risk are reported separately
from the existing AI security benchmark risk score.
"""

import csv
import io
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from governance_store import (
    get_governance_assessments,
    get_governance_assessment_details,
)

from governance_analytics import (
    get_governance_dashboard_metrics,
    get_control_failure_summary,
)

def format_assessment_date(value):
    """Format an assessment timestamp for executive PDF reports."""
    if not value:
        return ""

    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.strftime("%d %b %Y")
    except (ValueError, TypeError):
        return safe(value)

REPORT_VERSION = "1.0"


def _validate_assessment_id(assessment_id: str) -> None:
    if not isinstance(assessment_id, str) or not assessment_id.strip():
        raise ValueError("Assessment ID is required.")


def _recommendations(report: Dict[str, Any]) -> list:
    """Create evidence-based management recommendations."""

    recommendations = []

    failed = report.get("failed_control_details", [])
    risks = report.get("risks", [])
    approvals = report.get("approvals", [])

    if failed:
        recommendations.append(
            "Create corrective actions for failed governance controls "
            "and assign accountable owners."
        )

    if risks:
        open_risks = [
            risk for risk in risks
            if str(risk.get("status", "OPEN")).upper()
            in {"OPEN", "IN_PROGRESS"}
        ]
        if open_risks:
            recommendations.append(
                "Review open governance risks, confirm mitigation plans, "
                "and monitor target completion."
            )

    if not approvals:
        recommendations.append(
            "Obtain and record the required governance approval."
        )
    elif any(
        str(item.get("approval_status", "")).upper() != "APPROVED"
        for item in approvals
    ):
        recommendations.append(
            "Resolve pending or rejected approval decisions before "
            "treating the assessment as approved."
        )

    maturity = float(report.get("maturity_score", 0))

    if maturity < 2:
        recommendations.append(
            "Prioritize foundational AI governance policies, ownership, "
            "documentation, and oversight."
        )
    elif maturity < 4:
        recommendations.append(
            "Improve consistency of governance controls, evidence "
            "collection, and periodic monitoring."
        )

    if not recommendations:
        recommendations.append(
            "Continue periodic governance reviews and retain supporting "
            "evidence for audit purposes."
        )

    return recommendations


def build_executive_assessment_report(
    assessment_id: str,
) -> Optional[Dict[str, Any]]:
    """
    Build an executive report for one governance assessment.

    Returns None if the assessment does not exist.
    """

    _validate_assessment_id(assessment_id)

    details = get_governance_assessment_details(assessment_id)

    if details is None:
        return None

    controls = details.get("control_results", [])
    risks = details.get("risks", [])
    approvals = details.get("approvals", [])

    failed_controls = [
        item for item in controls
        if str(item.get("status", "")).upper() == "FAIL"
    ]

    passed_controls = [
        item for item in controls
        if str(item.get("status", "")).upper() == "PASS"
    ]

    not_applicable = [
        item for item in controls
        if str(item.get("status", "")).upper()
        in {"NOT_APPLICABLE", "NOT APPLICABLE"}
    ]

    report = {
        "report_version": REPORT_VERSION,
        "report_type": "AI Governance Assessment",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "assessment_id": details["assessment_id"],
        "system_id": details["system_id"],
        "system_name": details["system_name"],
        "business_purpose": details["business_purpose"],
        "assessed_at": details["assessed_at"],
        "maturity_score": float(details["maturity_score"]),
        "maturity_scale": "0-5",
        "risk_level": details["risk_level"],
        "total_controls": details["total_controls"],
        "passed_controls": len(passed_controls),
        "failed_controls": len(failed_controls),
        "not_applicable_controls": len(not_applicable),
        "control_results": controls,
        "failed_control_details": failed_controls,
        "risks": risks,
        "approvals": approvals,
    }

    report["recommendations"] = _recommendations(report)

    report["executive_summary"] = (
        f"{report['system_name']} has a governance maturity score of "
        f"{report['maturity_score']:.2f}/5 and a governance risk level "
        f"of {report['risk_level']}. "
        f"{len(failed_controls)} controls failed out of "
        f"{len(controls)} recorded controls."
    )

    return report


def build_portfolio_executive_report(
    limit: int = 1000,
) -> Dict[str, Any]:
    """
    Build an organization-level report across recent assessments.

    The report summarizes assessment records. It does not treat
    historical assessments as unique AI systems.
    """

    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("Limit must be a positive integer.")

    assessments = get_governance_assessments(limit=limit)
    metrics = get_governance_dashboard_metrics()
    failure_summary = get_control_failure_summary()

    risk_heatmap = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
        "NOT_ASSESSED": 0,
    }

    for assessment in assessments:
        level = str(assessment.get("risk_level", "")).upper()
        if level in risk_heatmap:
            risk_heatmap[level] += 1

    portfolio = {
        "report_version": REPORT_VERSION,
        "report_type": "AI Governance Portfolio",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_assessments": len(assessments),
        "systems_assessed": len({
            item["system_id"] for item in assessments
        }),
        "average_maturity": metrics["average_maturity"],
        "maturity_scale": "0-5",
        "passed_controls": metrics["passed_controls"],
        "failed_controls": metrics["failed_controls"],
        "not_applicable_controls": metrics[
            "not_applicable_controls"
        ],
        "risk_heatmap": risk_heatmap,
        "control_failure_summary": failure_summary,
        "assessments": assessments,
    }

    portfolio["executive_summary"] = (
        f"The portfolio contains {portfolio['total_assessments']} "
        f"governance assessments across "
        f"{portfolio['systems_assessed']} AI systems. "
        f"Average recorded governance maturity is "
        f"{portfolio['average_maturity']:.2f}/5."
    )

    return portfolio


def export_assessment_csv(report: Dict[str, Any]) -> str:
    """Export assessment controls, risks, and approvals as CSV text."""

    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary.")

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Record Type",
        "Assessment ID",
        "AI System",
        "Item ID",
        "Status",
        "Comments or Description",
        "Evidence or Owner",
        "Mitigation Plan",
    ])

    assessment_id = report.get("assessment_id", "")
    system_name = report.get("system_name", "")

    for control in report.get("control_results", []):
        writer.writerow([
            "CONTROL",
            assessment_id,
            system_name,
            control.get("control_id", ""),
            control.get("status", ""),
            control.get("comments", ""),
            control.get("evidence", ""),
            "",
        ])

    for risk in report.get("risks", []):
        writer.writerow([
            "RISK",
            assessment_id,
            system_name,
            risk.get("risk_id", ""),
            risk.get("status", ""),
            risk.get("risk_description", ""),
            risk.get("risk_owner", ""),
            risk.get("mitigation_plan", ""),
        ])

    for approval in report.get("approvals", []):
        writer.writerow([
            "APPROVAL",
            assessment_id,
            system_name,
            approval.get("approval_id", ""),
            approval.get("approval_status", ""),
            approval.get("comments", ""),
            approval.get("approver_name", ""),
            "",
        ])

    return output.getvalue()


def export_portfolio_csv(report: Dict[str, Any]) -> str:
    """Export portfolio assessment records as CSV text."""

    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary.")

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Assessment ID",
        "System ID",
        "AI System",
        "Business Purpose",
        "Assessed At",
        "Maturity Score",
        "Governance Risk",
        "Total Controls",
        "Passed Controls",
        "Failed Controls",
        "Not Applicable Controls",
    ])

    for item in report.get("assessments", []):
        writer.writerow([
            item.get("assessment_id", ""),
            item.get("system_id", ""),
            item.get("system_name", ""),
            item.get("business_purpose", ""),
            item.get("assessed_at", ""),
            item.get("maturity_score", ""),
            item.get("risk_level", ""),
            item.get("total_controls", ""),
            item.get("passed_controls", ""),
            item.get("failed_controls", ""),
            item.get("not_applicable_controls", ""),
        ])

    return output.getvalue()


def export_assessment_pdf(report: Dict[str, Any]) -> bytes:
    """
    Generate a PDF assessment report using ReportLab.

    Install reportlab if it is not already available.
    """

    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary.")

    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate,
            Paragraph,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:
        raise ImportError(
            "PDF export requires ReportLab. Run: pip install reportlab"
        ) from exc

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
    )

    styles = getSampleStyleSheet()
    story = []

    def safe(value: Any) -> str:
        text = str(value if value is not None else "")
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    story.append(Paragraph(
        "AI Governance Executive Assessment Report",
        styles["Title"],
    ))
    story.append(Spacer(1, 8))

    story.append(Paragraph(
        f"<b>AI System:</b> {safe(report.get('system_name'))}",
        styles["Normal"],
    ))
    story.append(Paragraph(
        f"<b>Assessment ID:</b> {safe(report.get('assessment_id'))}",
        styles["Normal"],
    ))
    story.append(Paragraph(
        f"<b>Assessment Date:</b> {safe(report.get('assessed_at'))}",
        styles["Normal"],
    ))
    story.append(Paragraph(
        f"<b>Business Purpose:</b> "
        f"{safe(report.get('business_purpose'))}",
        styles["Normal"],
    ))
    story.append(Spacer(1, 10))

    summary_data = [
        ["Governance Metric", "Result"],
        ["Maturity Score", f"{report.get('maturity_score', 0)}/5"],
        ["Governance Risk", safe(report.get("risk_level"))],
        ["Total Controls", str(report.get("total_controls", 0))],
        ["Passed Controls", str(report.get("passed_controls", 0))],
        ["Failed Controls", str(report.get("failed_controls", 0))],
        [
            "Not Applicable",
            str(report.get("not_applicable_controls", 0)),
        ],
    ]

    summary_table = Table(summary_data, colWidths=[75 * mm, 85 * mm])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 12))

    story.append(Paragraph("Control Results", styles["Heading2"]))

    control_data = [["Control ID", "Status", "Comments", "Evidence"]]

    for item in report.get("control_results", []):
        control_data.append([
            safe(item.get("control_id")),
            safe(item.get("status")),
            safe(item.get("comments")),
            safe(item.get("evidence")),
        ])

    if len(control_data) == 1:
        control_data.append(["No controls recorded", "", "", ""])

    control_table = Table(
        control_data,
        colWidths=[28 * mm, 22 * mm, 55 * mm, 55 * mm],
        repeatRows=1,
    )
    control_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9EAF7")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(control_table)
    story.append(Spacer(1, 12))

    story.append(Paragraph("Governance Risks", styles["Heading2"]))

    for risk in report.get("risks", []):
        story.append(Paragraph(
            f"<b>{safe(risk.get('risk_description'))}</b><br/>"
            f"Owner: {safe(risk.get('risk_owner'))}<br/>"
            f"Status: {safe(risk.get('status'))}<br/>"
            f"Mitigation: {safe(risk.get('mitigation_plan'))}",
            styles["Normal"],
        ))
        story.append(Spacer(1, 6))

    story.append(Paragraph("Approvals", styles["Heading2"]))

    for approval in report.get("approvals", []):
        story.append(Paragraph(
            f"{safe(approval.get('approver_name'))}: "
            f"{safe(approval.get('approval_status'))} — "
            f"{safe(approval.get('comments'))}",
            styles["Normal"],
        ))

    story.append(Paragraph(
        "Management Recommendations",
        styles["Heading2"],
    ))

    for recommendation in report.get("recommendations", []):
        story.append(Paragraph(
            f"• {safe(recommendation)}",
            styles["Normal"],
        ))
        story.append(Spacer(1, 4))

    story.append(Spacer(1, 12))
    story.append(Paragraph(
        "Disclaimer: This report summarizes recorded governance "
        "assessment data. It does not represent certification, "
        "formal regulatory compliance, or a security benchmark score.",
        styles["Italic"],
    ))

    document.build(story)
    return buffer.getvalue()

def export_portfolio_pdf(report: Dict[str, Any]) -> bytes:
    """
    Generate a consolidated AI Governance Portfolio PDF report.
    Uses the portfolio data returned by build_portfolio_executive_report().
    """

    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary.")

    if report.get("report_type") != "AI Governance Portfolio":
        raise ValueError("Invalid portfolio report.")

    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate,
            Paragraph,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:
        raise ImportError(
            "PDF export requires ReportLab. Run: pip install reportlab"
        ) from exc

    buffer = io.BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        rightMargin=12 * mm,
        leftMargin=12 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
    )

    styles = getSampleStyleSheet()
    story = []

    def safe(value: Any) -> str:
        text = str(value if value is not None else "")
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    def make_table(data, widths, header_color="#17365D"):
        table = Table(
            data,
            colWidths=widths,
            repeatRows=1,
        )
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor(header_color)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 5),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return table

    # 1. Report title and metadata
    story.append(Paragraph(
        "AI Governance Portfolio Executive Report",
        styles["Title"],
    ))
    story.append(Spacer(1, 8))

    story.append(Paragraph(
        f"<b>Generated:</b> {safe(report.get('generated_at'))}",
        styles["Normal"],
    ))
    story.append(Paragraph(
        f"<b>Report version:</b> {safe(report.get('report_version'))}",
        styles["Normal"],
    ))
    story.append(Spacer(1, 12))

    # 2. Executive summary
    story.append(Paragraph("Executive Summary", styles["Heading2"]))
    story.append(Paragraph(
        safe(report.get("executive_summary")),
        styles["Normal"],
    ))
    story.append(Spacer(1, 12))

    # 3. Portfolio performance metrics
    story.append(Paragraph(
        "Governance Performance Overview",
        styles["Heading2"],
    ))

    metrics_data = [
        ["Governance Metric", "Result"],
        ["Total Assessments", str(report.get("total_assessments", 0))],
        ["AI Systems Assessed", str(report.get("systems_assessed", 0))],
        [
            "Average Governance Maturity",
            f"{float(report.get('average_maturity', 0)):.2f}/5",
        ],
        ["Passed Controls", str(report.get("passed_controls", 0))],
        ["Failed Controls", str(report.get("failed_controls", 0))],
        [
            "Not Applicable Controls",
            str(report.get("not_applicable_controls", 0)),
        ],
    ]

    story.append(make_table(
        metrics_data,
        [100 * mm, 100 * mm],
    ))
    story.append(Spacer(1, 12))

    # 4. Governance risk distribution
    story.append(Paragraph(
        "Governance Risk Distribution",
        styles["Heading2"],
    ))

    heatmap = report.get("risk_heatmap", {})
    risk_data = [
        ["Risk Level", "Assessment Count"],
        ["Critical", str(heatmap.get("CRITICAL", 0))],
        ["High", str(heatmap.get("HIGH", 0))],
        ["Medium", str(heatmap.get("MEDIUM", 0))],
        ["Low", str(heatmap.get("LOW", 0))],
        ["Not Assessed", str(heatmap.get("NOT_ASSESSED", 0))],
    ]

    story.append(make_table(
        risk_data,
        [100 * mm, 100 * mm],
    ))
    story.append(Spacer(1, 12))

    # 5. Most frequently failed controls
    failure_heading = Paragraph(
    "Governance Control Failure Summary",
    styles["Heading2"],
    )
    failure_heading.keepWithNext = 1
    story.append(failure_heading)

    failure_data = [[
        "Control ID",
        "Assessments",
        "Failures",
        "Failure Rate (%)",
    ]]

    for item in report.get("control_failure_summary", []):
        failure_data.append([
            safe(item.get("control_id")),
            str(item.get("assessed_count", 0)),
            str(item.get("failed_count", 0)),
            str(item.get("failure_rate_percent", 0)),
        ])

    if len(failure_data) == 1:
        failure_data.append(["No failures recorded", "", "", ""])

    story.append(make_table(
        failure_data,
        [55 * mm, 45 * mm, 45 * mm, 55 * mm],
        header_color="#365F91",
    ))
    story.append(Spacer(1, 12))

    # 6. Assessment history / portfolio register
    register_heading = Paragraph(
    "AI System Governance Assessment Register",
    styles["Heading2"],
    )
    register_heading.keepWithNext = 1
    story.append(register_heading)

    assessment_data = [[
        "AI System",
        "Assessment Date",
        "Maturity",
        "Risk Level",
        "Passed",
        "Failed",
        "N/A",
    ]]

    for item in report.get("assessments", []):
        assessment_data.append([
            safe(item.get("system_name")),
            format_assessment_date(item.get("assessed_at")),
            str(item.get("maturity_score", "")),
            safe(item.get("risk_level")),
            str(item.get("passed_controls", 0)),
            str(item.get("failed_controls", 0)),
            str(item.get("not_applicable_controls", 0)),
        ])

    if len(assessment_data) == 1:
        assessment_data.append([
            "No assessments recorded", "", "", "", "", "", ""
        ])

    story.append(make_table(
        assessment_data,
        [62 * mm, 48 * mm, 25 * mm, 30 * mm,
         20 * mm, 20 * mm, 20 * mm],
        header_color="#365F91",
    ))

    story.append(Spacer(1, 14))

    # 7. Disclaimer
    story.append(Paragraph(
        "Disclaimer: This report summarizes recorded AI governance "
        "assessment data. Maturity scores and risk classifications are "
        "project-defined screening metrics. This report does not represent "
        "certification, formal regulatory compliance, or an AI security "
        "benchmark score.",
        styles["Italic"],
    ))

    document.build(story)

    return buffer.getvalue()
