
"""
AI Governance Analytics
-----------------------
Reporting and dashboard analytics for AI governance assessments.

Governance metrics remain separate from the existing security
benchmark risk score.
"""

from collections import Counter
from typing import Any, Dict, List, Optional

from governance_store import (
    get_governance_assessments,
    get_governance_assessment_details,
    get_governance_risks,
)


def get_governance_dashboard_metrics(
    system_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Return high-level governance dashboard metrics."""

    assessments = get_governance_assessments(
        system_id=system_id,
        limit=1000,
    )

    if not assessments:
        return {
            "total_assessments": 0,
            "systems_assessed": 0,
            "average_maturity": 0.0,
            "failed_controls": 0,
            "passed_controls": 0,
            "not_applicable_controls": 0,
            "risk_distribution": {},
            "latest_assessment": None,
        }

    total_maturity = sum(
        float(item["maturity_score"]) for item in assessments
    )

    risk_distribution = dict(
        Counter(item["risk_level"] for item in assessments)
    )

    return {
        "total_assessments": len(assessments),
        "systems_assessed": len({
            item["system_id"] for item in assessments
        }),
        "average_maturity": round(
            total_maturity / len(assessments), 2
        ),
        "failed_controls": sum(
            item["failed_controls"] for item in assessments
        ),
        "passed_controls": sum(
            item["passed_controls"] for item in assessments
        ),
        "not_applicable_controls": sum(
            item["not_applicable_controls"] for item in assessments
        ),
        "risk_distribution": risk_distribution,
        "latest_assessment": assessments[0],
    }


def get_governance_risk_distribution(
    system_id: Optional[str] = None,
) -> Dict[str, int]:
    """Count assessments by governance risk level."""

    assessments = get_governance_assessments(
        system_id=system_id,
        limit=1000,
    )

    return dict(
        Counter(item["risk_level"] for item in assessments)
    )


def get_control_failure_summary(
    system_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Identify controls that fail most frequently."""

    assessments = get_governance_assessments(
        system_id=system_id,
        limit=1000,
    )

    failures = Counter()
    assessed = Counter()

    for assessment in assessments:
        details = get_governance_assessment_details(
            assessment["assessment_id"]
        )

        if not details:
            continue

        for control in details.get("control_results", []):
            control_id = control["control_id"]
            status = str(control["status"]).upper()

            if status == "NOT_APPLICABLE":
                continue

            if status not in {"PASS", "FAIL"}:
                continue

            assessed[control_id] += 1

            if status == "FAIL":
                failures[control_id] += 1

    results = []

    for control_id, total in assessed.items():
        failed = failures[control_id]

        results.append({
            "control_id": control_id,
            "assessed_count": total,
            "failed_count": failed,
            "failure_rate_percent": round(
                (failed / total) * 100, 2
            ),
        })

    return sorted(
        results,
        key=lambda item: (
            item["failure_rate_percent"],
            item["failed_count"],
        ),
        reverse=True,
    )


def get_governance_maturity_trend(
    system_id: str,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """Return chronological maturity history for one AI system."""

    if not system_id or not system_id.strip():
        raise ValueError("System ID is required.")

    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("Limit must be a positive integer.")

    assessments = get_governance_assessments(
        system_id=system_id,
        limit=limit,
    )

    trend = [
        {
            "assessment_id": item["assessment_id"],
            "assessed_at": item["assessed_at"],
            "maturity_score": float(item["maturity_score"]),
            "risk_level": item["risk_level"],
            "passed_controls": item["passed_controls"],
            "failed_controls": item["failed_controls"],
        }
        for item in assessments
    ]

    return sorted(
        trend,
        key=lambda item: item["assessed_at"],
    )


def get_governance_assessment_report(
    assessment_id: str,
) -> Optional[Dict[str, Any]]:
    """Build a detailed report for a single assessment."""

    if not assessment_id or not assessment_id.strip():
        raise ValueError("Assessment ID is required.")

    details = get_governance_assessment_details(assessment_id)

    if not details:
        return None

    controls = details.get("control_results", [])
    risks = details.get("risks", [])
    approvals = details.get("approvals", [])

    failed_controls = [
        control for control in controls
        if str(control["status"]).upper() == "FAIL"
    ]

    return {
        "assessment_id": details["assessment_id"],
        "system_id": details["system_id"],
        "system_name": details["system_name"],
        "business_purpose": details["business_purpose"],
        "assessed_at": details["assessed_at"],
        "maturity_score": details["maturity_score"],
        "risk_level": details["risk_level"],
        "total_controls": details["total_controls"],
        "passed_controls": details["passed_controls"],
        "failed_controls": details["failed_controls"],
        "not_applicable_controls": details[
            "not_applicable_controls"
        ],
        "failed_control_details": failed_controls,
        "risks": risks,
        "approvals": approvals,
    }


def get_governance_risk_metrics(
    system_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Return portfolio risk metrics from persistent governance records."""

    risks = get_governance_risks()

    if system_id:
        system_assessment_ids = {
            item["assessment_id"]
            for item in get_governance_assessments(
                system_id=system_id,
                limit=1000,
            )
        }

        risks = [
            risk for risk in risks
            if risk.get("assessment_id") in system_assessment_ids
        ]

    status_distribution = Counter(
        str(risk.get("status", "")).upper()
        for risk in risks
    )

    severity_distribution = Counter(
        str(risk.get("severity", "")).upper()
        for risk in risks
    )

    open_risks = [
        risk for risk in risks
        if str(risk.get("status", "")).upper() == "OPEN"
    ]

    in_progress_risks = [
        risk for risk in risks
        if str(risk.get("status", "")).upper() == "IN_PROGRESS"
    ]

    active_risks = open_risks + in_progress_risks

    return {
        "total_risks": len(risks),
        "open_risks": len(open_risks),
        "in_progress_risks": len(in_progress_risks),
        "active_risks": len(active_risks),
        "critical_open_risks": sum(
            str(risk.get("severity", "")).upper() == "CRITICAL"
            for risk in open_risks
        ),
        "high_open_risks": sum(
            str(risk.get("severity", "")).upper() == "HIGH"
            for risk in open_risks
        ),
        "mitigated_risks": status_distribution.get("MITIGATED", 0),
        "accepted_risks": status_distribution.get("ACCEPTED", 0),
        "closed_risks": status_distribution.get("CLOSED", 0),
        "status_distribution": dict(status_distribution),
        "severity_distribution": dict(severity_distribution),
    }
