
"""AI Governance Risk Register.

Tracks governance risks independently of application security benchmark scores.
"""

from datetime import datetime, timezone
from uuid import uuid4


SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

RISK_STATUSES = (
    "OPEN",
    "IN_PROGRESS",
    "MITIGATED",
    "ACCEPTED",
    "CLOSED",
)

RISK_CATEGORIES = (
    "AI governance",
    "Data privacy",
    "Transparency and explainability",
    "Human oversight",
    "Risk management",
    "Audit and documentation",
    "Third-party and model risk",
)


def create_risk(
    title,
    description,
    category,
    severity,
    owner,
    mitigation_action,
    target_date=None,
    evidence_reference="",
):
    """Create and validate a governance risk record."""

    required_fields = {
        "title": title,
        "description": description,
        "category": category,
        "owner": owner,
        "mitigation_action": mitigation_action,
    }

    for field, value in required_fields.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field} is required.")

    if category not in RISK_CATEGORIES:
        raise ValueError("Unsupported governance risk category.")

    severity = severity.upper().strip()
    if severity not in SEVERITY_LEVELS:
        raise ValueError("Severity must be LOW, MEDIUM, HIGH or CRITICAL.")

    if target_date is not None and not isinstance(target_date, str):
        raise ValueError("target_date must be a string or None.")

    return {
        "risk_id": str(uuid4()),
        "title": title.strip(),
        "description": description.strip(),
        "category": category,
        "severity": severity,
        "owner": owner.strip(),
        "mitigation_action": mitigation_action.strip(),
        "status": "OPEN",
        "target_date": target_date,
        "evidence_reference": evidence_reference.strip(),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }


def update_risk_status(risk, new_status):
    """Update a risk status and its timestamp."""

    if new_status not in RISK_STATUSES:
        raise ValueError("Unsupported risk status.")

    updated_risk = risk.copy()
    updated_risk["status"] = new_status
    updated_risk["updated_at"] = datetime.now(timezone.utc).isoformat()

    return updated_risk


def update_risk_owner(risk, new_owner):
    """Assign or change the accountable risk owner."""

    if not isinstance(new_owner, str) or not new_owner.strip():
        raise ValueError("A risk owner is required.")

    updated_risk = risk.copy()
    updated_risk["owner"] = new_owner.strip()
    updated_risk["updated_at"] = datetime.now(timezone.utc).isoformat()

    return updated_risk


def calculate_risk_priority(risk):
    """Return a simple priority score for sorting risks."""

    weights = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4,
    }

    return weights.get(risk.get("severity", "").upper(), 0)


def summarize_risks(risks):
    """Summarize risk register records."""

    summary = {
        "total_risks": len(risks),
        "open_risks": 0,
        "in_progress_risks": 0,
        "mitigated_risks": 0,
        "accepted_risks": 0,
        "closed_risks": 0,
        "critical_risks": 0,
        "high_risks": 0,
        "medium_risks": 0,
        "low_risks": 0,
    }

    status_keys = {
        "OPEN": "open_risks",
        "IN_PROGRESS": "in_progress_risks",
        "MITIGATED": "mitigated_risks",
        "ACCEPTED": "accepted_risks",
        "CLOSED": "closed_risks",
    }

    severity_keys = {
        "CRITICAL": "critical_risks",
        "HIGH": "high_risks",
        "MEDIUM": "medium_risks",
        "LOW": "low_risks",
    }

    for risk in risks:
        status_key = status_keys.get(risk.get("status"))
        severity_key = severity_keys.get(risk.get("severity"))

        if status_key:
            summary[status_key] += 1

        if severity_key:
            summary[severity_key] += 1

    return summary


def sort_risks_by_priority(risks):
    """Return risks ordered from highest to lowest severity."""

    return sorted(
        risks,
        key=calculate_risk_priority,
        reverse=True,
    )
