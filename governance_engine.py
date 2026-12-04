
"""
AI Governance Assessment Engine
--------------------------------
Provides structured AI governance controls, assessment validation,
maturity scoring, and governance risk classification.

Framework references:
- NIST AI Risk Management Framework (AI RMF)
- ISO/IEC 42001
- ISO/IEC 23894
- EU AI Act (where applicable)

Framework alignment does not imply certification or compliance.
"""

from typing import Any, Dict, List


ASSESSMENT_STATUSES = {"PASS", "FAIL", "NOT_APPLICABLE"}

RISK_LEVELS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


GOVERNANCE_CONTROLS = [
    {
        "id": "GOV-01",
        "domain": "AI System Inventory",
        "title": "AI system inventory and business purpose",
        "description": (
            "Is the AI system documented with its intended purpose, "
            "owner, users, and business context?"
        ),
    },
    {
        "id": "GOV-02",
        "domain": "Data Privacy and Protection",
        "title": "Data privacy and protection",
        "description": (
            "Are data sources, personal data risks, retention, "
            "and access controls documented?"
        ),
    },
    {
        "id": "GOV-03",
        "domain": "Transparency and Explainability",
        "title": "Transparency and explainability",
        "description": (
            "Are AI outputs, limitations, and relevant explanations "
            "communicated to stakeholders?"
        ),
    },
    {
        "id": "GOV-04",
        "domain": "Human Oversight",
        "title": "Human oversight and accountability",
        "description": (
            "Are human review, escalation, and intervention "
            "responsibilities defined?"
        ),
    },
    {
        "id": "GOV-05",
        "domain": "Risk Management",
        "title": "Risk ownership and mitigation",
        "description": (
            "Are AI risks identified, assigned to owners, "
            "and supported by mitigation plans?"
        ),
    },
    {
        "id": "GOV-06",
        "domain": "Audit and Documentation",
        "title": "Audit evidence and approval status",
        "description": (
            "Are assessment records, supporting evidence, "
            "and approval decisions maintained?"
        ),
    },
]


def get_governance_controls() -> List[Dict[str, str]]:
    """Return a copy of the governance control catalogue."""
    return [control.copy() for control in GOVERNANCE_CONTROLS]


def classify_governance_risk(
    failed_controls: int,
    total_applicable: int,
) -> str:
    """
    Classify governance risk based on the proportion of failed controls.

    This is a project-defined screening rule, not a regulatory standard.
    """
    if failed_controls < 0 or total_applicable < 0:
        raise ValueError("Control counts cannot be negative.")

    if failed_controls > total_applicable:
        raise ValueError(
            "Failed controls cannot exceed applicable controls."
        )

    if total_applicable == 0:
        return "NOT_ASSESSED"

    failure_rate = failed_controls / total_applicable

    if failure_rate >= 0.75:
        return "CRITICAL"
    if failure_rate >= 0.50:
        return "HIGH"
    if failure_rate >= 0.25:
        return "MEDIUM"

    return "LOW"


def calculate_maturity_score(
    passed_controls: int,
    applicable_controls: int,
) -> float:
    """
    Calculate a project-defined governance maturity score from 1 to 5.

    Mapping:
    - 0% pass: 1.0
    - 1-25% pass: 2.0
    - 26-50% pass: 3.0
    - 51-75% pass: 4.0
    - 76-100% pass: 5.0

    Not Applicable controls are excluded from the denominator.
    """
    if passed_controls < 0 or applicable_controls < 0:
        raise ValueError("Control counts cannot be negative.")

    if passed_controls > applicable_controls:
        raise ValueError(
            "Passed controls cannot exceed applicable controls."
        )

    if applicable_controls == 0:
        return 0.0

    pass_rate = passed_controls / applicable_controls

    if pass_rate == 0:
        return 1.0
    if pass_rate <= 0.25:
        return 2.0
    if pass_rate <= 0.50:
        return 3.0
    if pass_rate <= 0.75:
        return 4.0

    return 5.0


def assess_governance(
    system_name: str,
    business_purpose: str,
    control_responses: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Validate and summarize a governance assessment.

    Each control response must contain:
    - control_id
    - status: PASS, FAIL, or NOT_APPLICABLE

    Optional:
    - comments
    - evidence

    All six controls must be submitted exactly once.
    """
    if not isinstance(system_name, str) or not system_name.strip():
        raise ValueError("System name is required.")

    if not isinstance(business_purpose, str) or not business_purpose.strip():
        raise ValueError("Business purpose is required.")

    if not isinstance(control_responses, list):
        raise ValueError("Control responses must be a list.")

    expected_ids = {control["id"] for control in GOVERNANCE_CONTROLS}
    submitted_ids = set()
    normalized_responses = []

    for response in control_responses:
        if not isinstance(response, dict):
            raise ValueError("Each control response must be a dictionary.")

        control_id = response.get("control_id")

        if control_id not in expected_ids:
            raise ValueError(f"Unknown control ID: {control_id}")

        if control_id in submitted_ids:
            raise ValueError(f"Duplicate control ID: {control_id}")

        submitted_ids.add(control_id)

        status = response.get("status", "")
        if not isinstance(status, str):
            raise ValueError(f"Invalid status for {control_id}.")

        status = status.strip().upper()

        if status not in ASSESSMENT_STATUSES:
            raise ValueError(
                f"Invalid status for {control_id}. "
                f"Allowed values: {sorted(ASSESSMENT_STATUSES)}"
            )

        comments = response.get("comments", "")
        evidence = response.get("evidence", "")

        if not isinstance(comments, str) or not isinstance(evidence, str):
            raise ValueError(
                f"Comments and evidence must be text for {control_id}."
            )

        normalized_responses.append(
            {
                "control_id": control_id,
                "status": status,
                "comments": comments.strip(),
                "evidence": evidence.strip(),
            }
        )

    missing_ids = expected_ids - submitted_ids

    if missing_ids:
        raise ValueError(
            f"Missing governance controls: {sorted(missing_ids)}"
        )

    passed = sum(
        item["status"] == "PASS"
        for item in normalized_responses
    )

    failed = sum(
        item["status"] == "FAIL"
        for item in normalized_responses
    )

    not_applicable = sum(
        item["status"] == "NOT_APPLICABLE"
        for item in normalized_responses
    )

    applicable = passed + failed

    maturity_score = calculate_maturity_score(
        passed,
        applicable,
    )

    risk_level = classify_governance_risk(
        failed,
        applicable,
    )

    return {
        "system_name": system_name.strip(),
        "business_purpose": business_purpose.strip(),
        "total_controls": len(GOVERNANCE_CONTROLS),
        "passed_controls": passed,
        "failed_controls": failed,
        "not_applicable_controls": not_applicable,
        "applicable_controls": applicable,
        "maturity_score": maturity_score,
        "risk_level": risk_level,
        "control_results": normalized_responses,
    }
