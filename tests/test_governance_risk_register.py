
import pytest

from governance_risk_register import (
    create_risk,
    update_risk_status,
    update_risk_owner,
    summarize_risks,
    sort_risks_by_priority,
)


def sample_risk(severity="HIGH"):
    return create_risk(
        title="Missing human oversight process",
        description="No documented escalation workflow exists.",
        category="Human oversight",
        severity=severity,
        owner="AI Project Manager",
        mitigation_action="Define human review and escalation procedures.",
        evidence_reference="Project README",
    )


def test_create_risk():
    risk = sample_risk()

    assert risk["title"] == "Missing human oversight process"
    assert risk["severity"] == "HIGH"
    assert risk["status"] == "OPEN"
    assert risk["owner"] == "AI Project Manager"


def test_invalid_severity():
    with pytest.raises(ValueError):
        sample_risk("URGENT")


def test_update_status():
    risk = sample_risk()
    updated = update_risk_status(risk, "IN_PROGRESS")

    assert updated["status"] == "IN_PROGRESS"
    assert risk["status"] == "OPEN"


def test_update_owner():
    risk = sample_risk()
    updated = update_risk_owner(risk, "Governance Lead")

    assert updated["owner"] == "Governance Lead"
    assert risk["owner"] == "AI Project Manager"


def test_risk_summary():
    risks = [
        sample_risk("CRITICAL"),
        sample_risk("HIGH"),
        sample_risk("LOW"),
    ]

    summary = summarize_risks(risks)

    assert summary["total_risks"] == 3
    assert summary["open_risks"] == 3
    assert summary["critical_risks"] == 1
    assert summary["high_risks"] == 1
    assert summary["low_risks"] == 1


def test_sort_risks_by_priority():
    risks = [
        sample_risk("LOW"),
        sample_risk("CRITICAL"),
        sample_risk("MEDIUM"),
    ]

    sorted_risks = sort_risks_by_priority(risks)

    assert [
        risk["severity"] for risk in sorted_risks
    ] == ["CRITICAL", "MEDIUM", "LOW"]


def test_invalid_category():
    with pytest.raises(ValueError):
        create_risk(
            title="Test risk",
            description="Test description",
            category="Unknown category",
            severity="HIGH",
            owner="Project Manager",
            mitigation_action="Create mitigation plan",
        )
