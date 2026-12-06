
import pytest

import governance_analytics as analytics


@pytest.fixture
def sample_assessments(monkeypatch):
    """Provide predictable assessment records for analytics tests."""
    records = [
        {
            "assessment_id": "A-003",
            "system_id": "SYS-001",
            "system_name": "Customer Support AI",
            "maturity_score": 4.0,
            "risk_level": "MEDIUM",
            "passed_controls": 5,
            "failed_controls": 1,
            "not_applicable_controls": 0,
            "assessed_at": "2026-12-03T10:00:00",
        },
        {
            "assessment_id": "A-002",
            "system_id": "SYS-001",
            "system_name": "Customer Support AI",
            "maturity_score": 3.0,
            "risk_level": "HIGH",
            "passed_controls": 3,
            "failed_controls": 2,
            "not_applicable_controls": 1,
            "assessed_at": "2026-12-02T10:00:00",
        },
        {
            "assessment_id": "A-001",
            "system_id": "SYS-002",
            "system_name": "Document AI",
            "maturity_score": 2.0,
            "risk_level": "CRITICAL",
            "passed_controls": 2,
            "failed_controls": 3,
            "not_applicable_controls": 0,
            "assessed_at": "2026-12-01T10:00:00",
        },
    ]

    def fake_get_assessments(system_id=None, limit=1000):
        result = records
        if system_id:
            result = [
                item for item in result
                if item["system_id"] == system_id
            ]
        return result[:limit]

    monkeypatch.setattr(
        analytics,
        "get_governance_assessments",
        fake_get_assessments,
    )

    return records


def test_dashboard_metrics(sample_assessments):
    metrics = analytics.get_governance_dashboard_metrics()

    assert metrics["total_assessments"] == 3
    assert metrics["systems_assessed"] == 2
    assert metrics["average_maturity"] == 3.0
    assert metrics["failed_controls"] == 6
    assert metrics["passed_controls"] == 10
    assert metrics["not_applicable_controls"] == 1
    assert metrics["risk_distribution"] == {
        "MEDIUM": 1,
        "HIGH": 1,
        "CRITICAL": 1,
    }


def test_dashboard_metrics_for_one_system(sample_assessments):
    metrics = analytics.get_governance_dashboard_metrics(
        system_id="SYS-001"
    )

    assert metrics["total_assessments"] == 2
    assert metrics["systems_assessed"] == 1
    assert metrics["average_maturity"] == 3.5


def test_empty_dashboard(monkeypatch):
    monkeypatch.setattr(
        analytics,
        "get_governance_assessments",
        lambda system_id=None, limit=1000: [],
    )

    metrics = analytics.get_governance_dashboard_metrics()

    assert metrics["total_assessments"] == 0
    assert metrics["average_maturity"] == 0.0
    assert metrics["latest_assessment"] is None
    assert metrics["risk_distribution"] == {}


def test_risk_distribution(sample_assessments):
    result = analytics.get_governance_risk_distribution()

    assert result == {
        "MEDIUM": 1,
        "HIGH": 1,
        "CRITICAL": 1,
    }


def test_control_failure_summary(sample_assessments, monkeypatch):
    details = {
        "A-003": {
            "control_results": [
                {"control_id": "DATA-01", "status": "FAIL"},
                {"control_id": "HUMAN-01", "status": "PASS"},
                {"control_id": "PRIVACY-01", "status": "NOT_APPLICABLE"},
            ]
        },
        "A-002": {
            "control_results": [
                {"control_id": "DATA-01", "status": "FAIL"},
                {"control_id": "HUMAN-01", "status": "FAIL"},
            ]
        },
        "A-001": {
            "control_results": [
                {"control_id": "DATA-01", "status": "PASS"},
                {"control_id": "HUMAN-01", "status": "PASS"},
            ]
        },
    }

    monkeypatch.setattr(
        analytics,
        "get_governance_assessment_details",
        lambda assessment_id: details.get(assessment_id),
    )

    results = analytics.get_control_failure_summary()

    by_id = {item["control_id"]: item for item in results}

    assert by_id["DATA-01"]["assessed_count"] == 3
    assert by_id["DATA-01"]["failed_count"] == 2
    assert by_id["DATA-01"]["failure_rate_percent"] == 66.67

    assert by_id["HUMAN-01"]["assessed_count"] == 3
    assert by_id["HUMAN-01"]["failed_count"] == 1
    assert by_id["HUMAN-01"]["failure_rate_percent"] == 33.33

    assert "PRIVACY-01" not in by_id


def test_maturity_trend_is_chronological(sample_assessments):
    result = analytics.get_governance_maturity_trend("SYS-001")

    assert len(result) == 2
    assert result[0]["assessment_id"] == "A-002"
    assert result[1]["assessment_id"] == "A-003"


def test_maturity_trend_rejects_missing_system_id():
    with pytest.raises(ValueError):
        analytics.get_governance_maturity_trend("")


def test_maturity_trend_rejects_invalid_limit():
    with pytest.raises(ValueError):
        analytics.get_governance_maturity_trend(
            "SYS-001",
            limit=0,
        )


def test_assessment_report(sample_assessments, monkeypatch):
    details = {
        "assessment_id": "A-003",
        "system_id": "SYS-001",
        "system_name": "Customer Support AI",
        "business_purpose": "Customer support automation",
        "assessed_at": "2026-12-03T10:00:00",
        "maturity_score": 4.0,
        "risk_level": "MEDIUM",
        "total_controls": 6,
        "passed_controls": 5,
        "failed_controls": 1,
        "not_applicable_controls": 0,
        "control_results": [
            {"control_id": "DATA-01", "status": "FAIL"},
            {"control_id": "HUMAN-01", "status": "PASS"},
        ],
        "risks": [{"risk": "Insufficient data protection"}],
        "approvals": [{"approver": "AI Governance Lead"}],
    }

    monkeypatch.setattr(
        analytics,
        "get_governance_assessment_details",
        lambda assessment_id: (
            details if assessment_id == "A-003" else None
        ),
    )

    report = analytics.get_governance_assessment_report("A-003")

    assert report["assessment_id"] == "A-003"
    assert report["system_name"] == "Customer Support AI"
    assert report["maturity_score"] == 4.0
    assert len(report["failed_control_details"]) == 1
    assert len(report["risks"]) == 1
    assert len(report["approvals"]) == 1


def test_missing_assessment_report(monkeypatch):
    monkeypatch.setattr(
        analytics,
        "get_governance_assessment_details",
        lambda assessment_id: None,
    )

    assert analytics.get_governance_assessment_report("UNKNOWN") is None


def test_assessment_report_rejects_empty_id():
    with pytest.raises(ValueError):
        analytics.get_governance_assessment_report("")


def test_governance_risk_metrics(monkeypatch):
    risks = [
        {"assessment_id": "A-001", "severity": "CRITICAL", "status": "OPEN"},
        {"assessment_id": "A-001", "severity": "HIGH", "status": "IN_PROGRESS"},
        {"assessment_id": "A-002", "severity": "MEDIUM", "status": "MITIGATED"},
        {"assessment_id": "A-002", "severity": "LOW", "status": "CLOSED"},
        {"assessment_id": "A-003", "severity": "HIGH", "status": "ACCEPTED"},
    ]

    monkeypatch.setattr(
        analytics,
        "get_governance_risks",
        lambda: risks,
    )

    metrics = analytics.get_governance_risk_metrics()

    assert metrics["total_risks"] == 5
    assert metrics["open_risks"] == 1
    assert metrics["in_progress_risks"] == 1
    assert metrics["active_risks"] == 2
    assert metrics["critical_open_risks"] == 1
    assert metrics["high_open_risks"] == 0
    assert metrics["mitigated_risks"] == 1
    assert metrics["accepted_risks"] == 1
    assert metrics["closed_risks"] == 1


def test_governance_risk_metrics_for_one_system(monkeypatch):
    risks = [
        {"assessment_id": "A-001", "severity": "CRITICAL", "status": "OPEN"},
        {"assessment_id": "A-002", "severity": "HIGH", "status": "OPEN"},
    ]

    monkeypatch.setattr(
        analytics,
        "get_governance_risks",
        lambda: risks,
    )

    monkeypatch.setattr(
        analytics,
        "get_governance_assessments",
        lambda system_id=None, limit=1000: [
            {"assessment_id": "A-001"}
        ],
    )

    metrics = analytics.get_governance_risk_metrics(
        system_id="SYS-001"
    )

    assert metrics["total_risks"] == 1
    assert metrics["critical_open_risks"] == 1
    assert metrics["high_open_risks"] == 0
def test_governance_risk_metrics(sample_assessments, monkeypatch):
    risks = [
        {"status": "OPEN", "severity": "CRITICAL", "assessment_id": "A-003"},
        {"status": "IN_PROGRESS", "severity": "HIGH", "assessment_id": "A-003"},
        {"status": "CLOSED", "severity": "LOW", "assessment_id": "A-002"},
        {"status": "OPEN", "severity": "HIGH", "assessment_id": "A-001"},
    ]

    monkeypatch.setattr(
        analytics,
        "get_governance_risks",
        lambda: risks,
    )

    metrics = analytics.get_governance_risk_metrics()

    assert metrics["total_risks"] == 4
    assert metrics["open_risks"] == 2
    assert metrics["in_progress_risks"] == 1
    assert metrics["active_risks"] == 3
    assert metrics["critical_open_risks"] == 1
    assert metrics["high_open_risks"] == 1
    assert metrics["closed_risks"] == 1