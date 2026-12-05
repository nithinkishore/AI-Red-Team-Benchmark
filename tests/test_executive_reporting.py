
from unittest.mock import patch

import pytest

from executive_reporting import (
    build_executive_assessment_report,
    export_assessment_csv,
    export_assessment_pdf,
    export_portfolio_csv,
    build_portfolio_executive_report,
)


@pytest.fixture
def sample_report():
    return {
        "report_version": "1.0",
        "assessment_id": "assessment-001",
        "system_id": "system-001",
        "system_name": "Customer Support AI Agent",
        "business_purpose": "Customer support automation",
        "assessed_at": "2026-12-05T10:00:00+00:00",
        "maturity_score": 3.5,
        "risk_level": "MEDIUM",
        "total_controls": 2,
        "passed_controls": 1,
        "failed_controls": 1,
        "not_applicable_controls": 0,
        "control_results": [
            {
                "control_id": "AI-01",
                "status": "PASS",
                "comments": "Inventory documented",
                "evidence": "inventory.pdf",
            },
            {
                "control_id": "AI-02",
                "status": "FAIL",
                "comments": "Review pending",
                "evidence": "review-note.txt",
            },
        ],
        "failed_control_details": [
            {
                "control_id": "AI-02",
                "status": "FAIL",
                "comments": "Review pending",
                "evidence": "review-note.txt",
            }
        ],
        "risks": [
            {
                "risk_id": "R-001",
                "risk_description": "Missing review",
                "risk_owner": "AI Governance Lead",
                "status": "OPEN",
                "mitigation_plan": "Complete review",
            }
        ],
        "approvals": [],
        "recommendations": [
            "Complete the outstanding governance review."
        ],
    }


def test_csv_export_contains_control_evidence(sample_report):
    csv_text = export_assessment_csv(sample_report)

    assert "Customer Support AI Agent" in csv_text
    assert "AI-02" in csv_text
    assert "review-note.txt" in csv_text


def test_csv_export_contains_risks(sample_report):
    csv_text = export_assessment_csv(sample_report)

    assert "RISK" in csv_text
    assert "Missing review" in csv_text


def test_portfolio_csv_export():
    portfolio = {
        "assessments": [
            {
                "assessment_id": "A-001",
                "system_id": "S-001",
                "system_name": "Test AI",
                "business_purpose": "Testing",
                "assessed_at": "2026-12-05",
                "maturity_score": 4,
                "risk_level": "LOW",
                "total_controls": 5,
                "passed_controls": 5,
                "failed_controls": 0,
                "not_applicable_controls": 0,
            }
        ]
    }

    csv_text = export_portfolio_csv(portfolio)

    assert "Test AI" in csv_text
    assert "LOW" in csv_text


def test_pdf_export_returns_valid_pdf_bytes(sample_report):
    pdf_bytes = export_assessment_pdf(sample_report)

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF")


def test_pdf_export_rejects_invalid_input():
    with pytest.raises(ValueError):
        export_assessment_pdf(None)


def test_csv_export_rejects_invalid_input():
    with pytest.raises(ValueError):
        export_assessment_csv(None)


@patch("executive_reporting.get_governance_assessment_details")
def test_assessment_report_returns_none_when_missing(mock_details):
    mock_details.return_value = None

    assert build_executive_assessment_report("missing-id") is None


@patch("executive_reporting.get_governance_assessment_details")
def test_assessment_report_builds_summary(mock_details):
    mock_details.return_value = {
        "assessment_id": "A-001",
        "system_id": "S-001",
        "system_name": "Test AI",
        "business_purpose": "Testing",
        "assessed_at": "2026-12-05",
        "maturity_score": 4,
        "risk_level": "LOW",
        "total_controls": 2,
        "control_results": [
            {"control_id": "C1", "status": "PASS"},
            {"control_id": "C2", "status": "FAIL"},
        ],
        "risks": [],
        "approvals": [],
    }

    report = build_executive_assessment_report("A-001")

    assert report["system_name"] == "Test AI"
    assert report["passed_controls"] == 1
    assert report["failed_controls"] == 1
    assert report["maturity_score"] == 4


def test_assessment_report_rejects_empty_id():
    with pytest.raises(ValueError):
        build_executive_assessment_report("")


def test_portfolio_report_rejects_invalid_limit():
    with pytest.raises(ValueError):
        build_portfolio_executive_report(limit=0)
