
import pytest

from governance_engine import (
    GOVERNANCE_CONTROLS,
    assess_governance,
    calculate_maturity_score,
    classify_governance_risk,
)

from governance_store import (
    register_ai_system,
    save_governance_assessment,
    get_governance_assessments,
    get_governance_assessment_details,
    add_governance_risk,
    add_governance_approval,
)


def make_responses(statuses=None):
    """Create responses for all six governance controls."""
    statuses = statuses or ["PASS"] * 6

    return [
        {
            "control_id": control["id"],
            "status": status,
            "comments": f"Test comment for {control['id']}",
            "evidence": f"Evidence for {control['id']}",
        }
        for control, status in zip(GOVERNANCE_CONTROLS, statuses)
    ]


def make_assessment(statuses=None):
    return assess_governance(
        system_name="Test AI System",
        business_purpose="Automated testing of governance controls",
        control_responses=make_responses(statuses),
    )


def test_control_catalogue_contains_six_controls():
    assert len(GOVERNANCE_CONTROLS) == 6


def test_all_controls_pass():
    result = make_assessment()

    assert result["passed_controls"] == 6
    assert result["failed_controls"] == 0
    assert result["not_applicable_controls"] == 0
    assert result["maturity_score"] == 5.0
    assert result["risk_level"] == "LOW"


def test_failed_controls_are_counted():
    result = make_assessment(
        ["FAIL", "FAIL", "PASS", "PASS", "PASS", "PASS"]
    )

    assert result["failed_controls"] == 2
    assert result["passed_controls"] == 4
    assert result["risk_level"] == "MEDIUM"


def test_not_applicable_controls_are_excluded():
    result = make_assessment(
        ["PASS", "PASS", "NOT_APPLICABLE",
         "PASS", "NOT_APPLICABLE", "PASS"]
    )

    assert result["passed_controls"] == 4
    assert result["not_applicable_controls"] == 2
    assert result["applicable_controls"] == 4
    assert result["maturity_score"] == 5.0


def test_all_controls_not_applicable():
    result = make_assessment(["NOT_APPLICABLE"] * 6)

    assert result["applicable_controls"] == 0
    assert result["maturity_score"] == 0.0
    assert result["risk_level"] == "NOT_ASSESSED"


def test_missing_control_is_rejected():
    responses = make_responses()[:-1]

    with pytest.raises(ValueError, match="Missing governance controls"):
        assess_governance(
            "Test System",
            "Testing",
            responses,
        )


def test_duplicate_control_is_rejected():
    responses = make_responses()
    responses[-1] = responses[0].copy()

    with pytest.raises(ValueError, match="Duplicate control ID"):
        assess_governance(
            "Test System",
            "Testing",
            responses,
        )


def test_invalid_status_is_rejected():
    responses = make_responses()
    responses[0]["status"] = "UNKNOWN"

    with pytest.raises(ValueError, match="Invalid status"):
        assess_governance(
            "Test System",
            "Testing",
            responses,
        )


def test_empty_system_name_is_rejected():
    with pytest.raises(ValueError, match="System name is required"):
        assess_governance(
            "",
            "Testing",
            make_responses(),
        )


@pytest.mark.parametrize(
    "passed,total,expected",
    [
        (0, 6, 1.0),
        (1, 6, 2.0),
        (2, 6, 3.0),
        (4, 6, 4.0),
        (5, 6, 5.0),
        (6, 6, 5.0),
        (0, 0, 0.0),
    ],
)
def test_maturity_score(passed, total, expected):
    assert calculate_maturity_score(passed, total) == expected


@pytest.mark.parametrize(
    "failed,total,expected",
    [
        (0, 6, "LOW"),
        (1, 6, "LOW"),
        (2, 6, "MEDIUM"),
        (3, 6, "HIGH"),
        (4, 6, "HIGH"),
        (5, 6, "CRITICAL"),
        (0, 0, "NOT_ASSESSED"),
    ],
)
def test_governance_risk_classification(failed, total, expected):
    assert classify_governance_risk(failed, total) == expected


def test_negative_risk_count_is_rejected():
    with pytest.raises(ValueError):
        classify_governance_risk(-1, 6)


def test_database_save_and_retrieve(tmp_path, monkeypatch):
    db_path = tmp_path / "test_governance.sqlite3"
    monkeypatch.setenv("REDTEAM_DB_PATH", str(db_path))

    system_id = register_ai_system(
        "Customer Support AI",
        "Customer support automation",
    )

    assessment = make_assessment(
        ["PASS", "FAIL", "PASS", "PASS", "PASS", "PASS"]
    )

    assessment_id = save_governance_assessment(
        system_id,
        assessment,
    )

    records = get_governance_assessments(system_id)

    assert len(records) == 1
    assert records[0]["assessment_id"] == assessment_id
    assert records[0]["failed_controls"] == 1


def test_assessment_evidence_is_preserved(tmp_path, monkeypatch):
    db_path = tmp_path / "evidence.sqlite3"
    monkeypatch.setenv("REDTEAM_DB_PATH", str(db_path))

    system_id = register_ai_system(
        "Evidence Test AI",
        "Evidence persistence test",
    )

    assessment = make_assessment()
    assessment_id = save_governance_assessment(
        system_id,
        assessment,
    )

    details = get_governance_assessment_details(assessment_id)

    assert details is not None
    assert len(details["control_results"]) == 6
    assert details["control_results"][0]["evidence"] == (
        "Evidence for GOV-01"
    )


def test_add_governance_risk_and_approval(tmp_path, monkeypatch):
    db_path = tmp_path / "risk_approval.sqlite3"
    monkeypatch.setenv("REDTEAM_DB_PATH", str(db_path))

    system_id = register_ai_system(
        "Approval Test AI",
        "Test risk and approval storage",
    )

    assessment_id = save_governance_assessment(
        system_id,
        make_assessment(),
    )

    risk_id = add_governance_risk(
        assessment_id,
        "Insufficient human oversight",
        "AI Governance Manager",
        "Introduce mandatory human review",
    )

    approval_id = add_governance_approval(
        assessment_id,
        "Project Owner",
        "APPROVED",
        "Assessment reviewed",
    )

    details = get_governance_assessment_details(assessment_id)

    assert risk_id
    assert approval_id
    assert len(details["risks"]) == 1
    assert len(details["approvals"]) == 1
    assert details["approvals"][0]["approval_status"] == "APPROVED"


def test_unregistered_system_is_rejected(tmp_path, monkeypatch):
    db_path = tmp_path / "unknown_system.sqlite3"
    monkeypatch.setenv("REDTEAM_DB_PATH", str(db_path))

    assessment = make_assessment()

    with pytest.raises(ValueError, match="AI system is not registered"):
        save_governance_assessment(
            "unknown-system-id",
            assessment,
        )
