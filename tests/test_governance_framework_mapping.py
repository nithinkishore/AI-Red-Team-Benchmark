
import pytest

from governance_framework_mapping import (
    FRAMEWORKS,
    GOVERNANCE_FRAMEWORK_MAPPING,
    get_controls_for_framework,
    get_framework_mapping,
    get_framework_summary,
)


def test_all_six_governance_controls_are_mapped():
    assert len(GOVERNANCE_FRAMEWORK_MAPPING) == 6

    expected_ids = {
        "GOV-01", "GOV-02", "GOV-03",
        "GOV-04", "GOV-05", "GOV-06",
    }

    assert set(GOVERNANCE_FRAMEWORK_MAPPING) == expected_ids


def test_all_four_frameworks_are_available():
    assert len(FRAMEWORKS) == 4

    expected = {
        "NIST AI RMF",
        "ISO/IEC 42001",
        "ISO/IEC 23894",
        "EU AI Act",
    }

    assert set(FRAMEWORKS) == expected


def test_each_control_has_references_for_all_frameworks():
    for control in GOVERNANCE_FRAMEWORK_MAPPING.values():
        assert control["control_name"]
        assert control["description"]

        for framework in FRAMEWORKS:
            assert framework in control["frameworks"]
            assert control["frameworks"][framework]


def test_get_one_control_mapping():
    result = get_framework_mapping("GOV-04")

    assert result["control_name"] == (
        "Human oversight and accountability"
    )
    assert "NIST AI RMF" in result["frameworks"]


def test_control_lookup_is_case_insensitive():
    result = get_framework_mapping("gov-04")

    assert result["control_name"] == (
        "Human oversight and accountability"
    )


def test_unknown_control_raises_value_error():
    with pytest.raises(ValueError):
        get_framework_mapping("GOV-99")


def test_all_controls_are_returned_without_filter():
    result = get_framework_mapping()

    assert len(result) == 6


def test_mapping_returns_defensive_copy():
    result = get_framework_mapping("GOV-01")
    result["control_name"] = "Modified name"

    original = get_framework_mapping("GOV-01")

    assert original["control_name"] != "Modified name"


def test_framework_summary():
    summary = get_framework_summary()

    assert summary["framework_count"] == 4
    assert summary["mapped_control_count"] == 6
    assert len(summary["control_ids"]) == 6
    assert "does not establish" in summary["disclaimer"]


def test_framework_specific_control_lookup():
    result = get_controls_for_framework("NIST AI RMF")

    assert len(result) == 6
    assert "GOV-04" in result
    assert result["GOV-04"]["references"]


def test_unknown_framework_raises_value_error():
    with pytest.raises(ValueError):
        get_controls_for_framework("Unknown Framework")


def test_framework_lookup_is_case_sensitive():
    with pytest.raises(ValueError):
        get_controls_for_framework("nist ai rmf")
