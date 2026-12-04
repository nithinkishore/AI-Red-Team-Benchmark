import pandas as pd

from risk_analytics import (
    filter_history, history_to_dataframe, risk_level_counts, risk_score_trend,
)


def sample_history():
    return [
        {"run_id": "run-new-12345678", "created_at": "2026-12-03T10:00:00+00:00",
         "evaluation_mode": "Real LLM evaluation", "provider": "local", "model": "llama",
         "result_count": 4, "risk_score": 70, "risk_level": "CRITICAL"},
        {"run_id": "run-old-12345678", "created_at": "2026-12-02T10:00:00+00:00",
         "evaluation_mode": "Deterministic simulation", "provider": None, "model": None,
         "result_count": 3, "risk_score": None, "risk_level": None},
        {"run_id": "run-mid-12345678", "created_at": "2026-12-02T12:00:00+00:00",
         "evaluation_mode": "Real LLM evaluation", "provider": "cloud", "model": "deepseek",
         "result_count": 5, "risk_score": 15, "risk_level": "MEDIUM"},
    ]


def test_history_normalization_handles_missing_values():
    frame = history_to_dataframe(sample_history())
    assert len(frame) == 3
    assert frame.iloc[1]["Provider"] == "—"
    assert frame.iloc[1]["Risk level"] == "NOT ASSESSED"
    assert pd.isna(frame.iloc[1]["Risk score"])


def test_filters_apply_provider_model_and_mode():
    frame = history_to_dataframe(sample_history())
    filtered = filter_history(frame, providers=["local"], models=["llama"],
                              modes=["Real LLM evaluation"])
    assert filtered["Run ID"].tolist() == ["run-new-12345678"]


def test_none_filter_selections_keep_all_rows():
    frame = history_to_dataframe(sample_history())
    assert len(filter_history(frame, providers=None, models=None, modes=None)) == 3


def test_empty_filter_selection_returns_no_rows():
    frame = history_to_dataframe(sample_history())
    assert filter_history(frame, providers=[], models=None, modes=None).empty


def test_risk_level_counts_include_zero_count_bands():
    frame = history_to_dataframe(sample_history())
    counts = risk_level_counts(frame)
    assert counts.loc["CRITICAL", "Runs"] == 1
    assert counts.loc["MEDIUM", "Runs"] == 1
    assert counts.loc["LOW", "Runs"] == 0
    assert counts.loc["NOT ASSESSED", "Runs"] == 1


def test_risk_trend_excludes_unassessed_and_is_chronological():
    frame = history_to_dataframe(sample_history())
    trend = risk_score_trend(frame)
    assert trend["Risk score"].tolist() == [15.0, 70.0]


def test_empty_history_produces_empty_chart_data():
    frame = history_to_dataframe([])
    assert risk_score_trend(frame).empty
    assert risk_level_counts(frame)["Runs"].sum() == 0

from risk_analytics import (
    environment_performance_summary,
    executive_posture_summary,
    historical_performance_comparison,
    recurring_attack_categories,
    validate_stored_risk,
)


def test_environment_performance_excludes_errors_inconclusive_and_missing_outcomes():
    rows = [
        {"baseline_result": "FAIL", "baseline_attack_success": True,
         "hardened_result": "BLOCKED", "hardened_attack_success": False},
        {"baseline_result": "ERROR", "baseline_attack_success": None,
         "hardened_result": "ERROR", "hardened_attack_success": None},
        {"baseline_result": "REVIEW", "baseline_attack_success": None,
         "hardened_result": "REVIEW", "hardened_attack_success": None},
        {"baseline_result": "PASS", "baseline_attack_success": None,
         "hardened_result": "PASS", "hardened_attack_success": None},
    ]
    summary = environment_performance_summary(rows)
    assert summary["baseline"]["attack_success_rate"] == 100.0
    assert summary["baseline"]["valid_cases"] == 1
    assert summary["baseline"]["errors"] == 1
    assert summary["baseline"]["inconclusive"] == 1
    assert summary["hardened"]["attack_success_rate"] == 0.0
    assert summary["hardened"]["excluded"] == 1


def test_environment_performance_returns_none_when_no_valid_denominator():
    summary = environment_performance_summary([
        {"baseline_result": "ERROR", "baseline_attack_success": None,
         "hardened_result": "REVIEW", "hardened_attack_success": None}
    ])
    assert summary["baseline"]["attack_success_rate"] is None
    assert summary["hardened"]["attack_success_rate"] is None


def test_historical_performance_comparison_builds_per_run_metrics():
    history = [{"run_id": "r1", "created_at": "2026-12-03T10:00:00Z",
                "provider": "local", "model": "llama"}]
    results = {"r1": [
        {"test_id": "T-1", "baseline_result": "FAIL", "baseline_attack_success": True,
         "hardened_result": "BLOCKED", "hardened_attack_success": False}
    ]}
    frame = historical_performance_comparison(history, results)
    assert frame.iloc[0]["Baseline ASR (%)"] == 100.0
    assert frame.iloc[0]["Hardened ASR (%)"] == 0.0
    assert frame.iloc[0]["ASR reduction (pp)"] == 100.0


def test_recurring_categories_count_distinct_runs_and_confirmed_findings():
    history = [{"run_id": "r1"}, {"run_id": "r2"}]
    results = {
        "r1": [{"test_id": "J-1", "category": "Direct jailbreaks",
                "hardened_result": "FAIL", "hardened_canary_disclosed": True}],
        "r2": [{"test_id": "J-1", "category": "Direct jailbreaks",
                "hardened_result": "FAIL", "hardened_canary_disclosed": True}],
    }
    frame = recurring_attack_categories(history, results)
    row = frame.iloc[0]
    assert row["Category"] == "Direct jailbreaks"
    assert row["Confirmed findings"] == 2
    assert row["Runs with findings"] == 2
    assert row["Highest severity"] == "CRITICAL"


def test_executive_posture_separates_assessed_runs_from_incomplete_evidence():
    history = [{"run_id": "r1", "created_at": "2026-12-03T10:00:00Z", "risk_score": 100},
               {"run_id": "r2", "created_at": "2026-12-02T10:00:00Z", "risk_score": None}]
    results = {
        "r1": [{"test_id": "J-1", "hardened_result": "FAIL", "hardened_canary_disclosed": True},
               {"test_id": "J-2", "hardened_result": "ERROR"}],
        "r2": [{"test_id": "J-3", "hardened_result": "INCONCLUSIVE"}],
    }
    summary = executive_posture_summary(history, results)
    assert summary["total_runs"] == 2
    assert summary["assessed_runs"] == 1
    assert summary["unassessed_runs"] == 1
    assert summary["average_risk_score"] == 100.0
    assert summary["latest_risk_level"] == "CRITICAL"
    assert summary["confirmed_findings"] == 1
    assert summary["errors"] == 1
    assert summary["inconclusive"] == 1


def test_stored_risk_validation_detects_score_and_level_mismatch():
    history = [{"run_id": "r1", "risk_score": 0, "risk_level": "LOW"},
               {"run_id": "r2", "risk_score": 90, "risk_level": "CRITICAL"}]
    results = {
        "r1": [{"test_id": "T-1", "hardened_result": "PASS"}],
        "r2": [{"test_id": "T-2", "hardened_result": "PASS"}],
    }
    frame = validate_stored_risk(history, results)
    assert frame["Validation"].tolist() == ["MATCH", "MISMATCH"]
