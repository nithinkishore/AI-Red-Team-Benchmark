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
