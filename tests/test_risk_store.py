import json

import pytest

from risk_store import (
    get_recent_runs,
    get_run_results,
    initialize_database,
    save_benchmark_run,
)


def test_database_initializes_idempotently(tmp_path):
    db = tmp_path / "history.sqlite3"
    initialize_database(db)
    initialize_database(db)
    assert get_recent_runs(db_path=db) == []


def test_save_and_read_run_round_trip(tmp_path):
    db = tmp_path / "history.sqlite3"
    rows = [{"test_id": "T-01", "hardened_result": "FAIL", "payload": {"x": 1}}]
    risk = {"risk_score": 70.0, "risk_level": "CRITICAL"}
    run_id = save_benchmark_run(
        rows, evaluation_mode="Real LLM evaluation", model="llama3.2:3b",
        provider="local", risk=risk, summary={"hardened_asr": 50}, db_path=db,
    )
    history = get_recent_runs(db_path=db)
    assert len(history) == 1
    assert history[0]["run_id"] == run_id
    assert history[0]["result_count"] == 1
    assert history[0]["risk_score"] == 70.0
    assert history[0]["summary"] == {"hardened_asr": 50}
    assert get_run_results(run_id, db_path=db) == rows


def test_runs_are_returned_newest_first(tmp_path):
    db = tmp_path / "history.sqlite3"
    first = save_benchmark_run([], evaluation_mode="simulation", db_path=db)
    second = save_benchmark_run([], evaluation_mode="simulation", db_path=db)
    ids = [row["run_id"] for row in get_recent_runs(db_path=db)]
    assert ids[0] == second
    assert ids[1] == first


def test_invalid_result_shape_is_rejected(tmp_path):
    with pytest.raises(TypeError):
        save_benchmark_run(["not a row"], evaluation_mode="simulation", db_path=tmp_path / "x.db")


@pytest.mark.parametrize("limit", [0, -1, 501, 1.5])
def test_invalid_history_limit_is_rejected(tmp_path, limit):
    with pytest.raises(ValueError):
        get_recent_runs(limit=limit, db_path=tmp_path / "x.db")


def test_missing_run_returns_empty_list(tmp_path):
    assert get_run_results("missing", db_path=tmp_path / "x.db") == []
