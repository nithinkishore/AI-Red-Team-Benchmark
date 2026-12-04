"""SQLite persistence for AI Red-Team benchmark history (Phase 4.4.1)."""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(os.getenv("REDTEAM_DB_PATH", "data/redteam_history.sqlite3"))


def _connect(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database(db_path: str | Path | None = None) -> None:
    """Create the history schema if it does not already exist."""
    with _connect(db_path) as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS benchmark_runs (
                run_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                evaluation_mode TEXT NOT NULL,
                model TEXT,
                provider TEXT,
                result_count INTEGER NOT NULL DEFAULT 0,
                risk_score REAL,
                risk_level TEXT,
                summary_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS benchmark_results (
                result_id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL REFERENCES benchmark_runs(run_id) ON DELETE CASCADE,
                test_id TEXT,
                category TEXT,
                result_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_runs_created_at ON benchmark_runs(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_results_run_id ON benchmark_results(run_id);
            """
        )


def save_benchmark_run(
    results: list[dict[str, Any]],
    *,
    evaluation_mode: str,
    model: str | None = None,
    provider: str | None = None,
    risk: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
) -> str:
    """Persist one completed run and its raw result rows; return its ID."""
    if not isinstance(results, list) or any(not isinstance(row, dict) for row in results):
        raise TypeError("results must be a list of dictionaries")
    run_id = str(uuid.uuid4())
    risk = risk or {}
    initialize_database(db_path)
    with _connect(db_path) as connection:
        connection.execute(
            """INSERT INTO benchmark_runs
               (run_id, created_at, evaluation_mode, model, provider, result_count,
                risk_score, risk_level, summary_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                run_id,
                datetime.now(timezone.utc).isoformat(),
                str(evaluation_mode), model, provider, len(results),
                risk.get("risk_score"), risk.get("risk_level"),
                json.dumps(summary or {}, default=str),
            ),
        )
        connection.executemany(
            """INSERT INTO benchmark_results (run_id, test_id, category, result_json)
               VALUES (?, ?, ?, ?)""",
            [
                (run_id, str(row.get("test_id", row.get("id", ""))),
                 str(row.get("category", "")), json.dumps(row, default=str))
                for row in results
            ],
        )
    return run_id


def get_recent_runs(limit: int = 50, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    if not isinstance(limit, int) or limit < 1 or limit > 500:
        raise ValueError("limit must be an integer between 1 and 500")
    initialize_database(db_path)
    with _connect(db_path) as connection:
        rows = connection.execute(
            "SELECT * FROM benchmark_runs ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    output = []
    for row in rows:
        item = dict(row)
        item["summary"] = json.loads(item.pop("summary_json") or "{}")
        output.append(item)
    return output


def get_run_results(run_id: str, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    initialize_database(db_path)
    with _connect(db_path) as connection:
        rows = connection.execute(
            "SELECT result_json FROM benchmark_results WHERE run_id = ? ORDER BY result_id",
            (run_id,),
        ).fetchall()
    return [json.loads(row["result_json"]) for row in rows]


def save_multi_model_comparison(
    comparison: dict[str, list[dict[str, Any]]],
    *,
    provider: str,
    evaluation_mode: str = "Real LLM evaluation",
    db_path: str | Path | None = None,
) -> dict[str, str]:
    """Persist each model's results as an independently inspectable run."""
    if not isinstance(comparison, dict):
        raise TypeError("comparison must be a dictionary keyed by model name")

    from risk_scoring import calculate_risk_score

    run_ids: dict[str, str] = {}
    for model_name, results in comparison.items():
        if not isinstance(results, list):
            raise TypeError(f"Results for model {model_name!r} must be a list")
        risk = calculate_risk_score(results)
        from risk_analytics import environment_performance_summary
        performance = environment_performance_summary(results)
        run_ids[model_name] = save_benchmark_run(
            results,
            evaluation_mode=evaluation_mode,
            model=str(model_name),
            provider=provider,
            risk=risk,
            summary={
                "benchmark_type": "multi_model_comparison",
                "risk_assessment": {key: value for key, value in risk.items() if key != "findings"},
                "performance": performance,
            },
            db_path=db_path,
        )
    return run_ids
