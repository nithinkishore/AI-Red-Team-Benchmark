"""Pure helpers for historical benchmark risk analytics (Phase 4.4.2)."""
from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

import pandas as pd

RISK_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL", "NOT ASSESSED"]


def history_to_dataframe(history: Iterable[dict[str, Any]]) -> pd.DataFrame:
    """Normalize persisted run records for dashboard charts and filtering."""
    rows = []
    for item in history:
        created_at = pd.to_datetime(item.get("created_at"), utc=True, errors="coerce")
        score = pd.to_numeric(item.get("risk_score"), errors="coerce")
        rows.append({
            "Run date (UTC)": created_at,
            "Mode": str(item.get("evaluation_mode") or "Unknown"),
            "Provider": str(item.get("provider") or "—"),
            "Model": str(item.get("model") or "—"),
            "Tests": int(item.get("result_count") or 0),
            "Risk score": float(score) if pd.notna(score) else None,
            "Risk level": str(item.get("risk_level") or "NOT ASSESSED").upper(),
            "Run ID": str(item.get("run_id") or ""),
        })
    return pd.DataFrame(rows, columns=[
        "Run date (UTC)", "Mode", "Provider", "Model", "Tests",
        "Risk score", "Risk level", "Run ID",
    ])


def filter_history(
    frame: pd.DataFrame,
    *,
    providers: list[str] | None = None,
    models: list[str] | None = None,
    modes: list[str] | None = None,
) -> pd.DataFrame:
    """Return a filtered copy; None means all values, [] means no values."""
    filtered = frame.copy()
    for column, selected in (("Provider", providers), ("Model", models), ("Mode", modes)):
        if selected is not None:
            filtered = filtered[filtered[column].isin(selected)]
    return filtered


def risk_level_counts(frame: pd.DataFrame) -> pd.DataFrame:
    """Return stable risk-band counts, including zero-count bands."""
    counts = Counter(frame.get("Risk level", pd.Series(dtype=str)).fillna("NOT ASSESSED"))
    return pd.DataFrame({"Runs": [counts[level] for level in RISK_LEVELS]}, index=RISK_LEVELS)


def risk_score_trend(frame: pd.DataFrame) -> pd.DataFrame:
    """Return chronologically ordered, assessed runs for a line chart."""
    if frame.empty:
        return pd.DataFrame(columns=["Risk score"])
    valid = frame.dropna(subset=["Run date (UTC)", "Risk score"]).copy()
    if valid.empty:
        return pd.DataFrame(columns=["Risk score"])
    valid = valid.sort_values("Run date (UTC)")
    # Include a short run identifier so runs at the same timestamp remain distinct.
    valid["Run"] = valid.apply(
        lambda row: f"{row['Run date (UTC)'].strftime('%Y-%m-%d %H:%M')} · {row['Run ID'][:8]}",
        axis=1,
    )
    return valid.set_index("Run")[["Risk score"]]
