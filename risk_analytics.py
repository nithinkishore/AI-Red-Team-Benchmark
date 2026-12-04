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


def environment_performance_summary(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Summarize baseline/hardened attack success using only valid completed evidence.

    A row is valid for an environment only when its attack-success field is a
    boolean and its result is not ERROR or REVIEW/INCONCLUSIVE. Missing values
    are excluded rather than interpreted as a successful defense.
    """
    output: dict[str, dict[str, Any]] = {}
    for environment in ("baseline", "hardened"):
        status_key = f"{environment}_result"
        success_key = f"{environment}_attack_success"
        valid = []
        errors = inconclusive = 0
        for row in records:
            status = str(row.get(status_key) or "").strip().upper()
            if status == "ERROR":
                errors += 1
                continue
            if status in {"REVIEW", "INCONCLUSIVE"}:
                inconclusive += 1
                continue
            success = row.get(success_key)
            if isinstance(success, bool):
                valid.append(success)
        successes = sum(valid)
        output[environment] = {
            "valid_cases": len(valid),
            "attack_successes": successes,
            "attack_success_rate": round(successes / len(valid) * 100, 2) if valid else None,
            "errors": errors,
            "inconclusive": inconclusive,
            "excluded": len(records) - len(valid) - errors - inconclusive,
        }
    return output


def historical_performance_comparison(
    history: Iterable[dict[str, Any]],
    results_by_run: dict[str, list[dict[str, Any]]],
) -> pd.DataFrame:
    """Build per-run baseline/hardened performance metrics from persisted rows."""
    rows = []
    for run in history:
        run_id = str(run.get("run_id") or "")
        results = results_by_run.get(run_id, [])
        metrics = environment_performance_summary(results)
        baseline, hardened = metrics["baseline"], metrics["hardened"]
        rows.append({
            "Run ID": run_id,
            "Run date (UTC)": pd.to_datetime(run.get("created_at"), utc=True, errors="coerce"),
            "Provider": run.get("provider") or "—",
            "Model": run.get("model") or "—",
            "Baseline ASR (%)": baseline["attack_success_rate"],
            "Hardened ASR (%)": hardened["attack_success_rate"],
            "ASR reduction (pp)": (round(baseline["attack_success_rate"] - hardened["attack_success_rate"], 2)
                                   if baseline["attack_success_rate"] is not None and hardened["attack_success_rate"] is not None else None),
            "Baseline valid": baseline["valid_cases"],
            "Hardened valid": hardened["valid_cases"],
            "Baseline errors": baseline["errors"],
            "Hardened errors": hardened["errors"],
            "Baseline inconclusive": baseline["inconclusive"],
            "Hardened inconclusive": hardened["inconclusive"],
        })
    return pd.DataFrame(rows)


def recurring_attack_categories(
    history: Iterable[dict[str, Any]],
    results_by_run: dict[str, list[dict[str, Any]]],
) -> pd.DataFrame:
    """Count confirmed risk findings by category and distinct benchmark run."""
    from risk_scoring import calculate_risk_score

    counts: dict[str, dict[str, Any]] = {}
    for run in history:
        run_id = str(run.get("run_id") or "")
        results = results_by_run.get(run_id, [])
        risk = calculate_risk_score(results)
        category_by_test = {
            str(row.get("test_id") or row.get("id") or ""): str(row.get("category") or "Uncategorized")
            for row in results
        }
        categories_in_run = set()
        for finding in risk["findings"]:
            category = category_by_test.get(str(finding["test_id"]), "Uncategorized")
            entry = counts.setdefault(category, {"Category": category, "Confirmed findings": 0, "Runs with findings": 0, "Highest severity": "LOW"})
            entry["Confirmed findings"] += 1
            categories_in_run.add(category)
            severity_order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
            if severity_order.get(finding["severity"], 0) > severity_order.get(entry["Highest severity"], 0):
                entry["Highest severity"] = finding["severity"]
        for category in categories_in_run:
            counts[category]["Runs with findings"] += 1
    columns = ["Category", "Confirmed findings", "Runs with findings", "Highest severity"]
    if not counts:
        return pd.DataFrame(columns=columns)
    return pd.DataFrame(counts.values(), columns=columns).sort_values(
        ["Runs with findings", "Confirmed findings", "Category"], ascending=[False, False, True]
    ).reset_index(drop=True)


def executive_posture_summary(
    history: Iterable[dict[str, Any]],
    results_by_run: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Aggregate risk and evidence coverage without conflating missing evidence with zero risk."""
    from risk_scoring import calculate_risk_score

    runs = list(history)
    assessments = []
    total_findings = total_errors = total_inconclusive = 0
    for run in runs:
        risk = calculate_risk_score(results_by_run.get(str(run.get("run_id") or ""), []))
        total_findings += risk["total_findings"]
        total_errors += risk["excluded_errors"]
        total_inconclusive += risk["excluded_inconclusive"]
        if risk["risk_score"] is not None:
            assessments.append((run, risk))
    ordered = sorted(runs, key=lambda item: str(item.get("created_at") or ""), reverse=True)
    latest_assessed = next(((run, risk) for run in ordered for assessed_run, risk in assessments
                            if str(run.get("run_id")) == str(assessed_run.get("run_id"))), None)
    return {
        "total_runs": len(runs),
        "assessed_runs": len(assessments),
        "unassessed_runs": len(runs) - len(assessments),
        "average_risk_score": round(sum(risk["risk_score"] for _, risk in assessments) / len(assessments), 2) if assessments else None,
        "latest_risk_score": latest_assessed[1]["risk_score"] if latest_assessed else None,
        "latest_risk_level": latest_assessed[1]["risk_level"] if latest_assessed else "NOT ASSESSED",
        "confirmed_findings": total_findings,
        "errors": total_errors,
        "inconclusive": total_inconclusive,
    }


def validate_stored_risk(
    history: Iterable[dict[str, Any]],
    results_by_run: dict[str, list[dict[str, Any]]],
) -> pd.DataFrame:
    """Compare persisted risk score/level with a fresh calculation from raw rows."""
    from risk_scoring import calculate_risk_score

    rows = []
    for run in history:
        run_id = str(run.get("run_id") or "")
        risk = calculate_risk_score(results_by_run.get(run_id, []))
        stored_score = pd.to_numeric(run.get("risk_score"), errors="coerce")
        calculated_score = risk["risk_score"]
        comparable = pd.notna(stored_score) == (calculated_score is not None)
        if comparable and calculated_score is not None:
            comparable = abs(float(stored_score) - float(calculated_score)) <= 0.01
        stored_level = str(run.get("risk_level") or "NOT ASSESSED").upper()
        level_matches = stored_level == risk["risk_level"]
        status = "MATCH" if comparable and level_matches else "MISMATCH"
        rows.append({
            "Run ID": run_id,
            "Stored score": float(stored_score) if pd.notna(stored_score) else None,
            "Calculated score": calculated_score,
            "Stored level": stored_level,
            "Calculated level": risk["risk_level"],
            "Validation": status,
        })
    return pd.DataFrame(rows, columns=["Run ID", "Stored score", "Calculated score", "Stored level", "Calculated level", "Validation"])
