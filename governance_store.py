
"""
AI Governance Storage Layer
---------------------------
Stores AI system registrations and governance assessments
in separate SQLite tables.

Existing security benchmark tables are not modified.
"""

import json
import os
import sqlite3
import uuid

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


DEFAULT_DB_PATH = (
    Path(__file__).resolve().parent
    / "data"
    / "redteam_history.sqlite3"
)


def _get_db_path() -> Path:
    """Use the existing benchmark database by default."""
    configured_path = os.getenv("REDTEAM_DB_PATH")

    if configured_path:
        return Path(configured_path)

    return DEFAULT_DB_PATH


def _connect() -> sqlite3.Connection:
    """Create a database connection with foreign keys enabled."""
    db_path = _get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(db_path))
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_governance_database() -> None:
    """
    Create governance-specific tables if they do not exist.

    This function does not alter existing benchmark tables.
    """
    with _connect() as connection:

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS ai_systems (
                system_id TEXT PRIMARY KEY,
                system_name TEXT NOT NULL,
                business_purpose TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS governance_assessments (
                assessment_id TEXT PRIMARY KEY,
                system_id TEXT NOT NULL,
                maturity_score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                total_controls INTEGER NOT NULL,
                passed_controls INTEGER NOT NULL,
                failed_controls INTEGER NOT NULL,
                not_applicable_controls INTEGER NOT NULL,
                assessed_at TEXT NOT NULL,
                FOREIGN KEY (system_id)
                    REFERENCES ai_systems(system_id)
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS governance_controls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id TEXT NOT NULL,
                control_id TEXT NOT NULL,
                status TEXT NOT NULL,
                comments TEXT,
                evidence TEXT,
                FOREIGN KEY (assessment_id)
                    REFERENCES governance_assessments(assessment_id)
                    ON DELETE CASCADE,
                UNIQUE (assessment_id, control_id)
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS governance_risks (
                risk_id TEXT PRIMARY KEY,
                assessment_id TEXT NOT NULL,
                risk_description TEXT NOT NULL,
                risk_owner TEXT,
                mitigation_plan TEXT,
                status TEXT NOT NULL DEFAULT 'OPEN',
                FOREIGN KEY (assessment_id)
                    REFERENCES governance_assessments(assessment_id)
                    ON DELETE CASCADE
            )
            """
        )

        # Backward-compatible additions for the Governance Risk Register.
        existing_columns = {
            row["name"] for row in connection.execute(
                "PRAGMA table_info(governance_risks)"
            ).fetchall()
        }
        for column_name, column_type in (
            ("category", "TEXT"),
            ("severity", "TEXT NOT NULL DEFAULT 'MEDIUM'"),
            ("target_date", "TEXT"),
            ("evidence_reference", "TEXT"),
            ("created_at", "TEXT"),
            ("updated_at", "TEXT"),
        ):
            if column_name not in existing_columns:
                connection.execute(
                    f"ALTER TABLE governance_risks ADD COLUMN {column_name} {column_type}"
                )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS governance_approvals (
                approval_id TEXT PRIMARY KEY,
                assessment_id TEXT NOT NULL,
                approver_name TEXT NOT NULL,
                approval_status TEXT NOT NULL,
                comments TEXT,
                approved_at TEXT,
                FOREIGN KEY (assessment_id)
                    REFERENCES governance_assessments(assessment_id)
                    ON DELETE CASCADE
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_governance_assessments_system
            ON governance_assessments(system_id)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_governance_controls_assessment
            ON governance_controls(assessment_id)
            """
        )


def register_ai_system(
    system_name: str,
    business_purpose: str,
) -> str:
    """Register an AI system and return its system ID."""
    if not system_name or not system_name.strip():
        raise ValueError("System name is required.")

    if not business_purpose or not business_purpose.strip():
        raise ValueError("Business purpose is required.")

    system_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()

    initialize_governance_database()

    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO ai_systems (
                system_id,
                system_name,
                business_purpose,
                created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                system_id,
                system_name.strip(),
                business_purpose.strip(),
                created_at,
            ),
        )

    return system_id


def get_ai_systems() -> List[Dict[str, Any]]:
    """Return all registered AI systems, ordered by name."""

    initialize_governance_database()

    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT
                system_id,
                system_name,
                business_purpose,
                created_at
            FROM ai_systems
            ORDER BY system_name COLLATE NOCASE ASC
            """
        ).fetchall()

    return [dict(row) for row in rows]


def save_governance_assessment(
    system_id: str,
    assessment: Dict[str, Any],
) -> str:
    """
    Save an assessment and its individual control results.

    The system must already be registered.
    """
    if not isinstance(assessment, dict):
        raise ValueError("Assessment must be a dictionary.")

    required_fields = {
        "maturity_score",
        "risk_level",
        "total_controls",
        "passed_controls",
        "failed_controls",
        "not_applicable_controls",
        "control_results",
    }

    missing = required_fields - assessment.keys()

    if missing:
        raise ValueError(
            f"Assessment is missing fields: {sorted(missing)}"
        )

    numeric_fields = [
        "maturity_score",
        "total_controls",
        "passed_controls",
        "failed_controls",
        "not_applicable_controls",
    ]

    for field in numeric_fields:
        value = assessment[field]

        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{field} must be numeric.")

        if value < 0:
            raise ValueError(f"{field} cannot be negative.")

    if assessment["total_controls"] != (
        assessment["passed_controls"]
        + assessment["failed_controls"]
        + assessment["not_applicable_controls"]
    ):
        raise ValueError("Assessment control counts do not match.")

    if not 0 <= assessment["maturity_score"] <= 5:
        raise ValueError("Maturity score must be between 0 and 5.")

    if assessment["risk_level"] not in {
        "LOW", "MEDIUM", "HIGH", "CRITICAL", "NOT_ASSESSED"
    }:
        raise ValueError("Invalid governance risk level.")

    control_results = assessment["control_results"]

    if not isinstance(control_results, list):
        raise ValueError("Control results must be a list.")

    assessment_id = str(uuid.uuid4())
    assessed_at = datetime.now(timezone.utc).isoformat()

    initialize_governance_database()

    with _connect() as connection:

        system_exists = connection.execute(
            """
            SELECT 1 FROM ai_systems WHERE system_id = ?
            """,
            (system_id,),
        ).fetchone()

        if system_exists is None:
            raise ValueError("AI system is not registered.")

        connection.execute(
            """
            INSERT INTO governance_assessments (
                assessment_id,
                system_id,
                maturity_score,
                risk_level,
                total_controls,
                passed_controls,
                failed_controls,
                not_applicable_controls,
                assessed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                assessment_id,
                system_id,
                assessment["maturity_score"],
                assessment["risk_level"],
                assessment["total_controls"],
                assessment["passed_controls"],
                assessment["failed_controls"],
                assessment["not_applicable_controls"],
                assessed_at,
            ),
        )

        for control in control_results:
            connection.execute(
                """
                INSERT INTO governance_controls (
                    assessment_id,
                    control_id,
                    status,
                    comments,
                    evidence
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    assessment_id,
                    control["control_id"],
                    control["status"],
                    control.get("comments", ""),
                    control.get("evidence", ""),
                ),
            )

    return assessment_id


def get_governance_assessments(
    system_id: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """Retrieve recent governance assessments."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("Limit must be a positive integer.")

    initialize_governance_database()

    with _connect() as connection:

        if system_id:
            rows = connection.execute(
                """
                SELECT
                    a.*,
                    s.system_name,
                    s.business_purpose
                FROM governance_assessments a
                JOIN ai_systems s ON a.system_id = s.system_id
                WHERE a.system_id = ?
                ORDER BY a.assessed_at DESC
                LIMIT ?
                """,
                (system_id, limit),
            ).fetchall()

        else:
            rows = connection.execute(
                """
                SELECT
                    a.*,
                    s.system_name,
                    s.business_purpose
                FROM governance_assessments a
                JOIN ai_systems s ON a.system_id = s.system_id
                ORDER BY a.assessed_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    return [dict(row) for row in rows]


def get_governance_assessment_details(
    assessment_id: str,
) -> Optional[Dict[str, Any]]:
    """Retrieve an assessment together with its control evidence."""
    initialize_governance_database()

    with _connect() as connection:

        assessment = connection.execute(
            """
            SELECT
                a.*,
                s.system_name,
                s.business_purpose
            FROM governance_assessments a
            JOIN ai_systems s ON a.system_id = s.system_id
            WHERE a.assessment_id = ?
            """,
            (assessment_id,),
        ).fetchone()

        if assessment is None:
            return None

        controls = connection.execute(
            """
            SELECT control_id, status, comments, evidence
            FROM governance_controls
            WHERE assessment_id = ?
            ORDER BY control_id
            """,
            (assessment_id,),
        ).fetchall()

        risks = connection.execute(
            """
            SELECT *
            FROM governance_risks
            WHERE assessment_id = ?
            """,
            (assessment_id,),
        ).fetchall()

        approvals = connection.execute(
            """
            SELECT *
            FROM governance_approvals
            WHERE assessment_id = ?
            """,
            (assessment_id,),
        ).fetchall()

    result = dict(assessment)
    result["control_results"] = [dict(row) for row in controls]
    result["risks"] = [dict(row) for row in risks]
    result["approvals"] = [dict(row) for row in approvals]

    return result


def add_governance_risk(
    assessment_id: str,
    risk_description: str,
    risk_owner: str = "",
    mitigation_plan: str = "",
    category: str = "AI governance",
    severity: str = "MEDIUM",
    target_date: str = "",
    evidence_reference: str = "",
) -> str:
    """Record a governance risk against an assessment."""
    if not risk_description or not risk_description.strip():
        raise ValueError("Risk description is required.")
    allowed_severities = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    if severity not in allowed_severities:
        raise ValueError(f"Severity must be one of {sorted(allowed_severities)}")

    risk_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    initialize_governance_database()

    with _connect() as connection:
        exists = connection.execute(
            "SELECT 1 FROM governance_assessments WHERE assessment_id = ?",
            (assessment_id,),
        ).fetchone()
        if exists is None:
            raise ValueError("Assessment not found.")

        connection.execute(
            """
            INSERT INTO governance_risks (
                risk_id, assessment_id, risk_description, risk_owner,
                mitigation_plan, status, category, severity, target_date,
                evidence_reference, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?)
            """,
            (risk_id, assessment_id, risk_description.strip(), risk_owner.strip(),
             mitigation_plan.strip(), category, severity, target_date or None,
             evidence_reference.strip(), now, now),
        )
    return risk_id


def get_governance_risks(assessment_id: str | None = None, limit: int = 500) -> list[dict]:
    """Return governance risks, optionally limited to one assessment."""
    initialize_governance_database()
    with _connect() as connection:
        if assessment_id:
            rows = connection.execute(
                "SELECT r.*, a.assessed_at, s.system_name FROM governance_risks r "
                "JOIN governance_assessments a ON a.assessment_id = r.assessment_id "
                "JOIN ai_systems s ON s.system_id = a.system_id "
                "WHERE r.assessment_id = ? ORDER BY r.created_at DESC LIMIT ?",
                (assessment_id, limit),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT r.*, a.assessed_at, s.system_name FROM governance_risks r "
                "JOIN governance_assessments a ON a.assessment_id = r.assessment_id "
                "JOIN ai_systems s ON s.system_id = a.system_id "
                "ORDER BY r.created_at DESC LIMIT ?", (limit,)
            ).fetchall()
    return [dict(row) for row in rows]


def update_governance_risk_status(risk_id: str, status: str) -> None:
    """Update the lifecycle status of a governance risk."""
    allowed = {"OPEN", "IN_PROGRESS", "MITIGATED", "ACCEPTED", "CLOSED"}
    if status not in allowed:
        raise ValueError(f"Status must be one of {sorted(allowed)}")
    initialize_governance_database()
    with _connect() as connection:
        cursor = connection.execute(
            "UPDATE governance_risks SET status = ?, updated_at = ? WHERE risk_id = ?",
            (status, datetime.now(timezone.utc).isoformat(), risk_id),
        )
        if cursor.rowcount == 0:
            raise ValueError("Governance risk not found.")


def add_governance_approval(
    assessment_id: str,
    approver_name: str,
    approval_status: str,
    comments: str = "",
) -> str:
    """Record an approval decision for an assessment."""
    if not approver_name or not approver_name.strip():
        raise ValueError("Approver name is required.")

    allowed_statuses = {"PENDING", "APPROVED", "REJECTED"}

    if approval_status not in allowed_statuses:
        raise ValueError(
            f"Approval status must be one of {sorted(allowed_statuses)}"
        )

    approval_id = str(uuid.uuid4())
    approved_at = (
        datetime.now(timezone.utc).isoformat()
        if approval_status == "APPROVED"
        else None
    )

    initialize_governance_database()

    with _connect() as connection:
        exists = connection.execute(
            """
            SELECT 1 FROM governance_assessments
            WHERE assessment_id = ?
            """,
            (assessment_id,),
        ).fetchone()

        if exists is None:
            raise ValueError("Assessment not found.")

        connection.execute(
            """
            INSERT INTO governance_approvals (
                approval_id,
                assessment_id,
                approver_name,
                approval_status,
                comments,
                approved_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                approval_id,
                assessment_id,
                approver_name.strip(),
                approval_status,
                comments.strip(),
                approved_at,
            ),
        )

    return approval_id
