from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.services.models import ScoringPolicy, UserProfile, WorkflowUpdateRequest
from app.services.scoring import build_default_policy


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "system.db"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


class SystemStore:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            cursor = connection.cursor()
            cursor.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scoring_policy (
                    policy_id INTEGER PRIMARY KEY CHECK (policy_id = 1),
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alert_workflow (
                    alert_id TEXT PRIMARY KEY,
                    workflow_status TEXT NOT NULL,
                    workflow_owner TEXT,
                    workflow_note TEXT NOT NULL,
                    workflow_updated_by TEXT NOT NULL,
                    workflow_updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS case_workflow (
                    case_id TEXT PRIMARY KEY,
                    workflow_status TEXT NOT NULL,
                    workflow_owner TEXT,
                    workflow_note TEXT NOT NULL,
                    workflow_updated_by TEXT NOT NULL,
                    workflow_updated_at TEXT NOT NULL
                );
                """
            )

            users = [
                ("admin", hash_password("admin123"), "系统管理员", "admin"),
                ("analyst", hash_password("analyst123"), "SOC分析员", "analyst"),
                ("ir", hash_password("ir123"), "应急响应工程师", "responder"),
            ]
            cursor.executemany(
                """
                INSERT OR IGNORE INTO users (username, password_hash, display_name, role)
                VALUES (?, ?, ?, ?)
                """,
                users,
            )

            existing = cursor.execute("SELECT payload FROM scoring_policy WHERE policy_id = 1").fetchone()
            if existing is None:
                cursor.execute(
                    """
                    INSERT INTO scoring_policy (policy_id, payload, updated_at)
                    VALUES (1, ?, ?)
                    """,
                    (build_default_policy().model_dump_json(), utc_now()),
                )
            connection.commit()

    def authenticate(self, username: str, password: str) -> UserProfile | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT username, display_name, role, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None or row["password_hash"] != hash_password(password):
            return None
        return UserProfile(username=row["username"], display_name=row["display_name"], role=row["role"])

    def get_user(self, username: str) -> UserProfile | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT username, display_name, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None:
            return None
        return UserProfile(username=row["username"], display_name=row["display_name"], role=row["role"])

    def get_policy(self) -> ScoringPolicy:
        with self._connect() as connection:
            row = connection.execute("SELECT payload FROM scoring_policy WHERE policy_id = 1").fetchone()
        if row is None:
            return build_default_policy()
        return ScoringPolicy.model_validate(json.loads(row["payload"]))

    def save_policy(self, policy: ScoringPolicy) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO scoring_policy (policy_id, payload, updated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(policy_id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (policy.model_dump_json(), utc_now()),
            )
            connection.commit()

    def get_alert_workflows(self) -> dict[str, dict[str, str | None]]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM alert_workflow").fetchall()
        return {
            row["alert_id"]: {
                "workflow_status": row["workflow_status"],
                "workflow_owner": row["workflow_owner"],
                "workflow_note": row["workflow_note"],
                "workflow_updated_by": row["workflow_updated_by"],
                "workflow_updated_at": row["workflow_updated_at"],
            }
            for row in rows
        }

    def get_case_workflows(self) -> dict[str, dict[str, str | None]]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM case_workflow").fetchall()
        return {
            row["case_id"]: {
                "workflow_status": row["workflow_status"],
                "workflow_owner": row["workflow_owner"],
                "workflow_note": row["workflow_note"],
                "workflow_updated_by": row["workflow_updated_by"],
                "workflow_updated_at": row["workflow_updated_at"],
            }
            for row in rows
        }

    def update_alert_workflow(self, alert_id: str, payload: WorkflowUpdateRequest, actor: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO alert_workflow (
                    alert_id, workflow_status, workflow_owner, workflow_note, workflow_updated_by, workflow_updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    workflow_status = excluded.workflow_status,
                    workflow_owner = excluded.workflow_owner,
                    workflow_note = excluded.workflow_note,
                    workflow_updated_by = excluded.workflow_updated_by,
                    workflow_updated_at = excluded.workflow_updated_at
                """,
                (
                    alert_id,
                    payload.workflow_status,
                    payload.workflow_owner,
                    payload.workflow_note,
                    actor,
                    utc_now(),
                ),
            )
            connection.commit()

    def update_case_workflow(self, case_id: str, payload: WorkflowUpdateRequest, actor: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO case_workflow (
                    case_id, workflow_status, workflow_owner, workflow_note, workflow_updated_by, workflow_updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    workflow_status = excluded.workflow_status,
                    workflow_owner = excluded.workflow_owner,
                    workflow_note = excluded.workflow_note,
                    workflow_updated_by = excluded.workflow_updated_by,
                    workflow_updated_at = excluded.workflow_updated_at
                """,
                (
                    case_id,
                    payload.workflow_status,
                    payload.workflow_owner,
                    payload.workflow_note,
                    actor,
                    utc_now(),
                ),
            )
            connection.commit()
