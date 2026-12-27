
import json
import sqlite3
import uuid

from datetime import datetime, timezone, timedelta
from pathlib import Path

from app.models.security import ToolExecutionRequest


class ApprovalService:
    """Manages persistent, one-time human approval requests."""

    VALID_FINAL_STATES = {"EXECUTED", "FAILED"}

    def __init__(self, db_path=None):
        default_path = (
            Path(__file__).resolve().parents[2]
            / "data"
            / "aegisgate.db"
        )

        self.db_path = Path(db_path) if db_path else default_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize_database()

    def initialize_database(self):
        with sqlite3.connect(self.db_path, timeout=10) as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS approval_requests (
                    approval_id TEXT PRIMARY KEY,
                    request_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    decided_at TEXT,
                    reviewer TEXT,
                    decision_reason TEXT,
                    result_json TEXT
                )
            """)

    def create_request(self, request: ToolExecutionRequest):
        approval_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()

        request_json = request.model_dump_json()

        with sqlite3.connect(self.db_path, timeout=10) as connection:
            connection.execute("""
                INSERT INTO approval_requests (
                    approval_id,
                    request_json,
                    status,
                    created_at
                )
                VALUES (?, ?, 'PENDING', ?)
            """, (approval_id, request_json, created_at))

        return self.get_request(approval_id)

    def get_request(self, approval_id: str):
        with sqlite3.connect(self.db_path, timeout=10) as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute("""
                SELECT * FROM approval_requests
                WHERE approval_id = ?
            """, (approval_id,)).fetchone()

        if row is None:
            return None

        record = dict(row)
        record["request"] = json.loads(record.pop("request_json"))

        if record["result_json"]:
            record["result"] = json.loads(record.pop("result_json"))
        else:
            record.pop("result_json")
            record["result"] = None

        return record

    def list_requests(self, status=None, limit=100):
        limit = max(1, min(limit, 500))

        with sqlite3.connect(self.db_path, timeout=10) as connection:
            connection.row_factory = sqlite3.Row

            if status:
                rows = connection.execute("""
                    SELECT approval_id FROM approval_requests
                    WHERE status = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                """, (status, limit)).fetchall()
            else:
                rows = connection.execute("""
                    SELECT approval_id FROM approval_requests
                    ORDER BY created_at DESC
                    LIMIT ?
                """, (limit,)).fetchall()

        return [
            self.get_request(row["approval_id"])
            for row in rows
        ]

    def reject_request(self, approval_id, reviewer, reason):
        decided_at = datetime.now(timezone.utc).isoformat()

        with sqlite3.connect(self.db_path, timeout=10) as connection:
            connection.execute("BEGIN IMMEDIATE")

            cursor = connection.execute("""
                UPDATE approval_requests
                SET status = 'REJECTED',
                    decided_at = ?,
                    reviewer = ?,
                    decision_reason = ?
                WHERE approval_id = ?
                  AND status = 'PENDING'
            """, (decided_at, reviewer, reason, approval_id))

            return cursor.rowcount == 1

    def claim_for_execution(self, approval_id, reviewer):
        """Atomically allow only one reviewer to claim a pending request."""
        decided_at = datetime.now(timezone.utc).isoformat()

        with sqlite3.connect(self.db_path, timeout=10) as connection:
            connection.execute("BEGIN IMMEDIATE")

            cursor = connection.execute("""
                UPDATE approval_requests
                SET status = 'PROCESSING',
                    decided_at = ?,
                    reviewer = ?,
                    decision_reason = 'Approved for one-time execution.'
                WHERE approval_id = ?
                  AND status = 'PENDING'
            """, (decided_at, reviewer, approval_id))

            if cursor.rowcount != 1:
                return None

            row = connection.execute("""
                SELECT request_json
                FROM approval_requests
                WHERE approval_id = ?
            """, (approval_id,)).fetchone()

            return ToolExecutionRequest.model_validate_json(row[0])

    def finish_request(self, approval_id, status, result=None, reason=None):
        if status not in self.VALID_FINAL_STATES:
            raise ValueError("Invalid final approval status.")

        with sqlite3.connect(self.db_path, timeout=10) as connection:
            cursor = connection.execute("""
                UPDATE approval_requests
                SET status = ?,
                    decision_reason = ?,
                    result_json = ?
                WHERE approval_id = ?
                  AND status = 'PROCESSING'
            """, (
                status,
                reason,
                json.dumps(result) if result is not None else None,
                approval_id,
            ))

            return cursor.rowcount == 1

    def recover_stale_requests(self, timeout_seconds=300):
        """
        Mark long-running PROCESSING requests as FAILED.

        This method never retries an operation. A failed request
        must be investigated before any further action.
        """
        if timeout_seconds < 1:
            raise ValueError("Timeout must be at least one second.")

        cutoff = (
            datetime.now(timezone.utc)
            - timedelta(seconds=timeout_seconds)
        ).isoformat()

        recovered = []

        with sqlite3.connect(self.db_path, timeout=10) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("BEGIN IMMEDIATE")

            rows = connection.execute("""
                SELECT approval_id, request_json, reviewer, decided_at
                FROM approval_requests
                WHERE status = 'PROCESSING'
                  AND decided_at IS NOT NULL
                  AND decided_at < ?
            """, (cutoff,)).fetchall()

            for row in rows:
                cursor = connection.execute("""
                    UPDATE approval_requests
                    SET status = 'FAILED',
                        decision_reason = ?
                    WHERE approval_id = ?
                      AND status = 'PROCESSING'
                """, (
                    "Processing timeout. Manual investigation required; "
                    "automatic retry was not performed.",
                    row["approval_id"],
                ))

                if cursor.rowcount == 1:
                    recovered.append({
                        "approval_id": row["approval_id"],
                        "request": json.loads(row["request_json"]),
                        "reviewer": row["reviewer"],
                        "processing_started_at": row["decided_at"],
                    })

        return recovered
