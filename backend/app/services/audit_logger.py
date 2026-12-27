
import hashlib
import json
import sqlite3
import uuid

from datetime import datetime, timezone
from pathlib import Path

from app.models.security import AgentToolRequest, SecurityDecision


GENESIS_HASH = "GENESIS"
CURRENT_HASH_VERSION = 2

BASE_HASH_FIELDS = (
    "event_id",
    "timestamp",
    "agent_id",
    "tool_name",
    "operation",
    "resource",
    "decision",
    "reason",
    "executed",
    "previous_hash",
)

CORRELATION_FIELDS = (
    "approval_id",
    "approval_status",
    "reviewer",
)

VALID_APPROVAL_STATUSES = {
    "PENDING",
    "PROCESSING",
    "EXECUTED",
    "REJECTED",
    "FAILED",
}


class AuditLogger:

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

        with sqlite3.connect(
            self.db_path, timeout=10
        ) as connection:

            # Protect schema migration against concurrent writers.
            connection.execute("BEGIN IMMEDIATE")

            connection.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    resource TEXT,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    executed INTEGER NOT NULL,
                    previous_hash TEXT,
                    event_hash TEXT,
                    approval_id TEXT,
                    approval_status TEXT,
                    reviewer TEXT,
                    hash_version INTEGER
                )
            """)

            columns = {
                row[1]
                for row in connection.execute(
                    "PRAGMA table_info(security_events)"
                ).fetchall()
            }

            required_columns = {
                "previous_hash": "TEXT",
                "event_hash": "TEXT",
                "approval_id": "TEXT",
                "approval_status": "TEXT",
                "reviewer": "TEXT",
                "hash_version": "INTEGER",
            }

            # Add missing columns without rewriting historical events.
            for column, data_type in required_columns.items():

                if column not in columns:
                    connection.execute(
                        f"ALTER TABLE security_events "
                        f"ADD COLUMN {column} {data_type}"
                    )

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                    idx_security_events_approval_id
                ON security_events (approval_id)
            """)

    @staticmethod
    def calculate_hash(event_data: dict) -> str:

        canonical_data = json.dumps(
            event_data,
            sort_keys=True,
            separators=(",", ":"),
        )

        return hashlib.sha256(
            canonical_data.encode("utf-8")
        ).hexdigest()

    @staticmethod
    def validate_correlation(
        approval_id,
        approval_status,
        reviewer,
    ):

        if approval_id is None:

            if approval_status is not None or reviewer is not None:
                raise ValueError(
                    "Approval metadata requires an approval ID."
                )

            return

        if not isinstance(approval_id, str) or not approval_id.strip():
            raise ValueError("Invalid approval ID.")

        if approval_status not in VALID_APPROVAL_STATUSES:
            raise ValueError("Invalid approval status.")

        if reviewer is not None:

            if not isinstance(reviewer, str) or not reviewer.strip():
                raise ValueError("Invalid reviewer identity.")

    def log_event(
        self,
        request: AgentToolRequest,
        decision: SecurityDecision,
        executed: bool,
        *,
        approval_id: str | None = None,
        approval_status: str | None = None,
        reviewer: str | None = None,
    ):

        self.validate_correlation(
            approval_id,
            approval_status,
            reviewer,
        )

        event_id = str(uuid.uuid4())

        with sqlite3.connect(
            self.db_path, timeout=10
        ) as connection:

            # Serialize event insertion and hash-chain updates.
            connection.execute("BEGIN IMMEDIATE")

            timestamp = datetime.now(timezone.utc).isoformat()

            previous_event = connection.execute("""
                SELECT event_hash
                FROM security_events
                ORDER BY rowid DESC
                LIMIT 1
            """).fetchone()

            previous_hash = (
                previous_event[0]
                if previous_event and previous_event[0]
                else GENESIS_HASH
            )

            event_data = {
                "event_id": event_id,
                "timestamp": timestamp,
                "agent_id": request.agent_id,
                "tool_name": request.tool_name,
                "operation": request.operation,
                "resource": request.resource,
                "decision": decision.action.value,
                "reason": decision.reason,
                "executed": int(executed),
                "previous_hash": previous_hash,
                "approval_id": approval_id,
                "approval_status": approval_status,
                "reviewer": reviewer,
                "hash_version": CURRENT_HASH_VERSION,
            }

            event_hash = self.calculate_hash(event_data)

            connection.execute("""
                INSERT INTO security_events (
                    event_id,
                    timestamp,
                    agent_id,
                    tool_name,
                    operation,
                    resource,
                    decision,
                    reason,
                    executed,
                    previous_hash,
                    approval_id,
                    approval_status,
                    reviewer,
                    hash_version,
                    event_hash
                )
                VALUES (
                    :event_id,
                    :timestamp,
                    :agent_id,
                    :tool_name,
                    :operation,
                    :resource,
                    :decision,
                    :reason,
                    :executed,
                    :previous_hash,
                    :approval_id,
                    :approval_status,
                    :reviewer,
                    :hash_version,
                    :event_hash
                )
            """, {
                **event_data,
                "event_hash": event_hash,
            })

        return event_id

    def get_events(
        self,
        limit: int = 100,
        approval_id: str | None = None,
    ):

        limit = max(1, min(limit, 500))

        with sqlite3.connect(self.db_path) as connection:

            connection.row_factory = sqlite3.Row

            if approval_id is None:

                rows = connection.execute("""
                    SELECT *
                    FROM security_events
                    ORDER BY rowid DESC
                    LIMIT ?
                """, (limit,)).fetchall()

            else:

                rows = connection.execute("""
                    SELECT *
                    FROM security_events
                    WHERE approval_id = ?
                    ORDER BY rowid DESC
                    LIMIT ?
                """, (approval_id, limit)).fetchall()

        return [dict(row) for row in rows]

    def verify_integrity(self):

        with sqlite3.connect(self.db_path) as connection:

            connection.row_factory = sqlite3.Row

            events = connection.execute("""
                SELECT *
                FROM security_events
                ORDER BY rowid ASC
            """).fetchall()

        expected_previous_hash = GENESIS_HASH

        checked_events = 0
        legacy_events = 0
        version_1_events = 0
        version_2_events = 0

        chain_started = False
        version_2_started = False

        def integrity_failure(event, reason):

            return {
                "valid": False,
                "checked_events": checked_events,
                "legacy_events": legacy_events,
                "legacy_events_verified": False,
                "version_1_events": version_1_events,
                "version_2_events": version_2_events,
                "failed_event_id": event["event_id"],
                "reason": reason,
            }

        for event in events:

            event = dict(event)

            hash_version = event["hash_version"]

            has_correlation = any(
                event[field] is not None
                for field in CORRELATION_FIELDS
            )

            # Legacy records predate cryptographic hash chaining.
            if not event["event_hash"] and not event["previous_hash"]:

                if chain_started:
                    return integrity_failure(
                        event,
                        "Legacy event found inside the hash chain.",
                    )

                if hash_version is not None or has_correlation:
                    return integrity_failure(
                        event,
                        "Unexpected metadata on a legacy event.",
                    )

                legacy_events += 1
                continue

            if not event["event_hash"] or not event["previous_hash"]:

                return integrity_failure(
                    event,
                    "Incomplete integrity hash data.",
                )

            chain_started = True

            if event["previous_hash"] != expected_previous_hash:

                return integrity_failure(
                    event,
                    "Previous hash does not match the chain.",
                )

            event_data = {
                key: event[key]
                for key in BASE_HASH_FIELDS
            }

            # Historical version 1 records have NULL version metadata.
            if hash_version is None:

                if version_2_started:

                    return integrity_failure(
                        event,
                        "Hash version downgrade detected.",
                    )

                if has_correlation:

                    return integrity_failure(
                        event,
                        "Unprotected correlation metadata detected.",
                    )

            elif hash_version == CURRENT_HASH_VERSION:

                version_2_started = True

                try:

                    self.validate_correlation(
                        event["approval_id"],
                        event["approval_status"],
                        event["reviewer"],
                    )

                except ValueError as error:

                    return integrity_failure(
                        event,
                        str(error),
                    )

                event_data.update({
                    key: event[key]
                    for key in CORRELATION_FIELDS
                })

                event_data["hash_version"] = hash_version

            else:

                return integrity_failure(
                    event,
                    "Unsupported hash version.",
                )

            calculated_hash = self.calculate_hash(event_data)

            if calculated_hash != event["event_hash"]:

                return integrity_failure(
                    event,
                    "Event data has been modified.",
                )

            expected_previous_hash = event["event_hash"]
            checked_events += 1

            if hash_version is None:
                version_1_events += 1
            else:
                version_2_events += 1

        return {
            "valid": True,
            "checked_events": checked_events,
            "legacy_events": legacy_events,
            "legacy_events_verified": False,
            "version_1_events": version_1_events,
            "version_2_events": version_2_events,
            "failed_event_id": None,
            "reason": (
                "Hash chain verified. Legacy events are not "
                "covered by cryptographic integrity verification."
            ),
        }
