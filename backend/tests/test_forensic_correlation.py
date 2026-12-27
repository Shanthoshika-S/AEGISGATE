
import sqlite3

import pytest

from app.models.security import (
    AgentToolRequest,
    SecurityAction,
    SecurityDecision,
)
from app.services.audit_logger import AuditLogger


@pytest.fixture
def logger(tmp_path):
    return AuditLogger(tmp_path / "forensic_test.db")


def create_event(
    logger,
    approval_id="approval-test-001",
    status="PENDING",
    reviewer=None,
    executed=False,
):
    request = AgentToolRequest(
        agent_id="demo-agent",
        tool_name="file_writer",
        operation="write",
        resource="forensic-test.txt",
    )

    decision = SecurityDecision(
        action=(
            SecurityAction.ALLOW
            if executed
            else SecurityAction.REQUIRE_APPROVAL
        ),
        reason=f"Approval lifecycle: {status}",
        request=request,
    )

    return logger.log_event(
        request=request,
        decision=decision,
        executed=executed,
        approval_id=approval_id,
        approval_status=status,
        reviewer=reviewer,
    )


def test_approval_metadata_is_saved(logger):

    event_id = create_event(logger)

    event = logger.get_events()[0]

    assert event["event_id"] == event_id
    assert event["approval_id"] == "approval-test-001"
    assert event["approval_status"] == "PENDING"
    assert event["reviewer"] is None
    assert event["hash_version"] == 2


def test_approval_lifecycle_is_correlated(logger):

    pending_id = create_event(logger)

    executed_id = create_event(
        logger,
        status="EXECUTED",
        reviewer="local-admin",
        executed=True,
    )

    events = logger.get_events(
        approval_id="approval-test-001"
    )

    assert len(events) == 2

    assert events[0]["event_id"] == executed_id
    assert events[0]["approval_status"] == "EXECUTED"
    assert events[0]["executed"] == 1
    assert events[0]["reviewer"] == "local-admin"

    assert events[1]["event_id"] == pending_id
    assert events[1]["approval_status"] == "PENDING"
    assert events[1]["executed"] == 0

    assert logger.verify_integrity()["valid"] is True


def test_approval_filter_excludes_unrelated_events(logger):

    create_event(logger, approval_id="approval-A")
    create_event(logger, approval_id="approval-B")

    events = logger.get_events(
        approval_id="approval-A"
    )

    assert len(events) == 1
    assert events[0]["approval_id"] == "approval-A"


def test_unknown_approval_returns_no_events(logger):

    create_event(logger)

    assert logger.get_events(
        approval_id="unknown-approval"
    ) == []


@pytest.mark.parametrize(
    "field, modified_value",
    [
        ("approval_id", "modified-approval"),
        ("approval_status", "REJECTED"),
        ("reviewer", "unauthorized-reviewer"),
        ("hash_version", 99),
        ("hash_version", None),
    ],
)
def test_correlation_metadata_tampering_is_detected(
    logger,
    field,
    modified_value,
):

    event_id = create_event(
        logger,
        status="EXECUTED",
        reviewer="local-admin",
        executed=True,
    )

    with sqlite3.connect(logger.db_path) as connection:

        connection.execute(
            f"""
            UPDATE security_events
            SET {field} = ?
            WHERE event_id = ?
            """,
            (modified_value, event_id),
        )

    report = logger.verify_integrity()

    assert report["valid"] is False
    assert report["failed_event_id"] == event_id


def test_invalid_approval_status_is_rejected(logger):

    with pytest.raises(ValueError):
        create_event(
            logger,
            status="INVALID_STATUS",
        )

    assert logger.get_events() == []


def test_metadata_without_approval_id_is_rejected(logger):

    with pytest.raises(ValueError):
        create_event(
            logger,
            approval_id=None,
            status="PENDING",
        )

    assert logger.get_events() == []


def test_version_two_integrity_report(logger):

    create_event(logger)

    create_event(
        logger,
        status="EXECUTED",
        reviewer="local-admin",
        executed=True,
    )

    report = logger.verify_integrity()

    assert report["valid"] is True
    assert report["checked_events"] == 2
    assert report["version_1_events"] == 0
    assert report["version_2_events"] == 2
    assert report["legacy_events"] == 0


def create_version_one_event(logger):

    event_data = {
        "event_id": "historical-event-001",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "agent_id": "demo-agent",
        "tool_name": "file_reader",
        "operation": "read",
        "resource": "report.txt",
        "decision": "ALLOW",
        "reason": "Historical authorized operation.",
        "executed": 1,
        "previous_hash": "GENESIS",
    }

    event_hash = logger.calculate_hash(event_data)

    with sqlite3.connect(logger.db_path) as connection:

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
                :event_hash
            )
        """, {
            **event_data,
            "event_hash": event_hash,
        })

    return event_hash


def test_mixed_version_hash_chain(logger):

    original_hash = create_version_one_event(logger)

    create_event(logger)

    create_event(
        logger,
        status="EXECUTED",
        reviewer="local-admin",
        executed=True,
    )

    report = logger.verify_integrity()

    assert report["valid"] is True
    assert report["checked_events"] == 3
    assert report["version_1_events"] == 1
    assert report["version_2_events"] == 2

    events = logger.get_events()

    assert events[-1]["event_hash"] == original_hash
    assert events[-1]["hash_version"] is None
    assert events[1]["previous_hash"] == original_hash


def test_historical_metadata_injection_is_detected(logger):

    create_version_one_event(logger)

    with sqlite3.connect(logger.db_path) as connection:

        connection.execute("""
            UPDATE security_events
            SET approval_id = ?
            WHERE event_id = ?
        """, (
            "injected-approval-id",
            "historical-event-001",
        ))

    report = logger.verify_integrity()

    assert report["valid"] is False

    assert report["failed_event_id"] == (
        "historical-event-001"
    )

    assert report["reason"] == (
        "Unprotected correlation metadata detected."
    )


def test_hash_version_downgrade_is_detected(logger):

    create_event(logger)

    event_id = create_event(
        logger,
        status="EXECUTED",
        reviewer="local-admin",
        executed=True,
    )

    with sqlite3.connect(logger.db_path) as connection:

        connection.execute("""
            UPDATE security_events
            SET hash_version = NULL
            WHERE event_id = ?
        """, (event_id,))

    report = logger.verify_integrity()

    assert report["valid"] is False
    assert report["failed_event_id"] == event_id
    assert report["reason"] == (
        "Hash version downgrade detected."
    )


def test_database_reinitialization_preserves_hashes(
    logger
):

    create_version_one_event(logger)
    create_event(logger)

    original_events = logger.get_events()

    reopened_logger = AuditLogger(logger.db_path)

    assert reopened_logger.get_events() == original_events

    report = reopened_logger.verify_integrity()

    assert report["valid"] is True
    assert report["version_1_events"] == 1
    assert report["version_2_events"] == 1
