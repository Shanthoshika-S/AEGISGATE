from datetime import datetime, timezone, timedelta
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from fastapi.testclient import TestClient
from app.main import app
from app.services.approval_service import ApprovalService
from app.services.audit_logger import AuditLogger
from app.tools.simulator import ToolSimulator


def setup_test_environment(tmp_path, monkeypatch):
    approval_service = ApprovalService(
        db_path=tmp_path / "approvals.db"
    )
    audit_logger = AuditLogger(
        db_path=tmp_path / "audit.db"
    )
    simulator = ToolSimulator()

    monkeypatch.setattr("app.main.approval_service", approval_service)
    monkeypatch.setattr("app.main.audit_logger", audit_logger)
    monkeypatch.setattr("app.main.tool_simulator", simulator)

    return TestClient(app), approval_service, audit_logger, simulator


def create_write_request(client):
    return client.post(
        "/tools/execute",
        json={
            "agent_id": "demo-agent",
            "tool_name": "file_writer",
            "operation": "write",
            "parameters": {
                "filename": "approved-demo.txt",
                "content": "Approved by AEGISGATE.",
            },
        },
    )


def test_sensitive_request_creates_pending_approval(tmp_path, monkeypatch):
    client, service, _, simulator = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)

    assert response.status_code == 200

    data = response.json()
    approval_id = data["approval_id"]

    assert data["decision"]["action"] == "REQUIRE_APPROVAL"
    assert data["executed"] is False
    assert data["approval_status"] == "PENDING"

    approval = service.get_request(approval_id)

    assert approval["status"] == "PENDING"
    assert approval["request"]["parameters"]["content"] == (
        "Approved by AEGISGATE."
    )
    assert "approved-demo.txt" not in simulator.sample_files


def test_approved_request_executes_stored_operation_once(tmp_path, monkeypatch):
    client, _, audit_logger, simulator = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    approval_response = client.post(
        f"/approvals/{approval_id}/approve",
        json={"reviewer": "security-reviewer"},
    )

    assert approval_response.status_code == 200

    data = approval_response.json()

    assert data["status"] == "EXECUTED"
    assert data["reviewer"] == "security-reviewer"
    assert data["result"]["written"] is True

    assert simulator.sample_files["approved-demo.txt"] == (
        "Approved by AEGISGATE."
    )

    # A second approval must not execute the operation again.
    second_response = client.post(
        f"/approvals/{approval_id}/approve",
        json={"reviewer": "security-reviewer"},
    )

    assert second_response.status_code == 409

    events = audit_logger.get_events(limit=20)
    successful_write_events = [
        event for event in events
        if event["operation"] == "write" and event["executed"] == 1
    ]

    assert len(successful_write_events) == 1


def test_rejected_request_never_executes(tmp_path, monkeypatch):
    client, service, _, simulator = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    rejection = client.post(
        f"/approvals/{approval_id}/reject",
        json={
            "reviewer": "security-reviewer",
            "reason": "Unexpected file creation.",
        },
    )

    assert rejection.status_code == 200
    assert rejection.json()["status"] == "REJECTED"

    approval = service.get_request(approval_id)

    assert approval["status"] == "REJECTED"
    assert "approved-demo.txt" not in simulator.sample_files

    second_response = client.post(
        f"/approvals/{approval_id}/approve",
        json={"reviewer": "security-reviewer"},
    )

    assert second_response.status_code == 409
    assert "approved-demo.txt" not in simulator.sample_files


def test_unknown_approval_returns_404(tmp_path, monkeypatch):
    client, _, _, _ = setup_test_environment(tmp_path, monkeypatch)

    response = client.post(
        "/approvals/unknown-id/approve",
        json={"reviewer": "security-reviewer"},
    )

    assert response.status_code == 404


def test_blocked_request_cannot_be_approved(tmp_path, monkeypatch):
    client, service, _, simulator = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = client.post(
        "/tools/execute",
        json={
            "agent_id": "demo-agent",
            "tool_name": "file_reader",
            "operation": "execute_shell",
            "parameters": {},
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"]["action"] == "BLOCK"
    assert "approval_id" not in response.json()

    assert service.list_requests() == []
    assert "approved-demo.txt" not in simulator.sample_files


def test_request_cannot_be_finalized_without_processing(
    tmp_path, monkeypatch
):
    _, service, _, _ = setup_test_environment(tmp_path, monkeypatch)

    request = create_write_request(
        setup_test_environment(tmp_path, monkeypatch)[0]
    )
    approval_id = request.json()["approval_id"]

    # A pending request must not jump directly to EXECUTED.
    updated = service.finish_request(
        approval_id,
        status="EXECUTED",
        result={"written": True},
    )

    assert updated is False
    assert service.get_request(approval_id)["status"] == "PENDING"


def test_invalid_final_approval_state_is_rejected(
    tmp_path, monkeypatch
):
    client, service, _, _ = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    try:
        service.finish_request(
            approval_id,
            status="PENDING",
        )
        assert False, "Expected ValueError for invalid final state."
    except ValueError as error:
        assert "Invalid final approval status" in str(error)

    assert service.get_request(approval_id)["status"] == "PENDING"


def test_approval_request_can_only_be_claimed_once(
    tmp_path, monkeypatch
):
    client, service, _, _ = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    first_claim = service.claim_for_execution(
        approval_id,
        reviewer="reviewer-one",
    )

    second_claim = service.claim_for_execution(
        approval_id,
        reviewer="reviewer-two",
    )

    assert first_claim is not None
    assert second_claim is None
    assert service.get_request(approval_id)["status"] == "PROCESSING"
    assert service.get_request(approval_id)["reviewer"] == "reviewer-one"


def test_concurrent_approval_claims_allow_only_one_winner(
    tmp_path, monkeypatch
):
    client, service, _, _ = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    barrier = Barrier(2)

    def attempt_claim(reviewer):
        barrier.wait()
        return service.claim_for_execution(
            approval_id,
            reviewer=reviewer,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(attempt_claim, "reviewer-one")
        second = executor.submit(attempt_claim, "reviewer-two")

        results = [first.result(), second.result()]

    successful_claims = [
        result for result in results if result is not None
    ]

    assert len(successful_claims) == 1
    assert service.get_request(approval_id)["status"] == "PROCESSING"


def test_stale_processing_request_is_marked_failed(
    tmp_path, monkeypatch
):
    client, service, _, _ = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    claimed = service.claim_for_execution(
        approval_id,
        reviewer="security-reviewer",
    )
    assert claimed is not None

    # Simulate a request that has been processing for ten minutes.
    old_timestamp = (
        datetime.now(timezone.utc) - timedelta(minutes=10)
    ).isoformat()

    import sqlite3

    with sqlite3.connect(service.db_path) as connection:
        connection.execute("""
            UPDATE approval_requests
            SET decided_at = ?
            WHERE approval_id = ?
        """, (old_timestamp, approval_id))

    recovered = service.recover_stale_requests(
        timeout_seconds=300
    )

    assert len(recovered) == 1
    assert recovered[0]["approval_id"] == approval_id

    approval = service.get_request(approval_id)

    assert approval["status"] == "FAILED"
    assert "Manual investigation required" in (
        approval["decision_reason"]
    )


def test_recent_processing_request_is_not_recovered(
    tmp_path, monkeypatch
):
    client, service, _, _ = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    service.claim_for_execution(
        approval_id,
        reviewer="security-reviewer",
    )

    recovered = service.recover_stale_requests(
        timeout_seconds=300
    )

    assert recovered == []
    assert service.get_request(approval_id)["status"] == "PROCESSING"


def test_recovery_does_not_retry_or_execute_operation(
    tmp_path, monkeypatch
):
    client, service, _, simulator = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    service.claim_for_execution(
        approval_id,
        reviewer="security-reviewer",
    )

    old_timestamp = (
        datetime.now(timezone.utc) - timedelta(minutes=10)
    ).isoformat()

    import sqlite3

    with sqlite3.connect(service.db_path) as connection:
        connection.execute("""
            UPDATE approval_requests
            SET decided_at = ?
            WHERE approval_id = ?
        """, (old_timestamp, approval_id))

    service.recover_stale_requests(timeout_seconds=300)

    assert service.get_request(approval_id)["status"] == "FAILED"
    assert "approved-demo.txt" not in simulator.sample_files


def test_stale_recovery_creates_audit_event(
    tmp_path, monkeypatch
):
    client, service, audit_logger, _ = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    service.claim_for_execution(
        approval_id,
        reviewer="security-reviewer",
    )

    old_timestamp = (
        datetime.now(timezone.utc) - timedelta(minutes=10)
    ).isoformat()

    import sqlite3

    with sqlite3.connect(service.db_path) as connection:
        connection.execute("""
            UPDATE approval_requests
            SET decided_at = ?
            WHERE approval_id = ?
        """, (old_timestamp, approval_id))

    recovery_response = client.post(
        "/approvals/recover-stale?timeout_seconds=300"
    )

    assert recovery_response.status_code == 200

    data = recovery_response.json()

    assert data["recovered_count"] == 1
    assert data["recovered"][0]["approval_id"] == approval_id
    assert data["recovered"][0]["automatic_retry"] is False

    events = audit_logger.get_events(limit=20)

    recovery_events = [
        event for event in events
        if "Automatic retry was not performed" in event["reason"]
    ]

    assert len(recovery_events) == 1
    assert recovery_events[0]["executed"] == 0
    assert recovery_events[0]["decision"] == "REQUIRE_APPROVAL"

    assert audit_logger.verify_integrity()["valid"] is True


def get_correlated_events(client, approval_id):

    response = client.get(
        "/security/events",
        params={"approval_id": approval_id},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total"] == len(data["events"])

    return data["events"]


def test_api_successful_approval_correlation(
    tmp_path, monkeypatch
):
    client, _, logger, simulator = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)

    assert response.status_code == 200

    pending = response.json()
    approval_id = pending["approval_id"]

    approved = client.post(
        f"/approvals/{approval_id}/approve",
        json={"reviewer": "forensic-reviewer"},
    )

    assert approved.status_code == 200

    events = get_correlated_events(client, approval_id)

    assert len(events) == 2

    final_event, pending_event = events

    assert pending_event["event_id"] == pending["event_id"]
    assert pending_event["approval_id"] == approval_id
    assert pending_event["approval_status"] == "PENDING"
    assert pending_event["decision"] == "REQUIRE_APPROVAL"
    assert pending_event["executed"] == 0
    assert pending_event["reviewer"] is None

    assert final_event["event_id"] == approved.json()["event_id"]
    assert final_event["approval_id"] == approval_id
    assert final_event["approval_status"] == "EXECUTED"
    assert final_event["decision"] == "ALLOW"
    assert final_event["executed"] == 1
    assert final_event["reviewer"] == "forensic-reviewer"

    assert all(
        event["hash_version"] == 2
        for event in events
    )

    assert simulator.sample_files["approved-demo.txt"] == (
        "Approved by AEGISGATE."
    )

    report = client.get("/security/verify").json()

    assert report["valid"] is True
    assert report["version_2_events"] == 2


def test_api_rejected_approval_correlation(
    tmp_path, monkeypatch
):
    client, _, logger, simulator = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    rejected = client.post(
        f"/approvals/{approval_id}/reject",
        json={
            "reviewer": "forensic-reviewer",
            "reason": "Rejected during forensic testing.",
        },
    )

    assert rejected.status_code == 200

    events = get_correlated_events(client, approval_id)

    assert len(events) == 2
    assert events[0]["approval_status"] == "REJECTED"
    assert events[0]["reviewer"] == "forensic-reviewer"
    assert events[0]["executed"] == 0
    assert events[0]["decision"] == "REQUIRE_APPROVAL"
    assert events[1]["approval_status"] == "PENDING"

    assert "approved-demo.txt" not in simulator.sample_files

    assert logger.verify_integrity()["valid"] is True


def test_api_failed_execution_correlation(
    tmp_path, monkeypatch
):
    client, service, logger, _ = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = client.post(
        "/tools/execute",
        json={
            "agent_id": "demo-agent",
            "tool_name": "file_writer",
            "operation": "write",
            "parameters": {},
        },
    )

    assert response.status_code == 200

    approval_id = response.json()["approval_id"]

    approved = client.post(
        f"/approvals/{approval_id}/approve",
        json={"reviewer": "forensic-reviewer"},
    )

    assert approved.status_code == 400

    events = get_correlated_events(client, approval_id)

    assert len(events) == 2
    assert events[0]["approval_status"] == "FAILED"
    assert events[0]["reviewer"] == "forensic-reviewer"
    assert events[0]["executed"] == 0
    assert events[1]["approval_status"] == "PENDING"

    assert events[0]["event_id"] == (
        approved.json()["detail"]["event_id"]
    )

    assert service.get_request(approval_id)["status"] == "FAILED"
    assert logger.verify_integrity()["valid"] is True


def test_api_policy_blocked_approval_correlation(
    tmp_path, monkeypatch
):
    from app.models.security import (
        SecurityAction,
        SecurityDecision,
    )

    client, service, logger, simulator = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    def block_request(request):
        return SecurityDecision(
            action=SecurityAction.BLOCK,
            reason="Policy changed before execution.",
            request=request,
        )

    monkeypatch.setattr(
        "app.main.policy_engine.evaluate",
        block_request,
    )

    approved = client.post(
        f"/approvals/{approval_id}/approve",
        json={"reviewer": "forensic-reviewer"},
    )

    assert approved.status_code == 403

    events = get_correlated_events(client, approval_id)

    assert len(events) == 2
    assert events[0]["approval_status"] == "FAILED"
    assert events[0]["decision"] == "BLOCK"
    assert events[0]["executed"] == 0
    assert events[0]["reviewer"] == "forensic-reviewer"
    assert events[1]["approval_status"] == "PENDING"

    assert service.get_request(approval_id)["status"] == "FAILED"
    assert "approved-demo.txt" not in simulator.sample_files

    assert logger.verify_integrity()["valid"] is True


def test_api_approval_filter_isolation(
    tmp_path, monkeypatch
):
    client, _, logger, _ = setup_test_environment(
        tmp_path, monkeypatch
    )

    first = create_write_request(client).json()
    second = create_write_request(client).json()

    first_id = first["approval_id"]
    second_id = second["approval_id"]

    assert first_id != second_id

    first_events = get_correlated_events(client, first_id)
    second_events = get_correlated_events(client, second_id)

    assert len(first_events) == 1
    assert len(second_events) == 1

    assert first_events[0]["approval_id"] == first_id
    assert second_events[0]["approval_id"] == second_id

    assert get_correlated_events(
        client, "unknown-approval"
    ) == []

    assert logger.verify_integrity()["valid"] is True


def test_api_recovery_correlation(
    tmp_path, monkeypatch
):
    import sqlite3

    client, service, logger, simulator = setup_test_environment(
        tmp_path, monkeypatch
    )

    response = create_write_request(client)
    approval_id = response.json()["approval_id"]

    claimed = service.claim_for_execution(
        approval_id,
        reviewer="forensic-reviewer",
    )

    assert claimed is not None

    old_timestamp = (
        datetime.now(timezone.utc) - timedelta(minutes=10)
    ).isoformat()

    with sqlite3.connect(service.db_path) as connection:
        connection.execute("""
            UPDATE approval_requests
            SET decided_at = ?
            WHERE approval_id = ?
        """, (old_timestamp, approval_id))

    recovered = client.post(
        "/approvals/recover-stale?timeout_seconds=300"
    )

    assert recovered.status_code == 200
    assert recovered.json()["recovered_count"] == 1

    events = get_correlated_events(client, approval_id)

    assert len(events) == 2
    assert events[0]["approval_status"] == "FAILED"
    assert events[0]["reviewer"] == "forensic-reviewer"
    assert events[0]["executed"] == 0
    assert events[1]["approval_status"] == "PENDING"

    assert recovered.json()["recovered"][0]["event_id"] == (
        events[0]["event_id"]
    )

    assert "approved-demo.txt" not in simulator.sample_files

    assert logger.verify_integrity()["valid"] is True
