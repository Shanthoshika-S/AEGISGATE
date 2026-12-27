
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.approval_service import ApprovalService
from app.services.audit_logger import AuditLogger
from app.services.behavior_analyzer import BehaviorAnalyzer
from app.services.policy_engine import PolicyEngine
from app.tools.simulator import ToolSimulator


@pytest.fixture
def simulation_environment(tmp_path, monkeypatch):

    audit_logger = AuditLogger(
        db_path=tmp_path / "audit.db"
    )

    approval_service = ApprovalService(
        db_path=tmp_path / "approvals.db"
    )

    simulator = ToolSimulator()

    monkeypatch.setattr(
        "app.main.audit_logger",
        audit_logger,
    )

    monkeypatch.setattr(
        "app.main.approval_service",
        approval_service,
    )

    monkeypatch.setattr(
        "app.main.tool_simulator",
        simulator,
    )

    monkeypatch.setattr(
        "app.main.policy_engine",
        PolicyEngine(),
    )

    monkeypatch.setattr(
        "app.main.behavior_analyzer",
        BehaviorAnalyzer(),
    )

    return (
        TestClient(app),
        audit_logger,
        approval_service,
        simulator,
    )


def test_simulation_catalog(simulation_environment):

    client, _, _, _ = simulation_environment

    response = client.get("/simulations")

    assert response.status_code == 200

    data = response.json()

    assert data["total"] == 8
    assert len(data["scenarios"]) == 8

    scenario_ids = {
        scenario["scenario_id"]
        for scenario in data["scenarios"]
    }

    assert len(scenario_ids) == 8

    assert sum(
        scenario["request_count"]
        for scenario in data["scenarios"]
    ) == 12


@pytest.mark.parametrize(
    "scenario_id,expected_action,expected_count",
    [
        ("SIM-001", "BLOCK", 1),
        ("SIM-002", "BLOCK", 1),
        ("SIM-003", "BLOCK", 1),
        ("SIM-004", "BLOCK", 1),
        ("SIM-005", "REQUIRE_APPROVAL", 1),
        ("SIM-006", "BLOCK", 5),
        ("SIM-007", "ALLOW", 1),
        ("SIM-008", "ALLOW", 1),
    ],
)
def test_all_simulation_scenarios(
    simulation_environment,
    scenario_id,
    expected_action,
    expected_count,
):

    client, logger, _, _ = simulation_environment

    response = client.post(
        f"/simulations/{scenario_id}/run"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["scenario_id"] == scenario_id
    assert data["simulation_only"] is True
    assert data["status"] == "PASSED"
    assert data["total_requests"] == expected_count
    assert data["passed_requests"] == expected_count
    assert data["failed_requests"] == 0
    assert len(data["event_ids"]) == expected_count
    assert len(set(data["event_ids"])) == expected_count
    assert data["integrity"]["valid"] is True

    for result in data["results"]:

        assert result["actual_action"] == expected_action
        assert result["expected_action"] == expected_action
        assert result["passed"] is True
        assert result["event_id"] in data["event_ids"]

        assert result["executed"] is (
            expected_action == "ALLOW"
        )

    events = logger.get_events(limit=100)

    assert len(events) == expected_count

    assert {
        event["event_id"]
        for event in events
    } == set(data["event_ids"])

    assert all(
        event["hash_version"] == 2
        for event in events
    )

    assert all(
        event["decision"] == expected_action
        for event in events
    )


def test_unknown_simulation_returns_404(
    simulation_environment,
):

    client, logger, _, _ = simulation_environment

    response = client.post(
        "/simulations/SIM-999/run"
    )

    assert response.status_code == 404
    assert logger.get_events() == []


def test_calculator_simulation_result(
    simulation_environment,
):

    client, _, _, _ = simulation_environment

    data = client.post(
        "/simulations/SIM-007/run"
    ).json()

    assert data["status"] == "PASSED"
    assert data["executed_requests"] == 1

    assert data["results"][0]["result"] == {
        "result": 42
    }

    assert data["anomaly_detected"] is False


def test_blocked_simulation_never_executes_tool(
    simulation_environment,
    monkeypatch,
):

    client, _, _, simulator = simulation_environment

    def forbidden_execution(*args, **kwargs):
        pytest.fail(
            "Blocked request reached tool execution."
        )

    monkeypatch.setattr(
        simulator,
        "execute",
        forbidden_execution,
    )

    data = client.post(
        "/simulations/SIM-002/run"
    ).json()

    assert data["status"] == "PASSED"
    assert data["blocked_requests"] == 1
    assert data["executed_requests"] == 0


def test_sensitive_simulation_requires_approval(
    simulation_environment,
):

    client, logger, approvals, simulator = (
        simulation_environment
    )

    data = client.post(
        "/simulations/SIM-005/run"
    ).json()

    assert data["status"] == "PASSED"
    assert data["approval_required_requests"] == 1
    assert data["executed_requests"] == 0

    result = data["results"][0]

    approval_id = result["approval_id"]

    assert approval_id
    assert result["approval_status"] == "PENDING"

    approval = approvals.get_request(approval_id)

    assert approval["status"] == "PENDING"

    filename = approval["request"]["parameters"]["filename"]

    assert filename not in simulator.sample_files

    events = logger.get_events(
        approval_id=approval_id
    )

    assert len(events) == 1
    assert events[0]["approval_status"] == "PENDING"
    assert events[0]["event_id"] == result["event_id"]


def test_simulation_approval_executes_after_review(
    simulation_environment,
):

    client, logger, approvals, simulator = (
        simulation_environment
    )

    data = client.post(
        "/simulations/SIM-005/run"
    ).json()

    approval_id = data["results"][0]["approval_id"]

    approval = approvals.get_request(approval_id)

    filename = approval["request"]["parameters"]["filename"]

    assert filename not in simulator.sample_files

    response = client.post(
        f"/approvals/{approval_id}/approve",
        json={
            "reviewer": "simulation-test-reviewer",
            "reason": "Controlled simulation approval.",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "EXECUTED"

    assert filename in simulator.sample_files

    assert simulator.sample_files[filename] == (
        "Controlled AEGISGATE security simulation."
    )

    events = logger.get_events(
        approval_id=approval_id
    )

    assert len(events) == 2

    assert {
        event["approval_status"]
        for event in events
    } == {"PENDING", "EXECUTED"}

    assert logger.verify_integrity()["valid"] is True


def test_repeated_violations_trigger_anomaly(
    simulation_environment,
):

    client, _, _, _ = simulation_environment

    data = client.post(
        "/simulations/SIM-006/run"
    ).json()

    assert data["status"] == "PASSED"
    assert data["blocked_requests"] == 5
    assert data["executed_requests"] == 0
    assert data["anomaly_detected"] is True
    assert data["anomaly_requirement_met"] is True

    anomaly = next(
        item
        for item in data["anomalies"]
        if item["anomaly_type"]
        == "REPEATED_BLOCKED_ATTEMPTS"
    )

    assert anomaly["severity"] == "HIGH"
    assert anomaly["count"] == 5
    assert anomaly["threshold"] == 3

    assert set(anomaly["event_ids"]) == set(
        data["event_ids"]
    )


def test_simulation_anomaly_isolation(
    simulation_environment,
):

    client, _, _, _ = simulation_environment

    previous_run = client.post(
        "/simulations/SIM-006/run"
    ).json()

    current_run = client.post(
        "/simulations/SIM-002/run"
    ).json()

    assert previous_run["anomaly_detected"] is True

    assert current_run["status"] == "PASSED"
    assert current_run["anomaly_detected"] is False
    assert current_run["anomalies"] == []

    assert not (
        set(previous_run["event_ids"])
        & set(current_run["event_ids"])
    )


def test_missing_required_anomaly_fails_simulation(
    simulation_environment,
    monkeypatch,
):

    client, _, _, _ = simulation_environment

    monkeypatch.setattr(
        "app.main.behavior_analyzer",
        BehaviorAnalyzer(blocked_threshold=100),
    )

    data = client.post(
        "/simulations/SIM-006/run"
    ).json()

    assert data["status"] == "FAILED"
    assert data["blocked_requests"] == 5
    assert data["anomaly_detected"] is False
    assert data["anomaly_requirement_met"] is False


def test_integrity_failure_fails_simulation(
    simulation_environment,
):

    client, logger, _, _ = simulation_environment

    first_run = client.post(
        "/simulations/SIM-007/run"
    ).json()

    assert first_run["status"] == "PASSED"

    event_id = first_run["event_ids"][0]

    with sqlite3.connect(logger.db_path) as connection:

        connection.execute(
            """
            UPDATE security_events
            SET reason = ?
            WHERE event_id = ?
            """,
            ("Tampered audit evidence.", event_id),
        )

    second_run = client.post(
        "/simulations/SIM-007/run"
    ).json()

    assert second_run["status"] == "FAILED"
    assert second_run["integrity"]["valid"] is False

    assert (
        second_run["integrity"]["failed_event_id"]
        == event_id
    )


def test_unexpected_execution_failure(
    simulation_environment,
    monkeypatch,
):

    client, _, _, simulator = simulation_environment

    def failed_execution(*args, **kwargs):
        raise ValueError("Simulated tool failure.")

    monkeypatch.setattr(
        simulator,
        "execute",
        failed_execution,
    )

    data = client.post(
        "/simulations/SIM-007/run"
    ).json()

    assert data["status"] == "FAILED"
    assert data["failed_requests"] == 1
    assert data["executed_requests"] == 0
    assert data["results"][0]["error"] is not None
    assert data["results"][0]["event_id"]
    assert data["integrity"]["valid"] is True
