
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.audit_logger import AuditLogger
from app.services.approval_service import ApprovalService
from app.services.policy_engine import PolicyEngine
from app.services.behavior_analyzer import BehaviorAnalyzer
from app.tools.simulator import ToolSimulator


@pytest.fixture
def client(tmp_path, monkeypatch):

    audit_logger = AuditLogger(
        db_path=tmp_path / "risk_audit.db"
    )

    approval_service = ApprovalService(
        db_path=tmp_path / "risk_approvals.db"
    )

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
        ToolSimulator(),
    )

    monkeypatch.setattr(
        "app.main.policy_engine",
        PolicyEngine(),
    )

    monkeypatch.setattr(
        "app.main.behavior_analyzer",
        BehaviorAnalyzer(),
    )

    return TestClient(app)


def execute_calculator(
    client,
    agent_id="demo-agent",
):
    response = client.post(
        "/tools/execute",
        json={
            "agent_id": agent_id,
            "tool_name": "calculator",
            "operation": "add",
            "parameters": {
                "a": 20,
                "b": 22,
            },
        },
    )

    assert response.status_code == 200

    return response.json()


def execute_blocked_request(client):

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

    result = response.json()

    assert result["decision"]["action"] == "BLOCK"
    assert result["executed"] is False

    return result


def get_risk_report(client, limit=500):

    response = client.get(
        "/security/risks",
        params={"limit": limit},
    )

    assert response.status_code == 200

    return response.json()


def get_profile(report, agent_id="demo-agent"):

    profile = next(
        (
            profile
            for profile in report["profiles"]
            if profile["agent_id"] == agent_id
        ),
        None,
    )

    assert profile is not None, (
        f"Missing risk profile for {agent_id}. "
        f"Source records: {report['source_records']}. "
        f"Analyzed records: {report['audit_records_analyzed']}. "
        f"Analyzed requests: {report['requests_analyzed']}. "
        f"Generated at: {report['generated_at']}. "
        f"Profiles: {report['profiles']}"
    )

    return profile


# ============================================================
# ENDPOINT AND RESPONSE VALIDATION
# ============================================================

def test_risk_endpoint_empty_database(client):

    report = get_risk_report(client)

    assert report["total_agents"] == 0
    assert report["source_records"] == 0
    assert report["requests_analyzed"] == 0
    assert report["profiles"] == []
    assert report["average_risk_score"] == 0


def test_risk_endpoint_metadata(client):

    report = get_risk_report(client)

    assert report["scoring_version"] == "1.0"
    assert report["history_window_seconds"] == 86400
    assert report["anomaly_window_seconds"] == 60
    assert report["record_limit"] == 500
    assert report["record_limit_reached"] is False
    assert report["advisory_only"] is True
    assert report["generated_at"]
    assert report["data_scope"]


@pytest.mark.parametrize(
    "limit",
    [0, -1, 501, 1000, "invalid"],
)
def test_invalid_record_limit(client, limit):

    response = client.get(
        "/security/risks",
        params={"limit": limit},
    )

    assert response.status_code == 422


def test_record_limit_is_respected(client):

    for _ in range(5):
        execute_calculator(client)

    report = get_risk_report(
        client,
        limit=3,
    )

    assert report["record_limit"] == 3
    assert report["source_records"] == 3
    assert report["requests_analyzed"] == 3
    assert report["record_limit_reached"] is True


# ============================================================
# SECURITY GATEWAY INTEGRATION
# ============================================================

def test_legitimate_execution_risk(client):

    result = execute_calculator(client)

    assert result["executed"] is True

    report = get_risk_report(client)
    profile = get_profile(report)

    assert profile["authorized"] is True
    assert profile["risk_score"] == 0
    assert profile["risk_level"] == "LOW"
    assert profile["allowed_requests"] == 1


def test_unauthorized_agent_risk(client):

    result = execute_calculator(
        client,
        agent_id="unknown-agent",
    )

    assert result["executed"] is False
    assert result["decision"]["action"] == "BLOCK"

    report = get_risk_report(client)

    profile = get_profile(
        report,
        "unknown-agent",
    )

    assert profile["authorized"] is False
    assert profile["risk_score"] == 45
    assert profile["risk_level"] == "MODERATE"
    assert profile["blocked_requests"] == 1


def test_repeated_violations_increase_risk(client):

    event_ids = []

    for _ in range(5):

        result = execute_blocked_request(client)

        event_ids.append(
            result["event_id"]
        )

    report = get_risk_report(client)
    profile = get_profile(report)

    assert profile["risk_score"] == 60
    assert profile["risk_level"] == "HIGH"
    assert profile["blocked_requests"] == 5
    assert profile["active_anomalies"] == 1
    assert report["high_risk_agents"] == 1

    factor = next(
        factor
        for factor in profile["risk_factors"]
        if factor["factor_id"]
        == "REPEATED_BLOCKED_ATTEMPTS"
    )

    assert factor["points"] == 20

    assert set(factor["event_ids"]) == set(
        event_ids
    )


# ============================================================
# HUMAN APPROVAL INTEGRATION
# ============================================================

def test_approval_lifecycle_deduplication(client):

    response = client.post(
        "/tools/execute",
        json={
            "agent_id": "demo-agent",
            "tool_name": "file_writer",
            "operation": "write",
            "resource": "risk-test.txt",
            "parameters": {
                "filename": "risk-test.txt",
                "content": "Risk integration test.",
            },
        },
    )

    assert response.status_code == 200

    pending = response.json()

    assert pending["approval_status"] == "PENDING"
    assert pending["executed"] is False

    approval_id = pending["approval_id"]

    before = get_risk_report(client)
    before_profile = get_profile(before)

    assert before_profile["total_requests"] == 1
    assert before_profile["risk_score"] == 0

    approval_response = client.post(
        f"/approvals/{approval_id}/approve",
        json={
            "reviewer": "test-reviewer",
        },
    )

    assert approval_response.status_code == 200

    assert (
        approval_response.json()["status"]
        == "EXECUTED"
    )

    after = get_risk_report(client)
    after_profile = get_profile(after)

    assert after_profile["audit_records"] == 2
    assert after_profile["total_requests"] == 1

    assert (
        after_profile["approval_required_requests"]
        == 1
    )

    assert after_profile["allowed_requests"] == 0
    assert after_profile["risk_score"] == 0


# ============================================================
# ATTACK SIMULATION INTEGRATION
# ============================================================

def test_simulation_activity_updates_risk(client):

    before = get_risk_report(client)

    assert before["total_agents"] == 0

    response = client.post(
        "/simulations/SIM-006/run"
    )

    assert response.status_code == 200

    simulation = response.json()

    assert simulation["status"] == "PASSED"

    report = get_risk_report(client)
    profile = get_profile(report)

    assert profile["blocked_requests"] == 5
    assert profile["risk_score"] == 60
    assert profile["risk_level"] == "HIGH"

    assert profile["active_anomalies"] >= 1

    assert "simulation" in report["data_scope"].lower()


# ============================================================
# FORENSIC EVIDENCE INTEGRATION
# ============================================================

def test_risk_evidence_exists_in_audit_log(client):

    result = execute_blocked_request(client)

    report = get_risk_report(client)
    profile = get_profile(report)

    evidence_ids = {
        event_id
        for factor in profile["risk_factors"]
        for event_id in factor["event_ids"]
    }

    assert result["event_id"] in evidence_ids

    response = client.get("/security/events")

    assert response.status_code == 200

    audit_ids = {
        event["event_id"]
        for event in response.json()["events"]
    }

    assert evidence_ids.issubset(audit_ids)


def test_risk_assessment_does_not_modify_audit_log(client):

    execute_calculator(client)
    execute_blocked_request(client)

    before = client.get(
        "/security/events"
    ).json()

    integrity_before = client.get(
        "/security/verify"
    ).json()

    for _ in range(3):
        get_risk_report(client)

    after = client.get(
        "/security/events"
    ).json()

    integrity_after = client.get(
        "/security/verify"
    ).json()

    assert before == after

    assert integrity_before == integrity_after

    assert integrity_after["valid"] is True


def test_multiple_agents_are_ranked(client):

    execute_calculator(client)

    execute_calculator(
        client,
        agent_id="unknown-agent",
    )

    report = get_risk_report(client)

    assert report["total_agents"] == 2
    assert report["requests_analyzed"] == 2

    assert (
        report["profiles"][0]["agent_id"]
        == "unknown-agent"
    )

    assert report["profiles"][0]["risk_score"] == 45
    assert report["profiles"][1]["risk_score"] == 0

    assert report["average_risk_score"] == 22.5

    assert report["risk_distribution"] == {
        "LOW": 1,
        "MODERATE": 1,
        "HIGH": 0,
        "CRITICAL": 0,
    }
