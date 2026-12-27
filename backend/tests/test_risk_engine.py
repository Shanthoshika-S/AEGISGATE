
from datetime import datetime, timedelta, timezone

import pytest

from app.models.security import SecurityPolicy
from app.services.behavior_analyzer import BehaviorAnalyzer
from app.services.risk_engine import RiskEngine


def make_event(
    event_id="event-001",
    agent_id="demo-agent",
    decision="ALLOW",
    tool_name="calculator",
    operation="add",
    age_seconds=0,
    approval_status=None,
):
    timestamp = datetime.now(timezone.utc) - timedelta(
        seconds=age_seconds
    )

    return {
        "event_id": event_id,
        "timestamp": timestamp.isoformat(),
        "agent_id": agent_id,
        "tool_name": tool_name,
        "operation": operation,
        "decision": decision,
        "approval_status": approval_status,
    }


def assess(events):
    return RiskEngine().assess(
        events=events,
        policy=SecurityPolicy(),
        analyzer=BehaviorAnalyzer(),
    )


def get_profile(report, agent_id="demo-agent"):
    return next(
        profile
        for profile in report["profiles"]
        if profile["agent_id"] == agent_id
    )


def get_factor(profile, factor_id):
    return next(
        factor
        for factor in profile["risk_factors"]
        if factor["factor_id"] == factor_id
    )


# ============================================================
# RISK CLASSIFICATION
# ============================================================

@pytest.mark.parametrize(
    "score,expected",
    [
        (0, "LOW"),
        (29, "LOW"),
        (30, "MODERATE"),
        (59, "MODERATE"),
        (60, "HIGH"),
        (79, "HIGH"),
        (80, "CRITICAL"),
        (100, "CRITICAL"),
    ],
)
def test_risk_classification(score, expected):
    assert RiskEngine.classify_risk(score) == expected


# ============================================================
# BASIC SCORING
# ============================================================

def test_empty_dataset():
    report = assess([])

    assert report["total_agents"] == 0
    assert report["requests_analyzed"] == 0
    assert report["average_risk_score"] == 0
    assert report["active_anomalies"] == 0
    assert report["profiles"] == []
    assert report["advisory_only"] is True


def test_legitimate_agent_has_zero_risk():
    report = assess([make_event()])
    profile = get_profile(report)

    assert profile["authorized"] is True
    assert profile["risk_score"] == 0
    assert profile["risk_level"] == "LOW"
    assert profile["allowed_requests"] == 1


def test_unauthorized_identity():
    report = assess([
        make_event(
            agent_id="unknown-agent",
            decision="BLOCK",
        )
    ])

    profile = get_profile(
        report,
        "unknown-agent",
    )

    assert profile["authorized"] is False
    assert profile["risk_score"] == 45
    assert profile["risk_level"] == "MODERATE"

    factor = get_factor(
        profile,
        "UNAUTHORIZED_IDENTITY",
    )

    assert factor["points"] == 20


def test_blocked_request_ratio():
    events = [
        make_event(
            event_id="blocked",
            decision="BLOCK",
        ),
        make_event(event_id="allowed-1"),
        make_event(event_id="allowed-2"),
        make_event(event_id="allowed-3"),
    ]

    profile = get_profile(assess(events))

    assert profile["blocked_ratio"] == 0.25

    factor = get_factor(
        profile,
        "BLOCKED_RATIO",
    )

    assert factor["points"] == 6
    assert factor["event_ids"] == ["blocked"]


def test_prohibited_operation():
    event = make_event(
        decision="BLOCK",
        tool_name="file_reader",
        operation="execute_shell",
    )

    profile = get_profile(assess([event]))

    assert profile["prohibited_requests"] == 1
    assert profile["risk_score"] == 40

    assert get_factor(
        profile,
        "PROHIBITED_OPERATIONS",
    )["points"] == 15


# ============================================================
# BEHAVIORAL ANOMALIES
# ============================================================

def test_repeated_blocked_attempts():
    events = [
        make_event(
            event_id=f"blocked-{i}",
            decision="BLOCK",
            tool_name="file_reader",
            operation="execute_shell",
        )
        for i in range(5)
    ]

    events.append(
        make_event(event_id="allowed")
    )

    profile = get_profile(assess(events))

    assert profile["risk_score"] == 56
    assert profile["risk_level"] == "MODERATE"
    assert profile["active_anomalies"] == 1

    factor = get_factor(
        profile,
        "REPEATED_BLOCKED_ATTEMPTS",
    )

    assert factor["points"] == 20
    assert len(factor["event_ids"]) == 5


def test_excessive_activity():
    events = [
        make_event(event_id=f"event-{i}")
        for i in range(10)
    ]

    profile = get_profile(assess(events))

    assert profile["risk_score"] == 10

    assert get_factor(
        profile,
        "EXCESSIVE_ACTIVITY",
    )["points"] == 10


def test_unusual_tool_diversity():
    events = [
        make_event(
            event_id=f"event-{i}",
            tool_name=tool,
            operation=operation,
        )
        for i, (tool, operation) in enumerate([
            ("calculator", "add"),
            ("file_reader", "read"),
            ("file_writer", "write"),
            ("email_sender", "send"),
        ])
    ]

    profile = get_profile(assess(events))

    assert get_factor(
        profile,
        "UNUSUAL_TOOL_DIVERSITY",
    )["points"] == 5


def test_repeated_sensitive_actions():
    events = [
        make_event(
            event_id=f"sensitive-{i}",
            decision="REQUIRE_APPROVAL",
            tool_name="file_writer",
            operation="write",
            approval_status="PENDING",
        )
        for i in range(3)
    ]

    profile = get_profile(assess(events))

    assert profile["risk_score"] == 5

    assert get_factor(
        profile,
        "REPEATED_SENSITIVE_ACTIONS",
    )["points"] == 5


def test_single_sensitive_request_is_not_anomaly():
    event = make_event(
        decision="REQUIRE_APPROVAL",
        tool_name="file_writer",
        operation="write",
        approval_status="PENDING",
    )

    profile = get_profile(assess([event]))

    assert profile["risk_score"] == 0
    assert profile["approval_required_requests"] == 1
    assert profile["active_anomalies"] == 0


# ============================================================
# OBSERVATION WINDOWS
# ============================================================

def test_expired_anomaly_preserves_historical_risk():
    events = [
        make_event(
            event_id=f"blocked-{i}",
            decision="BLOCK",
            tool_name="file_reader",
            operation="execute_shell",
            age_seconds=120,
        )
        for i in range(5)
    ]

    events.append(
        make_event(
            event_id="allowed",
            age_seconds=120,
        )
    )

    profile = get_profile(assess(events))

    assert profile["risk_score"] == 36
    assert profile["active_anomalies"] == 0
    assert profile["total_requests"] == 6


def test_old_records_are_excluded():
    events = [
        make_event(age_seconds=90000)
    ]

    report = assess(events)

    assert report["source_records"] == 1
    assert report["audit_records_analyzed"] == 0
    assert report["total_agents"] == 0


def test_future_records_are_excluded():
    report = assess([
        make_event(age_seconds=-300)
    ])

    assert report["total_agents"] == 0


def test_invalid_timestamp_is_ignored():
    event = make_event()
    event["timestamp"] = "invalid-timestamp"

    report = assess([event])

    assert report["source_records"] == 1
    assert report["requests_analyzed"] == 0


# ============================================================
# APPROVAL LIFECYCLE
# ============================================================

def test_approval_lifecycle_not_double_counted():
    events = [
        make_event(
            event_id="pending",
            decision="REQUIRE_APPROVAL",
            tool_name="file_writer",
            operation="write",
            approval_status="PENDING",
        ),
        make_event(
            event_id="executed",
            decision="ALLOW",
            tool_name="file_writer",
            operation="write",
            approval_status="EXECUTED",
        ),
    ]

    profile = get_profile(assess(events))

    assert profile["audit_records"] == 2
    assert profile["total_requests"] == 1
    assert profile["approval_required_requests"] == 1
    assert profile["allowed_requests"] == 0
    assert profile["risk_score"] == 0


def test_rejected_and_failed_lifecycle_excluded():
    events = [
        make_event(
            event_id="pending",
            decision="REQUIRE_APPROVAL",
            approval_status="PENDING",
        ),
        make_event(
            event_id="rejected",
            decision="REQUIRE_APPROVAL",
            approval_status="REJECTED",
        ),
        make_event(
            event_id="failed",
            decision="REQUIRE_APPROVAL",
            approval_status="FAILED",
        ),
    ]

    profile = get_profile(assess(events))

    assert profile["audit_records"] == 3
    assert profile["total_requests"] == 1
    assert profile["active_anomalies"] == 0


# ============================================================
# AGENT ISOLATION AND REPORTING
# ============================================================

def test_agent_isolation_and_ranking():
    events = [
        make_event(event_id="trusted"),
        make_event(
            event_id="untrusted",
            agent_id="unknown-agent",
            decision="BLOCK",
        ),
    ]

    report = assess(events)

    assert report["total_agents"] == 2
    assert report["profiles"][0]["agent_id"] == "unknown-agent"
    assert report["profiles"][0]["risk_score"] == 45
    assert report["profiles"][1]["risk_score"] == 0
    assert report["average_risk_score"] == 22.5

    assert report["risk_distribution"] == {
        "LOW": 1,
        "MODERATE": 1,
        "HIGH": 0,
        "CRITICAL": 0,
    }


def test_high_risk_profile():
    events = [
        make_event(
            event_id=f"blocked-{i}",
            decision="BLOCK",
            operation="execute_shell",
        )
        for i in range(5)
    ]

    report = assess(events)
    profile = get_profile(report)

    assert profile["risk_score"] == 60
    assert profile["risk_level"] == "HIGH"
    assert report["high_risk_agents"] == 1


def test_critical_risk_and_score_bounds():
    events = [
        make_event(
            event_id=f"blocked-{i}",
            agent_id="unknown-agent",
            decision="BLOCK",
            tool_name=f"tool-{i % 4}",
            operation="execute_shell",
        )
        for i in range(10)
    ]

    report = assess(events)

    profile = get_profile(
        report,
        "unknown-agent",
    )

    assert profile["risk_score"] == 95
    assert profile["risk_level"] == "CRITICAL"
    assert report["high_risk_agents"] == 1

    assert 0 <= profile["risk_score"] <= 100

    assert sum(
        factor["max_points"]
        for factor in profile["risk_factors"]
    ) == 100

    assert sum(
        factor["points"]
        for factor in profile["risk_factors"]
    ) == profile["risk_score"]
