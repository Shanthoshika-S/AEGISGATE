
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from app.models.security import SecurityPolicy
from app.services.behavior_analyzer import BehaviorAnalyzer


class RiskEngine:
    """
    Explainable, rule-based agent risk assessment.

    Scores are advisory security indicators, not
    probabilities of compromise or enforcement decisions.
    """

    SCORING_VERSION = "1.0"

    ANOMALY_WEIGHTS = {
        "REPEATED_BLOCKED_ATTEMPTS": 20,
        "EXCESSIVE_ACTIVITY": 10,
        "REPEATED_SENSITIVE_ACTIONS": 5,
        "UNUSUAL_TOOL_DIVERSITY": 5,
    }

    def __init__(
        self,
        history_window_seconds: int = 86400,
    ):
        self.history_window_seconds = history_window_seconds

    @staticmethod
    def classify_risk(score: int) -> str:

        if score >= 80:
            return "CRITICAL"

        if score >= 60:
            return "HIGH"

        if score >= 30:
            return "MODERATE"

        return "LOW"

    @staticmethod
    def recommendation(level: str) -> str:

        recommendations = {
            "CRITICAL": (
                "Immediately investigate the agent's activity "
                "and consider restricting access."
            ),
            "HIGH": (
                "Prioritize investigation and review "
                "recent policy violations."
            ),
            "MODERATE": (
                "Increase monitoring and review "
                "contributing risk factors."
            ),
            "LOW": (
                "Continue routine security monitoring."
            ),
        }

        return recommendations[level]

    @staticmethod
    def is_original_request(event: dict) -> bool:

        # Approval lifecycle records must not inflate
        # the number of original agent requests.
        return event.get("approval_status") in (
            None,
            "PENDING",
        )

    def assess(
        self,
        events: list[dict],
        policy: SecurityPolicy,
        analyzer: BehaviorAnalyzer,
    ) -> dict:

        now = datetime.now(timezone.utc)

        cutoff = now - timedelta(
            seconds=self.history_window_seconds
        )

        recent_events = []

        for event in events:

            try:
                timestamp = analyzer.parse_timestamp(
                    event["timestamp"]
                )

            except (ValueError, TypeError, KeyError):
                continue

            if cutoff <= timestamp <= now:
                recent_events.append(event)

        request_events = [
            event
            for event in recent_events
            if self.is_original_request(event)
        ]

        # Reuse the existing behavioral analyzer,
        # but exclude approval lifecycle records.
        anomaly_report = analyzer.analyze(
            request_events
        )

        events_by_agent = defaultdict(list)
        anomalies_by_agent = defaultdict(list)

        for event in recent_events:
            events_by_agent[
                event["agent_id"]
            ].append(event)

        for anomaly in anomaly_report["anomalies"]:
            anomalies_by_agent[
                anomaly["agent_id"]
            ].append(anomaly)

        profiles = []

        for agent_id, agent_events in events_by_agent.items():

            requests = [
                event
                for event in agent_events
                if self.is_original_request(event)
            ]

            blocked = [
                event
                for event in requests
                if event["decision"] == "BLOCK"
            ]

            allowed = [
                event
                for event in requests
                if event["decision"] == "ALLOW"
            ]

            sensitive = [
                event
                for event in requests
                if event["decision"] == "REQUIRE_APPROVAL"
            ]

            prohibited = [
                event
                for event in blocked
                if event["operation"]
                in policy.blocked_operations
            ]

            authorized = (
                agent_id in policy.allowed_agents
            )

            anomalies = anomalies_by_agent[agent_id]

            total_requests = len(requests)

            blocked_ratio = (
                len(blocked) / total_requests
                if total_requests
                else 0
            )

            factors = []

            def add_factor(
                factor_id,
                label,
                points,
                max_points,
                explanation,
                evidence_ids,
            ):

                factors.append({
                    "factor_id": factor_id,
                    "label": label,
                    "points": points,
                    "max_points": max_points,
                    "explanation": explanation,
                    "event_ids": evidence_ids,
                })

            # Factor 1: Blocked request ratio.
            ratio_points = round(
                blocked_ratio * 25
            )

            add_factor(
                "BLOCKED_RATIO",
                "Blocked request ratio",
                ratio_points,
                25,
                (
                    f"{len(blocked)} of {total_requests} "
                    "observed requests were blocked."
                ),
                [
                    event["event_id"]
                    for event in blocked
                ],
            )

            # Factor 2: Current identity authorization.
            add_factor(
                "UNAUTHORIZED_IDENTITY",
                "Unauthorized agent identity",
                0 if authorized else 20,
                20,
                (
                    "Agent is authorized by the current policy."
                    if authorized
                    else
                    "Agent is not authorized by the current policy."
                ),
                (
                    []
                    if authorized
                    else [
                        event["event_id"]
                        for event in requests
                    ]
                ),
            )

            # Factor 3: Explicitly prohibited operations.
            add_factor(
                "PROHIBITED_OPERATIONS",
                "Prohibited operations",
                15 if prohibited else 0,
                15,
                (
                    f"{len(prohibited)} blocked requests "
                    "targeted currently prohibited operations."
                ),
                [
                    event["event_id"]
                    for event in prohibited
                ],
            )

            # Factors 4-7: Active behavioral anomalies.
            anomaly_labels = {
                "REPEATED_BLOCKED_ATTEMPTS":
                    "Repeated blocked attempts",
                "EXCESSIVE_ACTIVITY":
                    "Excessive activity",
                "REPEATED_SENSITIVE_ACTIONS":
                    "Repeated sensitive actions",
                "UNUSUAL_TOOL_DIVERSITY":
                    "Unusual tool diversity",
            }

            for anomaly_type, weight in (
                self.ANOMALY_WEIGHTS.items()
            ):

                matching = [
                    anomaly
                    for anomaly in anomalies
                    if anomaly["anomaly_type"]
                    == anomaly_type
                ]

                evidence_ids = list(dict.fromkeys(
                    event_id
                    for anomaly in matching
                    for event_id in anomaly["event_ids"]
                ))

                add_factor(
                    anomaly_type,
                    anomaly_labels[anomaly_type],
                    weight if matching else 0,
                    weight,
                    (
                        matching[0]["explanation"]
                        if matching
                        else
                        "No active anomaly of this type."
                    ),
                    evidence_ids,
                )

            score = min(
                100,
                sum(
                    factor["points"]
                    for factor in factors
                ),
            )

            level = self.classify_risk(score)

            last_seen = max(
                analyzer.parse_timestamp(
                    event["timestamp"]
                )
                for event in agent_events
            ).isoformat()

            profiles.append({
                "agent_id": agent_id,
                "authorized": authorized,
                "risk_score": score,
                "risk_level": level,
                "total_requests": total_requests,
                "allowed_requests": len(allowed),
                "blocked_requests": len(blocked),
                "approval_required_requests": len(sensitive),
                "prohibited_requests": len(prohibited),
                "blocked_ratio": round(blocked_ratio, 4),
                "audit_records": len(agent_events),
                "active_anomalies": len(anomalies),
                "last_seen": last_seen,
                "risk_factors": factors,
                "anomalies": anomalies,
                "recommendation": self.recommendation(level),
            })

        profiles.sort(
            key=lambda profile: (
                -profile["risk_score"],
                profile["agent_id"],
            )
        )

        distribution = {
            "LOW": 0,
            "MODERATE": 0,
            "HIGH": 0,
            "CRITICAL": 0,
        }

        for profile in profiles:
            distribution[profile["risk_level"]] += 1

        average_score = (
            round(
                sum(
                    profile["risk_score"]
                    for profile in profiles
                ) / len(profiles),
                2,
            )
            if profiles
            else 0
        )

        return {
            "scoring_version": self.SCORING_VERSION,
            "generated_at": now.isoformat(),
            "history_window_seconds":
                self.history_window_seconds,
            "anomaly_window_seconds":
                analyzer.window_seconds,
            "source_records": len(events),
            "audit_records_analyzed": len(recent_events),
            "requests_analyzed": len(request_events),
            "total_agents": len(profiles),
            "average_risk_score": average_score,
            "high_risk_agents": (
                distribution["HIGH"]
                + distribution["CRITICAL"]
            ),
            "active_anomalies":
                anomaly_report["total_anomalies"],
            "risk_distribution": distribution,
            "profiles": profiles,
            "advisory_only": True,
            "data_scope": (
                "Recent supplied audit records within the "
                "historical observation window. Includes "
                "controlled simulation activity."
            ),
        }
