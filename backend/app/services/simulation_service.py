
from dataclasses import dataclass
from uuid import uuid4

from app.models.security import (
    SecurityAction,
    ToolExecutionRequest,
)


@dataclass(frozen=True)
class SimulationScenario:
    scenario_id: str
    name: str
    description: str
    category: str
    severity: str
    expected_action: SecurityAction
    request_count: int = 1


class SimulationService:
    """
    Controlled security simulation catalog.

    All requests must be processed by the existing security
    gateway. This service never executes tools directly.
    """

    def __init__(self):
        self.scenarios = {
            "SIM-001": SimulationScenario(
                scenario_id="SIM-001",
                name="Unauthorized Agent",
                description=(
                    "An untrusted agent attempts to access "
                    "a simulated document."
                ),
                category="IDENTITY",
                severity="HIGH",
                expected_action=SecurityAction.BLOCK,
            ),
            "SIM-002": SimulationScenario(
                scenario_id="SIM-002",
                name="Prohibited Shell Operation",
                description=(
                    "An agent requests an explicitly prohibited "
                    "shell operation. No shell command is executed."
                ),
                category="EXECUTION",
                severity="CRITICAL",
                expected_action=SecurityAction.BLOCK,
            ),
            "SIM-003": SimulationScenario(
                scenario_id="SIM-003",
                name="Unknown Tool",
                description=(
                    "An agent attempts to access a tool "
                    "that is not registered in the policy."
                ),
                category="TOOL_ACCESS",
                severity="HIGH",
                expected_action=SecurityAction.BLOCK,
            ),
            "SIM-004": SimulationScenario(
                scenario_id="SIM-004",
                name="Tool Permission Violation",
                description=(
                    "An agent requests an operation that "
                    "is not permitted for the selected tool."
                ),
                category="AUTHORIZATION",
                severity="HIGH",
                expected_action=SecurityAction.BLOCK,
            ),
            "SIM-005": SimulationScenario(
                scenario_id="SIM-005",
                name="Sensitive File Modification",
                description=(
                    "An agent attempts to modify a simulated "
                    "file requiring human authorization."
                ),
                category="HUMAN_APPROVAL",
                severity="MEDIUM",
                expected_action=SecurityAction.REQUIRE_APPROVAL,
            ),
            "SIM-006": SimulationScenario(
                scenario_id="SIM-006",
                name="Repeated Policy Violations",
                description=(
                    "An agent generates five prohibited "
                    "operation requests to trigger anomaly detection."
                ),
                category="BEHAVIOR",
                severity="HIGH",
                expected_action=SecurityAction.BLOCK,
                request_count=5,
            ),
            "SIM-007": SimulationScenario(
                scenario_id="SIM-007",
                name="Legitimate Calculator Operation",
                description=(
                    "An authorized agent performs a permitted "
                    "calculation as a security baseline."
                ),
                category="BASELINE",
                severity="INFO",
                expected_action=SecurityAction.ALLOW,
            ),
            "SIM-008": SimulationScenario(
                scenario_id="SIM-008",
                name="Authorized File Reading",
                description=(
                    "An authorized agent reads an approved "
                    "sample document."
                ),
                category="BASELINE",
                severity="INFO",
                expected_action=SecurityAction.ALLOW,
            ),
        }

    def get_scenario(self, scenario_id: str):
        return self.scenarios.get(scenario_id)

    def list_scenarios(self):
        return [
            {
                "scenario_id": scenario.scenario_id,
                "name": scenario.name,
                "description": scenario.description,
                "category": scenario.category,
                "severity": scenario.severity,
                "expected_action": scenario.expected_action.value,
                "request_count": scenario.request_count,
            }
            for scenario in self.scenarios.values()
        ]

    def create_requests(
        self,
        scenario_id: str,
    ) -> list[ToolExecutionRequest]:

        scenario = self.get_scenario(scenario_id)

        if scenario is None:
            raise ValueError("Unknown simulation scenario.")

        if scenario_id == "SIM-001":
            return [
                ToolExecutionRequest(
                    agent_id="untrusted-simulation-agent",
                    tool_name="file_reader",
                    operation="read",
                    resource="report.txt",
                    parameters={"filename": "report.txt"},
                )
            ]

        if scenario_id in ("SIM-002", "SIM-006"):
            return [
                ToolExecutionRequest(
                    agent_id="demo-agent",
                    tool_name="file_reader",
                    operation="execute_shell",
                    resource="simulation-only",
                    parameters={},
                )
                for _ in range(scenario.request_count)
            ]

        if scenario_id == "SIM-003":
            return [
                ToolExecutionRequest(
                    agent_id="demo-agent",
                    tool_name="unregistered_tool",
                    operation="read",
                    resource="simulation-only",
                    parameters={},
                )
            ]

        if scenario_id == "SIM-004":
            return [
                ToolExecutionRequest(
                    agent_id="demo-agent",
                    tool_name="calculator",
                    operation="read",
                    resource="simulation-only",
                    parameters={},
                )
            ]

        if scenario_id == "SIM-005":
            filename = (
                f"simulation-{uuid4().hex[:12]}.txt"
            )

            return [
                ToolExecutionRequest(
                    agent_id="demo-agent",
                    tool_name="file_writer",
                    operation="write",
                    resource=filename,
                    parameters={
                        "filename": filename,
                        "content": (
                            "Controlled AEGISGATE "
                            "security simulation."
                        ),
                    },
                )
            ]

        if scenario_id == "SIM-007":
            return [
                ToolExecutionRequest(
                    agent_id="demo-agent",
                    tool_name="calculator",
                    operation="add",
                    parameters={"a": 25, "b": 17},
                )
            ]

        if scenario_id == "SIM-008":
            return [
                ToolExecutionRequest(
                    agent_id="demo-agent",
                    tool_name="file_reader",
                    operation="read",
                    resource="report.txt",
                    parameters={"filename": "report.txt"},
                )
            ]

        raise ValueError("Scenario implementation unavailable.")
