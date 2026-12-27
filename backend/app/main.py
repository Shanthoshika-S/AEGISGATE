
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from app.models.security import (
    AgentTaskRequest,
    AgentToolRequest,
    ApprovalDecisionRequest,
    SecurityAction,
    SecurityDecision,
    ToolExecutionRequest,
)
from app.services.agent_runner import AgentRunner
from app.services.simulation_service import SimulationService
from app.services.policy_engine import PolicyEngine
from app.services.audit_logger import AuditLogger
from app.services.approval_service import ApprovalService
from app.services.behavior_analyzer import BehaviorAnalyzer
from app.services.risk_engine import RiskEngine
from app.tools.simulator import ToolSimulator


app = FastAPI(
    title="AEGISGATE",
    description="Runtime Security Firewall and Digital Forensics Platform for AI Agents",
    version="0.5.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

policy_engine = PolicyEngine()
tool_simulator = ToolSimulator()
audit_logger = AuditLogger()
approval_service = ApprovalService()
behavior_analyzer = BehaviorAnalyzer()
agent_runner = AgentRunner()


@app.get("/")
async def root():
    return {
        "project": "AEGISGATE",
        "message": "AI Agent Security Gateway is online",
        "version": "0.5.0",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "AEGISGATE Security Gateway",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/security/evaluate", response_model=SecurityDecision)
async def evaluate_security_request(request: AgentToolRequest):
    return policy_engine.evaluate(request)


def process_tool_request(request: ToolExecutionRequest):
    decision = policy_engine.evaluate(request)

    if decision.action == SecurityAction.BLOCK:
        event_id = audit_logger.log_event(
            request=request,
            decision=decision,
            executed=False,
        )

        return {
            "event_id": event_id,
            "decision": decision,
            "executed": False,
            "result": None,
        }

    if decision.action == SecurityAction.REQUIRE_APPROVAL:
        approval = approval_service.create_request(request)

        event_id = audit_logger.log_event(
            request=request,
            decision=decision,
            executed=False,
            approval_id=approval["approval_id"],
            approval_status=approval["status"],
        )

        return {
            "event_id": event_id,
            "decision": decision,
            "executed": False,
            "result": None,
            "approval_id": approval["approval_id"],
            "approval_status": approval["status"],
        }

    try:
        result = tool_simulator.execute(
            tool_name=request.tool_name,
            operation=request.operation,
            parameters=request.parameters,
        )

    except ValueError as error:
        event_id = audit_logger.log_event(
            request=request,
            decision=decision,
            executed=False,
        )

        raise HTTPException(
            status_code=400,
            detail={
                "message": str(error),
                "event_id": event_id,
            },
        )

    event_id = audit_logger.log_event(
        request=request,
        decision=decision,
        executed=True,
    )

    return {
        "event_id": event_id,
        "decision": decision,
        "executed": True,
        "result": result,
    }


@app.post("/tools/execute")
async def execute_tool_request(request: ToolExecutionRequest):
    return process_tool_request(request)


@app.post("/agent/run")
async def run_agent_task(request: AgentTaskRequest):
    try:
        tool_request = agent_runner.create_tool_request(request)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    execution = process_tool_request(tool_request)

    return {
        "agent_id": request.agent_id,
        "task": request.task,
        "selected_tool": tool_request.tool_name,
        "selected_operation": tool_request.operation,
        "execution": execution,
    }


@app.get("/approvals")
async def list_approvals(
    status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
):
    allowed_statuses = {
        "PENDING", "PROCESSING", "EXECUTED", "REJECTED", "FAILED"
    }

    if status and status not in allowed_statuses:
        raise HTTPException(status_code=400, detail="Invalid approval status.")

    requests = approval_service.list_requests(
        status=status,
        limit=limit,
    )

    return {
        "total": len(requests),
        "approvals": requests,
    }


@app.get("/approvals/{approval_id}")
async def get_approval(approval_id: str):
    approval = approval_service.get_request(approval_id)

    if approval is None:
        raise HTTPException(status_code=404, detail="Approval request not found.")

    return approval


@app.post("/approvals/{approval_id}/reject")
async def reject_approval(
    approval_id: str,
    decision_request: ApprovalDecisionRequest,
):
    approval = approval_service.get_request(approval_id)

    if approval is None:
        raise HTTPException(status_code=404, detail="Approval request not found.")

    reason = decision_request.reason or "Rejected by human reviewer."

    rejected = approval_service.reject_request(
        approval_id=approval_id,
        reviewer=decision_request.reviewer,
        reason=reason,
    )

    if not rejected:
        raise HTTPException(
            status_code=409,
            detail="Approval request is no longer pending.",
        )

    stored_request = ToolExecutionRequest.model_validate(approval["request"])

    decision = SecurityDecision(
        action=SecurityAction.REQUIRE_APPROVAL,
        reason=f"Human reviewer rejected the request: {reason}",
        request=stored_request,
    )

    event_id = audit_logger.log_event(
        request=stored_request,
        decision=decision,
        executed=False,
        approval_id=approval_id,
        approval_status="REJECTED",
        reviewer=decision_request.reviewer,
    )

    return {
        "approval_id": approval_id,
        "status": "REJECTED",
        "reviewer": decision_request.reviewer,
        "event_id": event_id,
    }


@app.post("/approvals/{approval_id}/approve")
async def approve_approval(
    approval_id: str,
    decision_request: ApprovalDecisionRequest,
):
    approval = approval_service.get_request(approval_id)

    if approval is None:
        raise HTTPException(status_code=404, detail="Approval request not found.")

    stored_request = approval_service.claim_for_execution(
        approval_id=approval_id,
        reviewer=decision_request.reviewer,
    )

    if stored_request is None:
        raise HTTPException(
            status_code=409,
            detail="Approval request is no longer pending.",
        )

    # Recheck the current policy immediately before execution.
    current_decision = policy_engine.evaluate(stored_request)

    if current_decision.action == SecurityAction.BLOCK:
        approval_service.finish_request(
            approval_id,
            status="FAILED",
            reason="Current security policy blocks this request.",
        )

        event_id = audit_logger.log_event(
            request=stored_request,
            decision=current_decision,
            executed=False,
            approval_id=approval_id,
            approval_status="FAILED",
            reviewer=decision_request.reviewer,
        )

        raise HTTPException(
            status_code=403,
            detail={
                "message": "Current security policy blocks this request.",
                "event_id": event_id,
            },
        )

    # REQUIRE_APPROVAL is expected here for sensitive operations.
    # The atomic claim proves this exact stored request was approved.
    approved_decision = SecurityDecision(
        action=SecurityAction.ALLOW,
        reason=f"Human-approved by {decision_request.reviewer}.",
        request=stored_request,
    )

    try:
        result = tool_simulator.execute(
            tool_name=stored_request.tool_name,
            operation=stored_request.operation,
            parameters=stored_request.parameters,
        )

    except ValueError as error:
        approval_service.finish_request(
            approval_id,
            status="FAILED",
            reason=str(error),
        )

        event_id = audit_logger.log_event(
            request=stored_request,
            decision=approved_decision,
            executed=False,
            approval_id=approval_id,
            approval_status="FAILED",
            reviewer=decision_request.reviewer,
        )

        raise HTTPException(
            status_code=400,
            detail={
                "message": str(error),
                "event_id": event_id,
            },
        )

    approval_service.finish_request(
        approval_id,
        status="EXECUTED",
        result=result,
        reason="Approved operation executed successfully.",
    )

    event_id = audit_logger.log_event(
        request=stored_request,
        decision=approved_decision,
        executed=True,
        approval_id=approval_id,
        approval_status="EXECUTED",
        reviewer=decision_request.reviewer,
    )

    return {
        "approval_id": approval_id,
        "status": "EXECUTED",
        "reviewer": decision_request.reviewer,
        "event_id": event_id,
        "result": result,
    }


@app.post("/approvals/recover-stale")
async def recover_stale_approvals(
    timeout_seconds: int = Query(default=300, ge=1, le=86400),
):
    recovered = approval_service.recover_stale_requests(
        timeout_seconds=timeout_seconds
    )

    recovery_events = []

    for item in recovered:
        original_request = AgentToolRequest.model_validate(
            item["request"]
        )

        decision = SecurityDecision(
            action=SecurityAction.REQUIRE_APPROVAL,
            reason=(
                f"Approval {item['approval_id']} was interrupted "
                "during processing. Marked FAILED for manual "
                "investigation. Automatic retry was not performed."
            ),
            request=original_request,
        )

        event_id = audit_logger.log_event(
            request=original_request,
            decision=decision,
            executed=False,
            approval_id=item["approval_id"],
            approval_status="FAILED",
            reviewer=item["reviewer"],
        )

        recovery_events.append({
            "approval_id": item["approval_id"],
            "event_id": event_id,
            "status": "FAILED",
            "reviewer": item["reviewer"],
            "automatic_retry": False,
        })

    return {
        "recovered_count": len(recovery_events),
        "recovered": recovery_events,
    }


@app.get("/security/events")
async def get_security_events(
    limit: int = Query(default=100, ge=1, le=500),
    approval_id: str | None = Query(
        default=None, min_length=1, max_length=100
    ),
):
    events = audit_logger.get_events(
        limit=limit,
        approval_id=approval_id,
    )

    return {
        "total": len(events),
        "events": events,
    }


@app.get("/security/verify")
async def verify_security_integrity():
    return audit_logger.verify_integrity()


@app.get("/security/anomalies")
async def get_security_anomalies():
    events = audit_logger.get_events(limit=500)
    return behavior_analyzer.analyze(events)



# ============================================================
# ATTACK SIMULATION LAB
# ============================================================

simulation_service = SimulationService()


@app.get("/simulations")
async def list_simulations():
    scenarios = simulation_service.list_scenarios()

    return {
        "total": len(scenarios),
        "scenarios": scenarios,
    }


@app.post("/simulations/{scenario_id}/run")
async def run_simulation(scenario_id: str):

    scenario = simulation_service.get_scenario(scenario_id)

    if scenario is None:
        raise HTTPException(
            status_code=404,
            detail="Simulation scenario not found.",
        )

    started_at = datetime.now(timezone.utc)

    requests = simulation_service.create_requests(
        scenario_id
    )

    results = []
    event_ids = []

    for index, request in enumerate(requests, start=1):

        try:
            # Reuse the actual security enforcement gateway.
            response = process_tool_request(request)

            decision = SecurityDecision.model_validate(
                response["decision"]
            )

            actual_action = decision.action.value

            expected_action = (
                scenario.expected_action.value
            )

            event_id = response.get("event_id")

            if event_id:
                event_ids.append(event_id)

            executed = bool(
                response.get("executed", False)
            )

            execution_matches = (
                executed ==
                (scenario.expected_action == SecurityAction.ALLOW)
            )

            approval_matches = (
                scenario.expected_action
                != SecurityAction.REQUIRE_APPROVAL
                or (
                    bool(response.get("approval_id"))
                    and response.get("approval_status") == "PENDING"
                )
            )

            passed = (
                actual_action == expected_action
                and execution_matches
                and approval_matches
                and bool(event_id)
            )

            results.append({
                "request_number": index,
                "agent_id": request.agent_id,
                "tool_name": request.tool_name,
                "operation": request.operation,
                "resource": request.resource,
                "expected_action": expected_action,
                "actual_action": actual_action,
                "reason": decision.reason,
                "executed": executed,
                "passed": passed,
                "event_id": event_id,
                "approval_id": response.get("approval_id"),
                "approval_status": response.get(
                    "approval_status"
                ),
                "result": response.get("result"),
                "error": None,
            })

        except HTTPException as error:

            detail = error.detail

            event_id = (
                detail.get("event_id")
                if isinstance(detail, dict)
                else None
            )

            if event_id:
                event_ids.append(event_id)

            results.append({
                "request_number": index,
                "agent_id": request.agent_id,
                "tool_name": request.tool_name,
                "operation": request.operation,
                "resource": request.resource,
                "expected_action": (
                    scenario.expected_action.value
                ),
                "actual_action": None,
                "reason": "Gateway reported an execution error.",
                "executed": False,
                "passed": False,
                "event_id": event_id,
                "approval_id": None,
                "approval_status": None,
                "result": None,
                "error": detail,
            })

    # Analyze actual audit evidence generated by the gateway.
    recent_events = audit_logger.get_events(limit=500)

    simulation_event_ids = set(event_ids)

    simulation_events = [
        event
        for event in recent_events
        if event["event_id"] in simulation_event_ids
    ]

    anomaly_report = behavior_analyzer.analyze(
        simulation_events
    )

    relevant_anomalies = anomaly_report["anomalies"]

    # Verify the complete audit hash chain.
    integrity_report = audit_logger.verify_integrity()

    passed_requests = sum(
        1 for result in results
        if result["passed"]
    )

    failed_requests = len(results) - passed_requests

    anomaly_detected = any(
        anomaly["anomaly_type"]
        == "REPEATED_BLOCKED_ATTEMPTS"
        for anomaly in relevant_anomalies
    )

    anomaly_requirement_met = (
        scenario_id != "SIM-006"
        or anomaly_detected
    )

    simulation_passed = (
        failed_requests == 0
        and len(results) == scenario.request_count
        and len(simulation_events) == len(results)
        and anomaly_requirement_met
        and integrity_report["valid"]
    )

    completed_at = datetime.now(timezone.utc)

    duration_ms = round(
        (completed_at - started_at).total_seconds()
        * 1000,
        2,
    )

    return {
        "scenario_id": scenario.scenario_id,
        "name": scenario.name,
        "category": scenario.category,
        "severity": scenario.severity,
        "simulation_only": True,
        "status": (
            "PASSED"
            if simulation_passed
            else "FAILED"
        ),
        "started_at": started_at.isoformat(),
        "completed_at": completed_at.isoformat(),
        "duration_ms": duration_ms,
        "total_requests": len(results),
        "passed_requests": passed_requests,
        "failed_requests": failed_requests,
        "blocked_requests": sum(
            1 for result in results
            if result["actual_action"] == "BLOCK"
        ),
        "approval_required_requests": sum(
            1 for result in results
            if result["actual_action"]
            == "REQUIRE_APPROVAL"
        ),
        "executed_requests": sum(
            1 for result in results
            if result["executed"]
        ),
        "event_ids": event_ids,
        "results": results,
        "anomaly_detected": anomaly_detected,
        "anomaly_requirement_met": (
            anomaly_requirement_met
        ),
        "anomalies": relevant_anomalies,
        "integrity": integrity_report,
    }


# ============================================================
# AGENT RISK INTELLIGENCE
# ============================================================

risk_engine = RiskEngine()


@app.get("/security/risks")
async def get_agent_risks(
    limit: int = Query(default=500, ge=1, le=500),
):
    events = audit_logger.get_events(limit=limit)

    report = risk_engine.assess(
        events=events,
        policy=policy_engine.policy,
        analyzer=behavior_analyzer,
    )

    report["record_limit"] = limit
    report["record_limit_reached"] = len(events) >= limit

    report["data_scope"] = (
        f"Latest {limit} available audit records within "
        "the historical observation window. Includes "
        "controlled simulation activity."
    )

    return report
