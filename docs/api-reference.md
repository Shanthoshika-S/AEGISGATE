# AEGISGATE — API Reference

## 1. Overview

AEGISGATE exposes its runtime security, approval,
forensic, simulation, and risk intelligence
capabilities through a FastAPI REST API.

The API uses JSON request and response bodies.

## 2. Local Service Information

Base URL:

http://localhost:8000

Interactive Swagger documentation:

http://localhost:8000/docs

Alternative API documentation:

http://localhost:8000/redoc

OpenAPI schema:

http://localhost:8000/openapi.json

The current API is unauthenticated and intended
for trusted local demonstrations only.

## 3. Endpoint Inventory

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Platform information |
| GET | `/health` | Service health |
| POST | `/security/evaluate` | Evaluate a security request |
| POST | `/tools/execute` | Submit a tool execution request |
| POST | `/agent/run` | Submit an agent task |
| GET | `/approvals` | List approval requests |
| GET | `/approvals/{approval_id}` | Retrieve approval details |
| POST | `/approvals/{approval_id}/approve` | Approve a pending request |
| POST | `/approvals/{approval_id}/reject` | Reject a pending request |
| POST | `/approvals/recover-stale` | Recover stale processing requests |
| GET | `/security/events` | Retrieve audit events |
| GET | `/security/verify` | Verify audit integrity |
| GET | `/security/anomalies` | Retrieve behavioral anomalies |
| GET | `/simulations` | List simulation scenarios |
| POST | `/simulations/{scenario_id}/run` | Execute a controlled scenario |
| GET | `/security/risks` | Retrieve agent risk assessments |

## 4. System Endpoints

### GET /health

Checks whether the backend service is responding.

```bash
curl -s http://localhost:8000/health
```

Expected status field:

```json
{
  "status": "healthy"
}
```

This is an abbreviated response example.

A healthy response indicates service availability,
not comprehensive security or database integrity.

## 5. Runtime Security Endpoints

### POST /security/evaluate

Evaluates a structured request against the
configured security policy.

```bash
curl -s -X POST http://localhost:8000/security/evaluate \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "demo-agent",
    "tool_name": "calculator",
    "operation": "add"
  }'
```

Expected security decision: ALLOW.

Policy evaluation alone does not execute a tool.

### POST /tools/execute

Submits a structured request to the runtime gateway.

```bash
curl -s -X POST http://localhost:8000/tools/execute \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "demo-agent",
    "tool_name": "calculator",
    "operation": "add",
    "parameters": {
      "a": 25,
      "b": 17
    }
  }'
```

Expected behavior:

- Security decision: ALLOW.
- Execution succeeds.
- Calculator result: 42.
- An audit event is recorded.

### POST /agent/run

Converts a supported natural-language task into
a structured tool request.

```bash
curl -s -X POST http://localhost:8000/agent/run \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "demo-agent",
    "task": "Add 15 and 25"
  }'
```

Expected calculator result: 40.

The demonstration agent is deterministic and
supports a limited set of task patterns.

### Security Decisions

| Decision | Execution Behavior |
|---|---|
| ALLOW | Permitted operation may execute |
| BLOCK | Operation is prevented |
| REQUIRE_APPROVAL | Execution is withheld pending review |

A blocked policy decision may be returned within
a successful HTTP response.

Clients must inspect the security decision and
execution outcome rather than relying only on
the HTTP status code.

## 6. Human Approval Endpoints

### Create a Pending Request

```bash
curl -s -X POST http://localhost:8000/agent/run \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "demo-agent",
    "task": "Write a file api-demo.txt"
  }'
```

Expected behavior:

- REQUIRE_APPROVAL decision.
- Execution withheld.
- Approval identifier returned.
- Pending approval evidence recorded.

### GET /approvals

```bash
curl -s http://localhost:8000/approvals
```

Retrieve pending requests:

```bash
curl -s "http://localhost:8000/approvals?status=PENDING"
```

### GET /approvals/{approval_id}

Replace APPROVAL_ID with an actual identifier.

```bash
curl -s http://localhost:8000/approvals/APPROVAL_ID
```

### POST /approvals/{approval_id}/approve

```bash
curl -s -X POST \
  http://localhost:8000/approvals/APPROVAL_ID/approve \
  -H "Content-Type: application/json" \
  -d '{
    "reviewer": "local-admin",
    "reason": "Controlled demonstration approval"
  }'
```

Approved requests are re-evaluated against the
current security policy before execution.

### POST /approvals/{approval_id}/reject

Use a separate pending approval request.

```bash
curl -s -X POST \
  http://localhost:8000/approvals/APPROVAL_ID/reject \
  -H "Content-Type: application/json" \
  -d '{
    "reviewer": "local-admin",
    "reason": "Controlled demonstration rejection"
  }'
```

Rejected requests must not execute.

### POST /approvals/recover-stale

Recovers stale PROCESSING requests by marking
them as failed without automatically retrying
the original operation.

This is a state-changing administrative action.

It should only be invoked when the operator has
reviewed potentially interrupted requests.

Recovery does not prove that the original tool
operation never executed.

### Approval States

| Status | Meaning |
|---|---|
| PENDING | Awaiting human review |
| PROCESSING | Claimed for approved execution |
| EXECUTED | Execution reported successful |
| REJECTED | Human reviewer rejected request |
| FAILED | Policy, execution, or recovery failure |

Reviewer identifiers are not authenticated.

## 7. Forensic and Monitoring Endpoints

### GET /security/events

Retrieve recent audit evidence.

```bash
curl -s "http://localhost:8000/security/events?limit=10"
```

Retrieve events correlated with an approval:

```bash
curl -s \
  "http://localhost:8000/security/events?approval_id=APPROVAL_ID&limit=100"
```

The event retrieval limit is bounded to 1-500.

### GET /security/verify

```bash
curl -s http://localhost:8000/security/verify
```

The integrity report includes:

- valid
- checked_events
- legacy_events
- legacy_events_verified
- version_1_events
- version_2_events
- failed_event_id
- reason

A valid result means the covered records passed
the implemented hash-chain verification checks.

It does not establish authenticated authorship
or protection against complete chain rewriting.

### GET /security/anomalies

```bash
curl -s http://localhost:8000/security/anomalies
```

Returns rule-based behavioral detection results.

The default observation window is 60 seconds.

Results may change as events leave the observation
window.

## 8. Attack Simulation Endpoints

### GET /simulations

```bash
curl -s http://localhost:8000/simulations
```

Returns the eight predefined controlled scenarios.

### POST /simulations/{scenario_id}/run

```bash
curl -s -X POST \
  http://localhost:8000/simulations/SIM-006/run
```

SIM-006 generates five controlled prohibited
operation requests.

Expected behavior:

- Five blocked requests.
- Zero prohibited operations executed.
- Repeated-blocked-attempts anomaly detected.
- Supporting audit evidence recorded.
- Integrity verification performed.

Simulation execution changes the audit dataset.

Sensitive-action scenarios may also create
pending approval requests.

No external attacks or real shell execution
are performed.

## 9. Risk Intelligence Endpoint

### GET /security/risks

```bash
curl -s "http://localhost:8000/security/risks?limit=500"
```

The report includes:

- Agent risk profiles.
- Risk scores and classifications.
- Contributing risk factors.
- Request statistics.
- Supporting evidence identifiers.
- Active anomalies.
- Investigation recommendations.
- Observation-window information.

The default historical observation window is
24 hours.

The endpoint evaluates a maximum of 500
retrieved audit records.

Risk scores are advisory and are not
probabilities of compromise.

## 10. HTTP Status Handling

| Status | General Meaning |
|---|---|
| 200 | Request handled successfully |
| 400 | Invalid task or tool execution failure |
| 403 | Approved execution prohibited by current policy |
| 404 | Requested approval or scenario not found |
| 409 | Conflicting approval state |
| 422 | Request validation failure |

Exact response structures depend on the endpoint
and failure condition.

Consult the running API's OpenAPI documentation
for request schemas and supported parameters.

## 11. Security Considerations

- Keep the current API restricted to trusted local use.
- Agent identifiers are not authenticated identities.
- Reviewer identifiers are not authenticated identities.
- CORS does not replace authentication.
- State-changing requests can create persistent evidence.
- Simulation activity shares the development audit dataset.
- Evidence retrieval may expose sensitive metadata.
- The API does not provide production-grade authorization
  or comprehensive rate limiting.

## 12. Related Documentation

- [Project README](../README.md)
- [System Architecture](architecture.md)
- [Security Threat Model](threat-model.md)
- [Testing Guide](testing.md)
