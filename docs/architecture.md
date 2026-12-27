# AEGISGATE — System Architecture

## 1. Purpose

AEGISGATE demonstrates runtime security enforcement,
human oversight, behavioral threat detection, and digital
forensic investigation for tool-using AI agents.

The platform is a functional cybersecurity research MVP
designed for controlled local demonstrations.

## 2. Architectural Objectives

- Centralize security policy evaluation.
- Prevent prohibited tool operations.
- Introduce human oversight for sensitive actions.
- Preserve security decisions and execution outcomes.
- Detect suspicious behavioral patterns.
- Support evidence correlation and investigation.
- Provide explainable agent risk assessments.
- Separate presentation, enforcement, and analysis concerns.

## 3. Logical Architecture

```mermaid
flowchart TD
    UI[React Security Dashboard]
    API[FastAPI Application]
    AR[Deterministic Agent Runner]
    SIM[Simulation Service]
    GW[Runtime Execution Gateway]
    PE[Policy Engine]
    AP[Approval Service]
    TS[Tool Simulator]
    AL[Audit Logger]
    DB[(SQLite Persistence)]
    BA[Behavior Analyzer]
    RE[Risk Engine]
    IV[Integrity Verification]

    UI --> API
    API --> AR
    API --> SIM
    API --> GW
    AR --> GW
    SIM --> GW
    GW --> PE
    PE -->|ALLOW| TS
    PE -->|REQUIRE_APPROVAL| AP
    PE -->|BLOCK| DENY[Execution Prevented]
    AP -->|Approved| RECHECK[Policy Re-evaluation]
    RECHECK -->|Permitted| TS
    RECHECK -->|Blocked| DENY
    AP -->|Rejected| DENY
    GW --> AL
    AP --> AL
    AL --> DB
    AP --> DB
    DB --> BA
    DB --> RE
    DB --> IV
    BA --> RE
    BA --> API
    RE --> API
    IV --> API
    DB --> API
```

This diagram represents logical component relationships,
not independently deployed services.

## 4. Architectural Layers

### 4.1 Presentation Layer

Technology: React, TypeScript, Vite, Recharts, Lucide React.

Responsibilities:

- Display security metrics and audit activity.
- Submit supported agent tasks.
- Review approval requests.
- Run controlled simulation scenarios.
- Investigate correlated forensic evidence.
- Display explainable risk assessments.

The frontend is not a trusted enforcement boundary.
Security decisions must be enforced by the backend.

### 4.2 API Layer

Technology: FastAPI, Pydantic, Uvicorn.

Responsibilities:

- Accept and validate request structures.
- Route requests to backend services.
- Return structured security decisions.
- Expose approval, forensic, simulation, and risk APIs.
- Provide interactive OpenAPI documentation.

The MVP API is unauthenticated and intended for local use.

### 4.3 Runtime Enforcement Layer

The runtime gateway evaluates supported tool requests
before execution.

Policy evaluation order:

1. Validate agent authorization.
2. Validate tool authorization.
3. Check explicitly prohibited operations.
4. Check tool-specific operation permissions.
5. Determine whether human approval is required.
6. Permit execution if all applicable checks pass.

Possible decisions:

- ALLOW
- BLOCK
- REQUIRE_APPROVAL

### 4.4 Controlled Execution Layer

The tool simulator supports calculator operations and
in-memory file interactions.

No real shell execution, unrestricted filesystem access,
or external email delivery is implemented.

The simulator is a controlled demonstration environment,
not an operating-system security sandbox.

### 4.5 Evidence and Persistence Layer

SQLite stores security audit events and approval records.

The audit logger uses SHA-256 hash chaining to link
covered security events.

Approval records preserve request information,
review decisions, status, and execution results.

Simulated file contents are held in memory and do not
survive backend restarts.

### 4.6 Security Analysis Layer

The behavior analyzer identifies suspicious patterns
using predefined rules.

The risk engine combines historical request activity,
current authorization information, policy violations,
and recent anomalies into explainable risk scores.

Analysis results are advisory and do not automatically
modify enforcement policies.

## 5. Backend Component Responsibilities

| Component | Responsibility |
|---|---|
| main.py | API routing and security workflow orchestration |
| security.py | Request, policy, and decision models |
| agent_runner.py | Deterministic task-to-tool translation |
| policy_engine.py | Runtime security policy evaluation |
| simulator.py | Controlled tool execution |
| approval_service.py | Approval persistence and lifecycle management |
| audit_logger.py | Audit persistence and hash verification |
| behavior_analyzer.py | Rule-based anomaly detection |
| simulation_service.py | Controlled scenario definitions |
| risk_engine.py | Explainable agent risk assessment |

## 6. Runtime Request Lifecycle

```mermaid
sequenceDiagram
    participant U as User
    participant A as Agent Runner
    participant G as Security Gateway
    participant P as Policy Engine
    participant T as Tool Simulator
    participant L as Audit Logger

    U->>A: Submit supported task
    A->>G: Structured tool request
    G->>P: Evaluate request
    P-->>G: Security decision

    alt ALLOW
        G->>T: Execute permitted operation
        T-->>G: Execution result
        G->>L: Record outcome
    else BLOCK
        G->>L: Record blocked request
    else REQUIRE_APPROVAL
        Note over G: Persist pending approval
        G->>L: Record pending approval evidence
    end

    G-->>U: Decision and available result
```

Direct tool requests and controlled simulations use
the same runtime enforcement workflow.

Policy evaluation alone does not execute a tool.

## 7. Human Approval Architecture

Sensitive requests are persisted before human review.

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> PROCESSING: Approve
    PENDING --> REJECTED: Reject
    PROCESSING --> EXECUTED: Execution succeeds
    PROCESSING --> FAILED: Execution or policy failure
    PROCESSING --> FAILED: Stale processing recovery
```

Security properties:

- Pending requests are withheld from execution.
- Approval claims use an atomic state transition.
- Previously processed requests cannot normally be
  claimed again.
- Approved requests undergo policy re-evaluation.
- Explicit policy blocks cannot be overridden by approval.
- Reviewer information is recorded in correlated evidence.
- Stale processing requests are not automatically retried.

Limitations:

- Reviewer identity is not authenticated.
- Approval state and audit logging are not one
  atomic transaction.
- Recovery does not guarantee knowledge of the original
  execution outcome.
- Exactly-once execution is not guaranteed.

## 8. Audit Data Architecture

### 8.1 Security Event Fields

Core event information includes:

- event_id
- timestamp
- agent_id
- tool_name
- operation
- resource
- decision
- reason
- executed
- previous_hash
- event_hash

V2 records additionally support:

- approval_id
- approval_status
- reviewer
- hash_version

### 8.2 Hash Chain

```mermaid
flowchart LR
    G[GENESIS] --> E1[Event 1]
    E1 --> E2[Event 2]
    E2 --> E3[Event 3]
    E3 --> E4[Event 4]
```

Each covered event is hashed using a canonical
representation of its protected fields.

The previous event hash is included in the protected
payload, linking the event to the existing chain.

SQLite write transactions serialize audit-chain appends.

### 8.3 Hash Version Compatibility

| Record Type | Verification Behavior |
|---|---|
| Legacy | Reported separately; not cryptographically verified |
| V1 | Verified using the original protected fields |
| V2 | Verified using extended correlation metadata |

Existing historical hashes are preserved during migration.

### 8.4 Integrity Verification

The verifier checks:

- Supported hash versions.
- Required hash metadata.
- Previous-hash continuity.
- Recomputed event hashes.
- V2 correlation metadata validity.
- Valid ordering of legacy and versioned records.

Detected failures identify the affected event where possible.

The chain is tamper-evident under its verification assumptions.
It is not immutable or independently authenticated.

An attacker with sufficient database write access may
rewrite the entire chain or truncate its latest records.

## 9. Forensic Evidence Correlation

Approval identifiers connect the original sensitive
request with its subsequent review and execution outcomes.

```mermaid
flowchart LR
    P[Pending Event] --> ID[Shared Approval ID]
    E[Executed Event] --> ID
    ID --> F[Correlated Timeline]
    F --> J[JSON Evidence Export]
```

Rejected and failed outcomes can also be correlated.

The forensic interface supports event inspection,
timeline reconstruction, and JSON evidence export.

Evidence exports contain recorded metadata and available
integrity results but are not independently signed.

Integrity verification and evidence retrieval are not
guaranteed to represent one atomic database snapshot.

## 10. Behavioral Detection Architecture

Default observation window: 60 seconds.

| Detection Rule | Threshold | Severity |
|---|---:|---|
| Excessive activity | 10 events | HIGH |
| Repeated blocked attempts | 3 blocked events | HIGH |
| Unusual tool diversity | 4 distinct tools | MEDIUM |
| Repeated sensitive actions | 3 approval-required events | MEDIUM |

The analyzer groups recent security activity by agent
identity and evaluates configured detection thresholds.

Detection results contain supporting event identifiers.

The standalone behavior analyzer counts audit events,
which can include approval lifecycle records.

## 11. Agent Risk Architecture

Scoring version: 1.0.

Default historical observation window: 24 hours.

| Risk Factor | Maximum Contribution |
|---|---:|
| Blocked-request ratio | 25 |
| Unauthorized agent | 20 |
| Prohibited operation observed | 15 |
| Repeated blocked attempts | 20 |
| Excessive activity | 10 |
| Repeated sensitive actions | 5 |
| Unusual tool diversity | 5 |

The final score is capped at 100.

| Score | Classification |
|---|---|
| 0-29 | LOW |
| 30-59 | MODERATE |
| 60-79 | HIGH |
| 80-100 | CRITICAL |

The engine distinguishes correlated lifecycle events
from original requests when calculating request statistics.

Risk factors may overlap and are not statistically
calibrated probabilities.

The API evaluates at most 500 retrieved audit records.

Risk scores can change as anomalies expire, historical
records age, or current policy changes.

## 12. Controlled Simulation Architecture

The simulation service defines eight predefined scenarios.

Each scenario generates controlled requests that pass
through the actual runtime gateway.

Simulation validation considers:

- Expected versus actual policy decisions.
- Expected execution behavior.
- Required approval metadata.
- Supporting audit evidence.
- Required behavioral anomaly detection.
- Global audit integrity results.

Simulation activity shares the development audit dataset.

No external targets are attacked, and prohibited shell
operations are represented as simulated requests only.

## 13. Logical Trust Boundaries

| Boundary | Security Consideration |
|---|---|
| User to frontend | User-controlled input |
| Frontend to API | Unauthenticated requests in current MVP |
| Agent to gateway | Tool requests require policy evaluation |
| Gateway to simulator | Only permitted operations should execute |
| Reviewer to approval service | Reviewer authentication is absent |
| Application to SQLite | Database access must be restricted |
| Audit data to analysis | Evidence integrity affects analysis reliability |

These boundaries identify security design concerns.
They are not all enforced by independent isolation controls.

CORS configuration is not a substitute for authentication.

## 14. Deployment Architecture

Current environment:

- Windows 11 with WSL Ubuntu 24.04
- Python 3.12
- FastAPI development server on port 8000
- Vite development server on port 5173
- Local SQLite database

Recommended demonstration binding:

- Backend: 127.0.0.1:8000
- Frontend: 127.0.0.1:5173

The MVP should not be exposed to untrusted networks.

Production deployment would require authenticated
communication, access control, secure configuration,
monitoring, and stronger execution isolation.

## 15. Architectural Decisions and Trade-offs

| Decision | Rationale | Trade-off |
|---|---|---|
| Centralized gateway | Consistent policy enforcement | Central enforcement dependency |
| Deterministic agent | Repeatable demonstrations | Limited task understanding |
| Simulated tools | Controlled testing | No real-world tool integration |
| SQLite | Simple local persistence | Limited distributed scalability |
| SHA-256 hash chain | Detect covered record inconsistencies | No external trust anchor |
| Rule-based detection | Explainable behavior analysis | Fixed thresholds |
| Weighted risk scoring | Transparent risk factors | Not statistically calibrated |
| Human approval | Sensitive-action oversight | Requires trusted reviewers |

## 16. Future Architecture

Planned improvements include:

- Authenticated agent and reviewer identities.
- Role-based authorization.
- Versioned security policies.
- LLM and agent framework integration.
- Isolated tool execution.
- Transactional approval and audit persistence.
- External cryptographic audit anchoring.
- Signed evidence exports.
- Persistent simulation history.
- Historical risk assessment storage.
- SIEM integration.
- Containerized deployment and CI/CD.

## 17. Validation Snapshot

Recorded on December 27, 2026:

- 127 automated backend tests passed.
- TypeScript compilation succeeded.
- Vite production build succeeded.
- Backend health check returned healthy.
- 385 covered audit records passed hash verification.
- Seven legacy records remained outside verification.

These results describe a development validation snapshot,
not a production security certification.

## 18. Related Documentation

- [Project README](../README.md)
- [Security Threat Model](threat-model.md)
- [API Reference](api-reference.md)
- [Testing Guide](testing.md)
