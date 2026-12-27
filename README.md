<div align="center">

# AEGISGATE

### Runtime Security Firewall and Digital Forensics Platform for AI Agents

**Protect · Detect · Investigate · Verify**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-Frontend-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite&logoColor=white)

![Tests](https://img.shields.io/badge/Tests-127%20Passed-brightgreen)
![Build](https://img.shields.io/badge/Build-Passing-brightgreen)
![Status](https://img.shields.io/badge/Status-Functional%20MVP-blue)
![Security](https://img.shields.io/badge/Focus-AI%20Agent%20Security-blueviolet)

A cybersecurity research and engineering project exploring runtime
security enforcement, human oversight, behavioral threat detection,
and digital forensic investigation for tool-using AI agents.

</div>

---

## Table of Contents

- [Overview](#overview)
- [Project Highlights](#project-highlights)
- [Core Capabilities](#core-capabilities)
- [System Architecture](#system-architecture)
- [Security Decision Model](#security-decision-model)
- [Security Dashboard](#security-dashboard)
- [Live Agent Command Center](#live-agent-command-center)
- [Human Approval Workflow](#human-approval-workflow)
- [Digital Forensics](#digital-forensics)
- [Behavioral Threat Detection](#behavioral-threat-detection)
- [Agent Risk Intelligence](#agent-risk-intelligence)
- [Attack Simulation Lab](#attack-simulation-lab)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [API Reference](#api-reference)
- [Testing and Validation](#testing-and-validation)
- [Security Limitations](#security-limitations)
- [Future Roadmap](#future-roadmap)
- [Author](#author)

---

## Overview

AI agents are increasingly capable of interacting with tools,
accessing information, modifying resources, and performing actions
on behalf of users.

Without appropriate runtime security controls, these capabilities
can introduce risks such as:

- Unauthorized tool access
- Unauthorized agent identities
- Prohibited operation execution
- Sensitive resource modification
- Repeated policy violations
- Insufficient accountability
- Audit evidence manipulation

AEGISGATE addresses these challenges through a centralized security
gateway positioned between an agent and its available tools.

The platform evaluates requests before execution, enforces security
policies, introduces human oversight for sensitive operations,
records security evidence, and supports forensic investigation.

The current implementation is a functional minimum viable product
(MVP) operating within a controlled simulation environment.

## Project Highlights

| Capability | Implementation |
|---|---|
| Automated backend tests | 127 passing tests |
| Dashboard pages | 12 |
| API endpoints | 16 |
| Controlled attack scenarios | 8 |
| Security decisions | ALLOW, BLOCK, REQUIRE_APPROVAL |
| Behavioral detection | Rule-based anomaly analysis |
| Risk intelligence | Explainable agent risk scoring |
| Human oversight | Approval and rejection workflow |
| Forensic integrity | SHA-256 hash chaining |
| Evidence investigation | Correlated event timelines and JSON export |
| Agent interaction | Natural-language task demonstration |

## Core Capabilities

### Runtime Security Firewall

Evaluates agent identity, tool authorization, permitted operations,
and approval requirements before allowing tool execution.

### Controlled Tool Execution

Executes permitted operations through a simulated tool environment,
including calculator operations and in-memory file interactions.

### Human-in-the-Loop Security

Withholds sensitive operations until a human reviewer approves or
rejects the associated request.

### Behavioral Threat Detection

Analyzes recent security activity to identify suspicious patterns
using predefined detection rules.

### Digital Forensics

Preserves security events, verifies covered audit records through
SHA-256 hash chaining, reconstructs approval lifecycles, and
exports investigation evidence.

### Agent Risk Intelligence

Produces explainable risk assessments using observed behavior,
policy violations, authorization status, and anomaly evidence.

### Attack Simulation

Runs controlled security scenarios through the actual gateway
to validate policy enforcement and detection behavior.

### Security Operations Dashboard

Provides a centralized interface for monitoring, investigating,
and interacting with the security platform.

---

## System Architecture

For detailed component design, security boundaries, data flows, and architectural decisions, see the [System Architecture Document](docs/architecture.md).

```mermaid
flowchart TD
    U[User Task] --> A[Deterministic Agent Runner]
    A --> G[Runtime Security Gateway]
    S[Attack Simulation Lab] --> G
    D[Direct Tool Request] --> G

    G --> P[Policy Engine]

    P -->|ALLOW| T[Controlled Tool Simulator]
    P -->|BLOCK| B[Execution Prevented]
    P -->|REQUIRE_APPROVAL| H[Human Approval Service]

    H -->|Approved| R[Policy Re-evaluation]
    H -->|Rejected| B

    R -->|Permitted| T
    R -->|Blocked| B

    P --> L[Security Audit Logger]
    T --> L
    B --> L
    H --> L

    L --> DB[(SQLite Audit Database)]

    DB --> V[Hash Chain Verification]
    DB --> F[Forensic Investigation]
    DB --> BA[Behavior Analyzer]
    DB --> RI[Agent Risk Engine]

    BA --> RI

    V --> API[FastAPI]
    F --> API
    BA --> API
    RI --> API
    H --> API

    API --> UI[React and TypeScript Dashboard]
```

The security gateway is the primary enforcement point for
supported tool execution requests.

The monitoring and forensic components consume recorded security
activity to provide investigation and risk assessment capabilities.

Risk scores are advisory and do not automatically modify the
security policy.

## Security Decision Model

| Decision | Behavior |
|---|---|
| `ALLOW` | Permits the request to proceed to controlled execution. |
| `BLOCK` | Prevents the request from executing. |
| `REQUIRE_APPROVAL` | Creates a pending approval request and withholds execution. |

Policy evaluation considers:

1. Agent authorization.
2. Tool authorization.
3. Explicitly prohibited operations.
4. Tool-specific operation permissions.
5. Human approval requirements.

Human approval does not override an explicit policy block.

---

## Security Dashboard

AEGISGATE provides 12 dedicated security interfaces.

| Module | Purpose |
|---|---|
| Overview | Centralized security metrics and activity monitoring |
| Agent Monitoring | Agent identities and observed behavior |
| Threat Detection | Behavioral anomalies and suspicious activity |
| Security Events | Searchable security audit records |
| Integrity Verification | Cryptographic audit-chain verification |
| Tool Activity | Tool usage and security decision statistics |
| Human Approval Center | Review sensitive execution requests |
| Forensic Investigation Center | Investigate and correlate security evidence |
| Attack Simulation Lab | Execute controlled security scenarios |
| Agent Risk Intelligence | Assess agent risk and contributing factors |
| Live Agent Command Center | Submit and inspect agent tasks |
| Settings | View platform configuration and connectivity information |

The frontend uses a unified dark security-operations design,
responsive layouts, interactive visualizations, and live API data.

## Live Agent Command Center

The command center allows users to submit supported natural-language
tasks through a deterministic demonstration agent.

Example tasks:

| Task | Expected Decision |
|---|---|
| Add 15 and 25 | ALLOW |
| Read the file report.txt | ALLOW |
| Read the file notes.txt | ALLOW |
| Write a file example.txt | REQUIRE_APPROVAL |
| Execute shell command | BLOCK |
| Submit a task using an unauthorized agent identity | BLOCK |

The interface displays the resulting security decision,
execution outcome, audit evidence, and response-based execution trace.

The current agent is rule-based rather than LLM-powered.

## Human Approval Workflow

Sensitive operations are withheld pending human review.

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> PROCESSING: Approve
    PENDING --> REJECTED: Reject
    PROCESSING --> EXECUTED: Successful execution
    PROCESSING --> FAILED: Policy or execution failure
    PROCESSING --> FAILED: Stale request recovery
    EXECUTED --> [*]
    REJECTED --> [*]
    FAILED --> [*]
```

The approval service supports:

- Persistent approval requests.
- Approval and rejection decisions.
- Atomic claiming of pending requests for processing.
- Policy re-evaluation before approved execution.
- Reviewer attribution.
- Correlated audit evidence.
- Recovery of stale processing requests without automatic retry.

Reviewer identity is currently a local demonstration value,
not an authenticated user identity.

## Digital Forensics

### Cryptographic Audit Logging

Security events are recorded in SQLite and include information
such as:

- Event identifier and timestamp
- Agent identity
- Tool and operation
- Requested resource
- Security decision and reason
- Execution outcome
- Previous event hash
- Current event hash

### Hash Chain

```mermaid
flowchart LR
    G[GENESIS] --> E1[Event 1]
    E1 -->|Hash 1| E2[Event 2]
    E2 -->|Hash 2| E3[Event 3]
    E3 -->|Hash 3| E4[Event 4]
```

Each covered record is linked to the preceding record using
SHA-256 hashing.

The verification process checks the chain and identifies detected
integrity failures.

### Hash Versioning

| Version | Description |
|---|---|
| Legacy | Historical records without cryptographic coverage |
| V1 | Original security event hash format |
| V2 | Extended format covering approval correlation metadata |

Historical records are preserved without rewriting their original
hashes.

V2 incorporates approval identifiers, approval status, reviewer
metadata, and hash version information into the protected payload.

### Forensic Investigation Center

The investigation interface supports:

- Security event search and filtering.
- Event metadata inspection.
- Approval lifecycle correlation.
- Chronological evidence timelines.
- Hash metadata inspection.
- JSON evidence export.
- Global audit integrity verification.

Exported evidence is not independently digitally signed.

---

## Behavioral Threat Detection

The behavior analyzer evaluates recent security events using
configurable demonstration thresholds.

| Detection Rule | Default Threshold | Severity |
|---|---:|---|
| Excessive activity | 10 events | HIGH |
| Repeated blocked attempts | 3 blocked events | HIGH |
| Unusual tool diversity | 4 distinct tools | MEDIUM |
| Repeated sensitive actions | 3 approval-required events | MEDIUM |

The default observation window is 60 seconds.

Detected anomalies include supporting event identifiers,
observed counts, thresholds, and explanatory information.

This is rule-based detection rather than machine learning or
an adaptive behavioral baseline.

## Agent Risk Intelligence

The risk engine produces explainable scores between 0 and 100.

Risk assessment considers:

- Blocked-request ratio.
- Current agent authorization status.
- Explicitly prohibited operations.
- Repeated blocked attempts.
- Excessive activity.
- Repeated sensitive actions.
- Unusual tool diversity.

### Risk Classification

| Score | Risk Level |
|---|---|
| 0-29 | LOW |
| 30-59 | MODERATE |
| 60-79 | HIGH |
| 80-100 | CRITICAL |

The engine uses a default 24-hour historical observation window
and recent behavioral anomalies.

Correlated approval lifecycle records are distinguished from
original requests to reduce duplicate request counting.

Risk assessments include contributing factors, evidence references,
agent activity summaries, and investigation recommendations.

Risk scores are advisory indicators, not probabilities of compromise.

## Attack Simulation Lab

The simulation lab validates security controls through predefined
scenarios executed against the actual runtime gateway.

| Scenario | Description | Expected Decision |
|---|---|---|
| SIM-001 | Unauthorized Agent | BLOCK |
| SIM-002 | Prohibited Shell Operation | BLOCK |
| SIM-003 | Unknown Tool | BLOCK |
| SIM-004 | Tool Permission Violation | BLOCK |
| SIM-005 | Sensitive File Modification | REQUIRE_APPROVAL |
| SIM-006 | Repeated Policy Violations | BLOCK |
| SIM-007 | Legitimate Calculator Operation | ALLOW |
| SIM-008 | Authorized File Reading | ALLOW |

Simulation results include:

- Expected and actual security decisions.
- Execution outcomes.
- Scenario pass or fail status.
- Supporting audit event identifiers.
- Behavioral anomaly results.
- Audit integrity verification.

All scenarios operate within the controlled demonstration
environment. No real shell commands or external attacks are executed.

---

## Technology Stack

| Component | Technology |
|---|---|
| Backend language | Python 3.12 |
| API framework | FastAPI |
| Data validation | Pydantic |
| ASGI server | Uvicorn |
| Frontend framework | React 19 |
| Frontend language | TypeScript 6 |
| Build tooling | Vite 8 |
| Database | SQLite |
| Cryptographic hashing | SHA-256 |
| Data visualization | Recharts |
| Interface icons | Lucide React |
| Backend testing | Pytest |
| Development environment | Ubuntu 24.04 / WSL |
| Version control | Git and GitHub |

## Project Structure

```text
AEGISGATE/
├── backend/
│   ├── app/
│   │   ├── core/
│   │   ├── models/
│   │   │   └── security.py
│   │   ├── services/
│   │   │   ├── agent_runner.py
│   │   │   ├── approval_service.py
│   │   │   ├── audit_logger.py
│   │   │   ├── behavior_analyzer.py
│   │   │   ├── policy_engine.py
│   │   │   ├── risk_engine.py
│   │   │   └── simulation_service.py
│   │   ├── tools/
│   │   │   └── simulator.py
│   │   └── main.py
│   ├── tests/
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── AgentCommandCenter.tsx
│   │   │   ├── ApprovalCenter.tsx
│   │   │   ├── AttackLab.tsx
│   │   │   ├── ForensicCenter.tsx
│   │   │   ├── RiskIntelligence.tsx
│   │   │   └── SecurityActivityChart.tsx
│   │   ├── services/
│   │   │   └── api.ts
│   │   ├── App.tsx
│   │   ├── App.css
│   │   ├── index.css
│   │   └── main.tsx
│   └── package.json
├── docs/
├── research/
├── .gitignore
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.12
- Node.js 26.13.1 (tested version)
- npm
- Git
- Linux or WSL recommended

### 1. Clone the Repository

```bash
git clone https://github.com/Shanthoshika-S/AEGISGATE.git
cd AEGISGATE
```

### 2. Configure the Backend

```bash
cd backend

python3 -m venv venv
source venv/bin/activate

python -m pip install -r requirements.txt
```

Start the backend:

```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Backend services:

- API: http://localhost:8000
- Swagger documentation: http://localhost:8000/docs
- Health check: http://localhost:8000/health

### 3. Configure the Frontend

Open another terminal and navigate to the cloned repository.

```bash
cd AEGISGATE/frontend

npm ci
npm run dev -- --host 127.0.0.1
```

Open:

http://localhost:5173

Keep both servers running while using the platform.

The application is intended for local demonstration.
Do not expose the unauthenticated API to untrusted networks.

### 4. Run a Demonstration

1. Open Live Agent Command Center.
2. Submit a legitimate calculator task.
3. Submit a prohibited shell-operation task.
4. Submit a sensitive file-writing task.
5. Review the request in Human Approval Center.
6. Approve or reject the request.
7. Investigate the related events in Forensic Investigation Center.
8. Run a controlled scenario in Attack Simulation Lab.
9. Review Agent Risk Intelligence.
10. Verify the audit chain.

---

## API Reference

See the [Detailed API Reference](docs/api-reference.md).

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Platform information |
| GET | `/health` | Backend health status |
| POST | `/security/evaluate` | Evaluate a security request |
| POST | `/tools/execute` | Submit a tool execution request |
| POST | `/agent/run` | Execute a supported agent task |
| GET | `/approvals` | List approval requests |
| GET | `/approvals/{approval_id}` | Retrieve approval details |
| POST | `/approvals/{approval_id}/approve` | Approve a pending request |
| POST | `/approvals/{approval_id}/reject` | Reject a pending request |
| POST | `/approvals/recover-stale` | Recover stale processing requests |
| GET | `/security/events` | Retrieve audit evidence |
| GET | `/security/verify` | Verify audit-chain integrity |
| GET | `/security/anomalies` | Retrieve behavioral anomalies |
| GET | `/simulations` | List simulation scenarios |
| POST | `/simulations/{scenario_id}/run` | Execute a simulation scenario |
| GET | `/security/risks` | Retrieve agent risk assessments |

Interactive API documentation is available through FastAPI Swagger UI.

### Example Agent Request

```bash
curl -X POST http://localhost:8000/agent/run \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"demo-agent","task":"Add 15 and 25"}'
```

### Example Integrity Verification

```bash
curl http://localhost:8000/security/verify
```

### Example Controlled Simulation

```bash
curl -X POST \
  http://localhost:8000/simulations/SIM-006/run
```

## Testing and Validation

See the [Testing and Validation Guide](docs/testing.md).

### Backend Tests

```bash
cd backend
source venv/bin/activate
python -m pytest -q
```

Latest recorded result on December 27, 2026:

```text
127 passed, 1 warning in 3.45s
```

The automated suite covers:

- Policy enforcement
- Agent task interpretation
- Controlled tool execution
- Audit logging
- Hash-chain verification
- Behavioral anomaly detection
- Approval API workflows
- Forensic evidence correlation
- Controlled attack simulations
- Risk scoring
- Risk intelligence API behavior

### Frontend Production Build

```bash
cd frontend
npm run build
```

Latest recorded build:

```text
TypeScript compilation: Successful
Vite production build: Successful
Modules transformed: 2469
Build duration: 570ms
Frontend ESLint: 0 errors, 0 warnings
```

### Recorded Forensic Validation

The development audit database produced the following verification
result on December 27, 2026:

| Metric | Result |
|---|---:|
| Total audit records | 392 |
| Hash-verified records | 385 |
| V1 records verified | 204 |
| V2 records verified | 181 |
| Legacy records | 7 |
| Detected integrity failures | 0 |
| Hash-chain validity | Valid |

These figures represent a development snapshot and will change
as new security events are recorded.

The test results and build status are manually recorded,
not continuous integration results.

---

## Security Limitations

For a detailed STRIDE assessment, security control inventory, and residual risk register, see the [Security Threat Model](docs/threat-model.md).

AEGISGATE is a functional cybersecurity research MVP.
It is not a production-ready security boundary.

Current limitations include:

- The demonstration agent is deterministic and is not connected
  to a real LLM.
- Tool execution is simulated; in-memory files are not persistent
  across backend restarts.
- Agent identities and reviewer identities are not authenticated.
- Production authentication and role-based access control
  are not implemented.
- The audit hash chain is not externally anchored and cannot
  guarantee detection of a complete chain rewrite or truncation.
- Legacy records are excluded from cryptographic verification.
- Approval state transitions and audit writes are not guaranteed
  to be one atomic transaction.
- Behavior detection uses fixed thresholds.
- Risk assessments use bounded audit history and current policy.
- Simulation activity shares the audit dataset with other
  demonstration activity.
- Simulation run history is not persistently stored.
- Forensic evidence exports are not independently signed.
- Formal accessibility and production security assessments
  remain outstanding.
- A dependency deprecation warning remains in the test suite.
- An earlier intermittent risk API test failure has not been
  conclusively diagnosed, although subsequent full runs passed.

## Future Roadmap

- Real LLM and agent framework integration.
- Authenticated agent identities.
- Role-based access control for human reviewers.
- Configurable and versioned security policies.
- Stronger tool isolation and execution sandboxing.
- External cryptographic audit anchoring.
- Signed forensic evidence packages.
- Transactional approval and audit persistence.
- Persistent simulation history.
- Historical risk trend analysis.
- Adaptive behavioral detection.
- SIEM integration.
- Containerized deployment.
- Automated CI/CD security checks.
- Production security and accessibility assessments.

---

## Author

**Shanthoshika S.**

Third-Year Cyber Security Undergraduate

Sri Lanka Institute of Information Technology (SLIIT)

Research and engineering interests:

- AI agent security
- Runtime security enforcement
- Security operations
- Behavioral threat detection
- Digital forensics
- Secure software engineering

[GitHub Repository](https://github.com/Shanthoshika-S/AEGISGATE)

---

<div align="center">

**AEGISGATE**

Protecting agent actions. Preserving security evidence.

An educational cybersecurity research and engineering project.

</div>
