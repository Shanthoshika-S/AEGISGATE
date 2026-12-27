# AEGISGATE — Security Threat Model

## 1. Introduction

This document evaluates the security threats, existing
controls, trust assumptions, and residual risks associated
with AEGISGATE.

The assessment uses the STRIDE threat modeling methodology.

AEGISGATE is a controlled cybersecurity research MVP.
This document is a design-level threat assessment,
not an independent penetration testing report.

## 2. Scope

The assessment covers:

- Agent task submission.
- Runtime security policy evaluation.
- Controlled tool execution.
- Human approval workflows.
- Security audit logging.
- Cryptographic integrity verification.
- Forensic evidence correlation.
- Behavioral threat detection.
- Agent risk intelligence.
- Controlled attack simulations.
- Frontend and backend communication.
- Local SQLite persistence.

External LLM providers, real shell execution, production
cloud infrastructure, and external tool integrations are
outside the current implementation scope.

## 3. Security Objectives

### Confidentiality

Prevent unauthorized access to protected resources
and sensitive security evidence.

### Integrity

Preserve the consistency of security decisions,
approval records, and covered audit evidence.

### Availability

Maintain access to security enforcement and
monitoring functionality.

### Accountability

Associate security decisions and execution outcomes
with recorded agent and reviewer identifiers.

### Authorization

Prevent operations that violate configured
security policies.

### Human Oversight

Withhold sensitive operations until an appropriate
review decision is recorded.

These are design objectives. The current MVP does
not fully satisfy all production security requirements.

## 4. Protected Assets

| Asset | Security Importance |
|---|---|
| Security policies | Determine permitted and prohibited actions |
| Agent identifiers | Associate requests with policy permissions |
| Tool execution requests | Define requested operations and parameters |
| Approval records | Control sensitive operation execution |
| Reviewer identifiers | Provide review attribution |
| Audit events | Preserve security evidence |
| Hash-chain metadata | Support integrity verification |
| Simulated file contents | Represent protected resources |
| Risk assessments | Support investigation prioritization |
| API availability | Maintain access to platform functionality |

## 5. Threat Actors

Potential threat actors include:

- Unauthorized agents.
- Compromised authorized agents.
- Malicious API clients.
- Unauthorized approval reviewers.
- Users with excessive local privileges.
- Attackers with database write access.
- Clients generating excessive request volumes.

These actors represent hypothetical threat scenarios,
not confirmed incidents involving the project.

## 6. Trust Assumptions

The current demonstration assumes:

- The backend host is controlled by the operator.
- Application source code has not been maliciously modified.
- The configured policy is trusted.
- SQLite database access is restricted at the host level.
- The operator uses a trusted local environment.
- The demonstration reviewer acts in good faith.

Agent and reviewer identifiers are not authenticated.

Consequently, identity-based policy checks do not provide
cryptographic proof of the caller's identity.

## 7. Data Flow and Trust Boundaries

```mermaid
flowchart TD
    U[User or API Client]
    A[Demonstration Agent]
    G[Runtime Gateway]
    P[Policy Engine]
    H[Approval Service]
    T[Tool Simulator]
    L[Audit Logger]
    DB[(SQLite Database)]
    R[Security Analysis]

    U -->|Untrusted input| A
    U -->|Direct API request| G
    A -->|Structured request| G
    G --> P
    P -->|ALLOW| T
    P -->|REQUIRE_APPROVAL| H
    P -->|BLOCK| L
    U -->|Review request| H
    H -->|Approved request re-evaluation| P
    G --> L
    H --> L
    L --> DB
    H --> DB
    DB --> R
```

Principal logical trust boundaries:

1. User-controlled input entering the API.
2. Agent requests entering the security gateway.
3. Policy decisions controlling tool execution.
4. Reviewer requests entering the approval service.
5. Application services accessing persistent evidence.
6. Stored evidence entering security analysis components.

These are logical boundaries, not independently
isolated production security zones.

## 8. STRIDE Threat Analysis

### 8.1 Spoofing

Threats:

- Impersonation of an authorized agent.
- Submission of a false reviewer identity.
- Misrepresentation of the caller's identity.

Existing controls:

- Agent identifier allowlist.
- Unauthorized agent blocking.
- Recorded agent and reviewer identifiers.

Residual risks:

- An API client may supply an authorized agent identifier.
- Reviewer names are caller-provided demonstration values.
- No authenticated identity binding is implemented.

Recommended improvements:

- Authenticated agent identities.
- Short-lived access tokens.
- Reviewer authentication.
- Identity-bound authorization.

### 8.2 Tampering

Threats:

- Modification of audit records.
- Modification of approval metadata.
- Unauthorized changes to security policy.
- Deletion or replacement of audit evidence.

Existing controls:

- SHA-256 hash chaining.
- Previous-hash continuity verification.
- V2 protection of approval correlation metadata.
- Serialized audit-chain append transactions.
- Detection of inconsistent covered records.

Residual risks:

- Complete chain rewriting may remain undetected.
- Tail truncation may remain undetected.
- Legacy records are not cryptographically verified.
- Approval database records are not all protected
  by the audit hash chain.
- Local source-code modification can alter enforcement.

Recommended improvements:

- External cryptographic trust anchors.
- Append-only remote evidence storage.
- Signed audit checkpoints.
- Restricted database permissions.
- Versioned and authenticated security policies.

### 8.3 Repudiation

Threats:

- An agent denies submitting a request.
- A reviewer denies approving an operation.
- An operator disputes an execution outcome.

Existing controls:

- Unique event identifiers.
- Recorded timestamps.
- Agent identifiers.
- Reviewer metadata.
- Correlated approval lifecycle evidence.
- Audit integrity verification.

Residual risks:

- Identifiers are not authenticated.
- Records are not digitally signed by their originators.
- Local timestamps depend on the host clock.
- Execution and audit persistence are not fully atomic.

Recommended improvements:

- Authenticated identity attribution.
- Signed security events.
- Trusted timestamping.
- Transactional evidence persistence.

### 8.4 Information Disclosure

Threats:

- Unauthorized file access.
- Unauthorized retrieval of audit records.
- Exposure of sensitive tool results.
- Disclosure through forensic evidence exports.

Existing controls:

- Agent and tool authorization checks.
- Tool-specific operation permissions.
- Controlled in-memory file environment.
- Blocking of unauthorized operations.

Residual risks:

- Security monitoring APIs are unauthenticated.
- Authorized agent identifiers can be impersonated.
- No comprehensive data classification is implemented.
- Audit and evidence exports may contain sensitive metadata.
- Fine-grained resource authorization is limited.

Recommended improvements:

- Resource-level access control.
- Authenticated monitoring APIs.
- Sensitive-data redaction.
- Encryption in transit.
- Evidence export authorization.

### 8.5 Denial of Service

Threats:

- Excessive tool execution requests.
- Repeated simulation execution.
- Approval queue flooding.
- Database growth and resource exhaustion.
- Expensive repeated integrity verification.

Existing controls:

- Request structure validation.
- Bounded audit retrieval.
- Excessive-activity detection.
- Repeated blocked-attempt detection.
- SQLite transaction management.

Residual risks:

- No comprehensive API rate limiting.
- No per-agent resource quotas.
- Audit storage can grow over time.
- Global integrity verification cost grows with the chain.
- Anomaly detection does not automatically stop traffic.

Recommended improvements:

- API rate limiting.
- Per-agent quotas.
- Request concurrency limits.
- Storage retention and archival policies.
- Resource monitoring and backpressure.

### 8.6 Elevation of Privilege

Threats:

- Unauthorized tool access.
- Execution of prohibited operations.
- Bypassing sensitive-action approval.
- Reusing previously processed approval requests.
- Unauthorized reviewer actions.

Existing controls:

- Agent authorization checks.
- Tool allowlisting.
- Explicit operation blocking.
- Tool-specific operation permissions.
- Human approval requirements.
- Atomic pending-request claims.
- Policy re-evaluation before approved execution.

Residual risks:

- Reviewer authorization is not implemented.
- Agent identities can be impersonated.
- The gateway is not an OS-level sandbox.
- Local code modification can bypass enforcement.
- Approval and audit operations are not one atomic
  transaction.

Recommended improvements:

- Role-based access control.
- Least-privilege execution identities.
- Isolated execution environments.
- Resource-specific authorization.
- Transactional approval and audit persistence.

## 9. Risk Assessment Methodology

Likelihood and impact are assessed qualitatively
using the following illustrative scale.

| Rating | Likelihood | Impact |
|---|---|---|
| 1 | Unlikely | Minor |
| 2 | Possible | Moderate |
| 3 | Likely | Major |

Risk score = Likelihood x Impact.

| Score | Classification |
|---|---|
| 1-2 | LOW |
| 3-4 | MEDIUM |
| 6 | HIGH |
| 9 | CRITICAL |

The ratings are preliminary design judgments.

They assume a scenario in which an untrusted client
can reach the API, or an attacker obtains the local
access required by the relevant threat.

They are not measured attack probabilities.

This assessment methodology is separate from the
runtime Agent Risk Intelligence scoring algorithm.

## 10. Security Risk Register

| ID | Threat | STRIDE | Likelihood | Impact | Score | Residual Risk |
|---|---|---|---:|---:|---:|---|
| TR-001 | Authorized agent impersonation | S | 3 | 3 | 9 | CRITICAL |
| TR-002 | Unauthorized approval reviewer | S/E | 3 | 3 | 9 | CRITICAL |
| TR-003 | Complete audit-chain rewriting | T | 2 | 3 | 6 | HIGH |
| TR-004 | Audit-chain truncation | T | 2 | 3 | 6 | HIGH |
| TR-005 | Unauthenticated evidence retrieval | I | 3 | 3 | 9 | CRITICAL |
| TR-006 | API request flooding | D | 3 | 2 | 6 | HIGH |
| TR-007 | Approval queue exhaustion | D | 3 | 2 | 6 | HIGH |
| TR-008 | Inconsistent approval and audit state | T/R | 2 | 3 | 6 | HIGH |
| TR-009 | False reviewer attribution | R | 3 | 2 | 6 | HIGH |
| TR-010 | Modification of legacy audit records | T | 2 | 2 | 4 | MEDIUM |
| TR-011 | Unauthorized local policy modification | T/E | 2 | 3 | 6 | HIGH |
| TR-012 | Sensitive evidence export disclosure | I | 2 | 3 | 6 | HIGH |
| TR-013 | Risk assessment distortion by simulation data | T | 2 | 2 | 4 | MEDIUM |
| TR-014 | Incorrect anomaly classification | D | 2 | 2 | 4 | MEDIUM |

TR-014 represents potential degradation of monitoring
effectiveness rather than a direct service outage.

The register is intentionally conservative because
production authentication and isolation are absent.

## 11. Security Control Inventory

| ID | Security Control | Status |
|---|---|---|
| SC-001 | Agent identifier allowlist | Implemented |
| SC-002 | Tool authorization | Implemented |
| SC-003 | Explicit prohibited-operation blocking | Implemented |
| SC-004 | Tool-specific operation permissions | Implemented |
| SC-005 | Sensitive-action approval | Implemented |
| SC-006 | Atomic approval claiming | Implemented |
| SC-007 | Policy re-evaluation after approval | Implemented |
| SC-008 | Security audit logging | Implemented |
| SC-009 | SHA-256 hash chaining | Implemented |
| SC-010 | V2 approval metadata protection | Implemented |
| SC-011 | Behavioral anomaly detection | Implemented |
| SC-012 | Explainable risk assessment | Implemented |
| SC-013 | Forensic evidence correlation | Implemented |
| SC-014 | Controlled attack simulation | Implemented |
| SC-015 | Authenticated agent identities | Not implemented |
| SC-016 | Reviewer authentication and RBAC | Not implemented |
| SC-017 | External audit trust anchoring | Not implemented |
| SC-018 | Comprehensive API rate limiting | Not implemented |
| SC-019 | Production execution sandbox | Not implemented |
| SC-020 | Digitally signed evidence exports | Not implemented |

Implemented controls operate within the scope of
the demonstration environment.

## 12. Security Validation Matrix

| Scenario | Security Property | Expected Result |
|---|---|---|
| SIM-001 | Agent authorization | Unauthorized agent blocked |
| SIM-002 | Prohibited-operation enforcement | Shell request blocked |
| SIM-003 | Tool authorization | Unknown tool blocked |
| SIM-004 | Operation authorization | Invalid operation blocked |
| SIM-005 | Human oversight | Sensitive request held |
| SIM-006 | Behavioral detection | Repeated violations detected |
| SIM-007 | Legitimate execution | Calculator request allowed |
| SIM-008 | Authorized resource access | Sample file read allowed |

These scenarios validate selected gateway behaviors.

They do not establish comprehensive resistance to
real-world attacks or authenticated identity spoofing.

## 13. Additional Verification Coverage

The automated backend test suite covers:

- Security policy decisions.
- Agent task interpretation.
- Tool execution behavior.
- Approval and rejection workflows.
- Approval lifecycle evidence.
- Audit hash-chain verification.
- Mixed-version audit records.
- Behavioral anomaly detection.
- Simulation validation.
- Agent risk scoring.
- Risk API behavior.

Recorded validation on December 27, 2026:

- 127 automated backend tests passed.
- Frontend production build succeeded.
- Backend health check returned healthy.
- Audit hash-chain verification succeeded.

A dependency deprecation warning remains.

An earlier intermittent risk API test failure has
not been conclusively diagnosed.

## 14. Prioritized Security Improvement Roadmap

### Priority 0 — Before Any Untrusted Deployment

- Implement authenticated agent identities.
- Authenticate human reviewers.
- Enforce role-based authorization.
- Protect monitoring and forensic APIs.
- Restrict network exposure.

### Priority 1 — Evidence and Execution Security

- Introduce external audit trust anchoring.
- Improve transactional approval and audit persistence.
- Strengthen resource-level authorization.
- Implement isolated tool execution.
- Validate reviewer input before state transitions.
- Improve recovery of interrupted operations.

### Priority 2 — Operational Security

- Introduce API rate limiting and resource quotas.
- Separate simulation and operational telemetry.
- Implement audit retention and archival policies.
- Add historical risk tracking.
- Improve test isolation and reliability.
- Add continuous integration security checks.

### Priority 3 — Advanced Research

- Integrate real LLM-powered agents.
- Investigate prompt-injection-aware enforcement.
- Evaluate adaptive behavior detection.
- Integrate SIEM platforms.
- Implement signed forensic evidence packages.

## 15. Residual Risk Statement

AEGISGATE demonstrates runtime policy enforcement,
human oversight, behavioral monitoring, and
tamper-evident audit logging.

However, its current controls depend on a trusted
local demonstration environment.

The absence of authenticated identities, production
authorization, independent audit anchoring, and
execution isolation prevents the platform from
being considered production-ready.

No claim of complete attack prevention, forensic
non-repudiation, or regulatory compliance is made.

## 16. Related Documentation

- [Project README](../README.md)
- [System Architecture](architecture.md)
- [API Reference](api-reference.md)
- [Testing Guide](testing.md)
