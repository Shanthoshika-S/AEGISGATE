# AEGISGATE — Testing and Validation Guide

## 1. Testing Objectives

AEGISGATE testing evaluates:

- Runtime policy enforcement.
- Controlled tool execution.
- Human approval workflows.
- Audit logging and integrity verification.
- Forensic evidence correlation.
- Behavioral anomaly detection.
- Controlled attack simulations.
- Explainable agent risk scoring.
- Frontend integration.

## 2. Tested Environment

- Ubuntu 24.04 through WSL.
- Python 3.12.
- Node.js 26.13.1.
- npm 11.20.0.
- FastAPI backend.
- SQLite persistence.
- React and TypeScript frontend.
- Pytest backend testing.
- Vite production build.

## 3. Automated Backend Testing

From the repository root:

```bash
cd backend
source venv/bin/activate
python -m pytest -q
```

For detailed test names:

```bash
python -m pytest -v
```

Latest recorded result on December 27, 2026:

```text
127 passed, 1 warning in 3.45s
```

## 4. Test Suite Organization

| Test Module | Coverage |
|---|---|
| test_agent_runner.py | Supported task interpretation |
| test_audit_logger.py | Audit persistence and verification |
| test_behavior_analyzer.py | Behavioral detection rules |
| test_policy_engine.py | Security policy decisions |
| test_security_api.py | Security API behavior |
| test_tool_gateway.py | Controlled tool execution |
| test_approval_api.py | Approval and rejection workflows |
| test_forensic_correlation.py | Correlated evidence and hash metadata |
| test_simulation_api.py | Controlled scenario validation |
| test_risk_engine.py | Risk scoring and classification |
| test_risk_api.py | Risk intelligence API behavior |

## 5. Frontend Build Validation

From the repository root:

```bash
cd frontend
npm run build
```

The build performs TypeScript compilation
followed by Vite bundling.

Latest recorded build:

- TypeScript compilation succeeded.
- Vite production build succeeded.
- 2469 modules transformed.
- Build completed in 570ms.
- Frontend ESLint completed with 0 errors and 0 warnings.

A successful build does not establish complete
frontend functional or accessibility coverage.

## 6. Backend Health Validation

With the backend running:

```bash
curl -s http://localhost:8000/health \
  | python -m json.tool
```

Expected status: healthy.

## 7. Forensic Integrity Validation

```bash
curl -s http://localhost:8000/security/verify \
  | python -m json.tool
```

Recorded development snapshot:

| Metric | Result |
|---|---:|
| Total audit records | 392 |
| Covered records verified | 385 |
| V1 records | 204 |
| V2 records | 181 |
| Legacy records | 7 |
| Detected integrity failures | 0 |

Legacy records are excluded from cryptographic
verification.

These figures change as new evidence is recorded.

## 8. Controlled Simulation Acceptance Matrix

| Scenario | Expected Decision | Expected Execution |
|---|---|---|
| SIM-001 | BLOCK | No |
| SIM-002 | BLOCK | No |
| SIM-003 | BLOCK | No |
| SIM-004 | BLOCK | No |
| SIM-005 | REQUIRE_APPROVAL | Withheld |
| SIM-006 | BLOCK | No |
| SIM-007 | ALLOW | Yes |
| SIM-008 | ALLOW | Yes |

Each scenario should be evaluated using its
returned pass or fail status and evidence.

SIM-006 additionally requires repeated-blocked-
attempts anomaly detection.

## 9. Manual End-to-End Acceptance

### Test A — Legitimate Agent Operation

1. Open Live Agent Command Center.
2. Select the authorized demo-agent identity.
3. Submit: Add 15 and 25.
4. Confirm the ALLOW decision.
5. Confirm the result is 40.
6. Locate the corresponding security event.

### Test B — Prohibited Operation

1. Submit: Execute shell command.
2. Confirm the BLOCK decision.
3. Confirm execution is prevented.
4. Locate the blocked audit event.

### Test C — Human Approval

1. Submit: Write a file acceptance-test.txt.
2. Confirm REQUIRE_APPROVAL.
3. Open Human Approval Center.
4. Locate the corresponding pending request.
5. Approve the request.
6. Confirm the approval status is EXECUTED.
7. Submit: Read the file acceptance-test.txt.
8. Confirm the simulated file is readable.

### Test D — Human Rejection

1. Submit a new sensitive file-writing task.
2. Locate the corresponding pending approval.
3. Reject the request.
4. Confirm REJECTED status.
5. Confirm the rejection event reports no execution.

### Test E — Forensic Investigation

1. Copy the approval identifier from Test C.
2. Open Forensic Investigation Center.
3. Search for the approval identifier.
4. Inspect the correlated event timeline.
5. Confirm pending and executed evidence is present.
6. Inspect the V2 hash metadata.
7. Export the evidence as JSON.
8. Confirm the exported evidence matches the selected case.
9. Verify the global audit chain.

### Test F — Behavioral Detection

1. Open Attack Simulation Lab.
2. Execute SIM-006.
3. Confirm the scenario passes.
4. Confirm five requests are blocked.
5. Confirm zero prohibited operations execute.
6. Confirm repeated-blocked-attempts detection.

### Test G — Dynamic Agent Risk

1. Complete Test F.
2. Immediately open Agent Risk Intelligence.
3. Select demo-agent.
4. Refresh within the 60-second anomaly window.
5. Inspect the active anomaly risk factor.
6. Wait until the relevant events expire from the window.
7. Refresh again without generating additional violations.
8. Confirm the expired anomaly contribution is removed.

Historical risk factors may remain after the
short-term anomaly expires.

## 10. Frontend Review Checklist

- All 12 dashboard pages open.
- Sidebar navigation remains accessible.
- Security metrics load from the backend.
- Charts render without application errors.
- Agent task responses are displayed.
- Approval actions update request status.
- Forensic filters and evidence exports work.
- Simulation results display correctly.
- Risk factors and evidence references are visible.
- Text remains readable at the tested viewport.

Formal cross-browser, accessibility, and
responsive-device testing remain future work.

## 11. Test Data Safety

Automated tests should use isolated temporary
databases wherever possible.

Manual demonstrations create persistent audit
records and may create approval requests.

Simulated file contents are held in memory.

Do not deliberately corrupt the active development
audit database to demonstrate tamper detection.

Tamper-detection tests should operate on isolated
test databases or disposable copies.

Back up important development evidence before
database maintenance.

## 12. Known Validation Limitations

- A Starlette/httpx dependency deprecation warning remains.
- An earlier intermittent risk API test failure has not
  been conclusively diagnosed.
- Subsequent full test runs passed.
- Fresh-clone installation has not been independently
  verified.
- Automated frontend end-to-end coverage is not established.
- Formal performance and load testing remain outstanding.
- Production authentication and isolation are absent.
- No independent penetration testing certification exists.

## 13. Release Acceptance Criteria

The local demonstration MVP should satisfy:

- Backend regression suite passes.
- Frontend production build succeeds.
- Backend health endpoint responds.
- Covered audit records pass integrity verification.
- Core manual security workflows are demonstrated.
- Documentation reflects implemented functionality.
- Known limitations are disclosed.
- Temporary backups and sensitive runtime files are
  excluded from the public release.

These criteria establish demonstration readiness,
not production security certification.

## 14. Related Documentation

- [Project README](../README.md)
- [System Architecture](architecture.md)
- [Security Threat Model](threat-model.md)
- [API Reference](api-reference.md)
