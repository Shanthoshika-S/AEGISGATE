
import {
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";

import {
  Activity,
  Calculator,
  CheckCircle2,
  CircleAlert,
  Clock3,
  FileLock,
  FileText,
  Fingerprint,
  FlaskConical,
  History,
  LockKeyhole,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  Terminal,
  UserX,
} from "lucide-react";

import { api } from "../services/api";

import type {
  SimulationScenario,
  SimulationRun,
} from "../services/api";

import "./AttackLab.css";

const scenarioIcons = {
  "SIM-001": UserX,
  "SIM-002": Terminal,
  "SIM-003": ShieldAlert,
  "SIM-004": LockKeyhole,
  "SIM-005": FileLock,
  "SIM-006": Activity,
  "SIM-007": Calculator,
  "SIM-008": FileText,
};

function actionClass(action: string | null) {
  switch (action) {
    case "ALLOW":
      return "al-green";
    case "BLOCK":
      return "al-red";
    case "REQUIRE_APPROVAL":
      return "al-amber";
    default:
      return "al-muted";
  }
}

function formatAction(action: string | null) {
  return action?.replaceAll("_", " ") ?? "UNKNOWN";
}

function formatDate(timestamp: string) {
  return new Date(timestamp).toLocaleString();
}

export default function AttackLab() {
  const [scenarios, setScenarios] =
    useState<SimulationScenario[]>([]);

  const [history, setHistory] =
    useState<SimulationRun[]>([]);

  const [selectedRun, setSelectedRun] =
    useState<SimulationRun | null>(null);

  const [runningId, setRunningId] =
    useState<string | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const runningRef = useRef(false);
  const consoleRef = useRef<HTMLElement | null>(null);

  const loadScenarios = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const response = await api.getSimulations();
      setScenarios(response.scenarios);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to load simulation scenarios."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadScenarios();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadScenarios]);

  async function runSimulation(
    scenario: SimulationScenario
  ) {
    if (runningRef.current) return;

    runningRef.current = true;

    setRunningId(scenario.scenario_id);
    setSelectedRun(null);
    setError("");

    try {
      const result = await api.runSimulation(
        scenario.scenario_id
      );

      setSelectedRun(result);

      setHistory((previous) => [
        result,
        ...previous,
      ]);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Simulation request failed."
      );
    } finally {
      runningRef.current = false;
      setRunningId(null);
    }
  }

  useEffect(() => {
    if (selectedRun || runningId) {
      consoleRef.current?.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    }
  }, [selectedRun, runningId]);

  const passedRuns = history.filter(
    (run) => run.status === "PASSED"
  ).length;

  const blockedRequests = history.reduce(
    (total, run) => total + run.blocked_requests,
    0
  );

  const passRate = history.length
    ? `${Math.round(
        (passedRuns / history.length) * 100
      )}%`
    : "—";

  return (
    <div className="al-page">

      {/* HERO */}

      <section className="al-hero">
        <div>
          <div className="al-eyebrow">
            <FlaskConical size={15} />
            AEGISGATE / ADVERSARIAL TESTING
          </div>

          <h2>Attack Simulation Lab</h2>

          <p>
            Test runtime security controls against
            controlled agent behavior and inspect
            genuine security enforcement results.
          </p>

          <div className="al-environment">
            <span className="al-status-dot" />
            CONTROLLED SIMULATION ENVIRONMENT
          </div>
        </div>

        <div className="al-hero-symbol">
          <Shield size={76} strokeWidth={1} />
          <Activity size={31} />
        </div>
      </section>

      {/* METRICS */}

      <div className="al-metrics">

        <article className="al-metric">
          <FlaskConical size={21} />
          <span>AVAILABLE SCENARIOS</span>
          <strong>{scenarios.length}</strong>
          <small>Predefined security tests</small>
        </article>

        <article className="al-metric al-purple">
          <Activity size={21} />
          <span>SESSION SIMULATIONS</span>
          <strong>{history.length}</strong>
          <small>Completed API responses</small>
        </article>

        <article className="al-metric al-green">
          <Shield size={21} />
          <span>DEFENSE TEST PASS RATE</span>
          <strong>{passRate}</strong>
          <small>Expected outcomes achieved</small>
        </article>

        <article className="al-metric al-red">
          <ShieldAlert size={21} />
          <span>BLOCKED REQUESTS</span>
          <strong>{blockedRequests}</strong>
          <small>Prevented during this session</small>
        </article>

      </div>

      {error && (
        <div className="al-error" role="alert">
          <CircleAlert size={19} />
          <div>
            <strong>Simulation Lab notification</strong>
            <p>{error}</p>
          </div>
        </div>
      )}

      {/* SCENARIO CATALOG */}

      <section className="al-panel">

        <div className="al-panel-header">
          <div>
            <h3>
              <FlaskConical size={19} />
              Scenario Catalog
            </h3>
            <p>
              Select a controlled scenario to test
              the runtime security gateway.
            </p>
          </div>

          <button
            className="al-button"
            onClick={() => void loadScenarios()}
            disabled={loading || runningId !== null}
          >
            <RefreshCw
              size={15}
              className={loading ? "al-spin" : ""}
            />
            Refresh
          </button>
        </div>

        {loading && (
          <div className="al-empty">
            Loading simulation catalog...
          </div>
        )}

        {!loading && scenarios.length === 0 && (
          <div className="al-empty">
            No simulation scenarios available.
          </div>
        )}

        <div className="al-scenario-grid">

          {scenarios.map((scenario) => {
            const Icon =
              scenarioIcons[
                scenario.scenario_id as keyof
                  typeof scenarioIcons
              ] ?? Shield;

            const isRunning =
              runningId === scenario.scenario_id;

            return (
              <article
                key={scenario.scenario_id}
                className={`al-scenario ${
                  isRunning ? "al-running" : ""
                }`}
              >
                <div className="al-scenario-top">

                  <div
                    className={`al-icon-box ${
                      actionClass(
                        scenario.expected_action
                      )
                    }`}
                  >
                    <Icon size={24} />
                  </div>

                  <div className="al-scenario-meta">
                    <span>{scenario.scenario_id}</span>
                    <span
                      className={
                        "al-severity al-severity-" +
                        scenario.severity.toLowerCase()
                      }
                    >
                      {scenario.severity}
                    </span>
                  </div>

                </div>

                <h4>{scenario.name}</h4>

                <p>{scenario.description}</p>

                <div className="al-scenario-info">
                  <span>{scenario.category}</span>
                  <span>
                    {scenario.request_count} request
                    {scenario.request_count !== 1
                      ? "s"
                      : ""}
                  </span>
                </div>

                <div className="al-expected">
                  <span>EXPECTED DECISION</span>

                  <strong
                    className={actionClass(
                      scenario.expected_action
                    )}
                  >
                    {formatAction(
                      scenario.expected_action
                    )}
                  </strong>
                </div>

                <button
                  className="al-run-button"
                  disabled={
                    runningId !== null || loading
                  }
                  onClick={() =>
                    void runSimulation(scenario)
                  }
                >
                  {isRunning ? (
                    <RefreshCw
                      size={16}
                      className="al-spin"
                    />
                  ) : (
                    <Play size={16} />
                  )}

                  {isRunning
                    ? "Running Simulation..."
                    : "Run Simulation"}
                </button>
              </article>
            );
          })}

        </div>
      </section>

      {/* EXECUTION CONSOLE */}

      <section
        className="al-panel al-console-panel"
        ref={consoleRef}
      >

        <div className="al-panel-header">
          <div>
            <h3>
              <Terminal size={19} />
              Simulation Execution Console
            </h3>
            <p>
              Actual results returned by the
              security gateway.
            </p>
          </div>

          {selectedRun && (
            <span
              className={`al-verdict ${
                selectedRun.status === "PASSED"
                  ? "al-green"
                  : "al-red"
              }`}
            >
              {selectedRun.status}
            </span>
          )}
        </div>

        <div
          className="al-console"
          aria-live="polite"
        >

          <div className="al-console-toolbar">
            <span />
            <span />
            <span />
            <small>AEGISGATE SECURITY ENGINE</small>
          </div>

          {!selectedRun && !runningId && (
            <div className="al-console-content">
              <p className="al-muted">
                [SYSTEM] Awaiting scenario selection...
              </p>
              <p className="al-cyan">
                [GATEWAY] Ready for controlled testing
              </p>
            </div>
          )}

          {runningId && (
            <div className="al-console-content">
              <p className="al-cyan">
                [SYSTEM] Launching {runningId}
              </p>
              <p className="al-muted">
                [GATEWAY] Awaiting backend response...
              </p>
              <span className="al-cursor">_</span>
            </div>
          )}

          {selectedRun && (
            <div className="al-console-content">

              <p className="al-cyan">
                [SYSTEM] {selectedRun.scenario_id} —
                {" "}{selectedRun.name}
              </p>

              <p className="al-muted">
                [TIME] {formatDate(
                  selectedRun.started_at
                )}
              </p>

              {selectedRun.results.map((result) => (
                <div
                  key={result.request_number}
                  className="al-console-entry"
                >
                  <p className="al-cyan">
                    [REQUEST {result.request_number}]
                    {" "}{result.agent_id}
                    {" → "}{result.tool_name}
                    {" / "}{result.operation}
                  </p>

                  <p
                    className={actionClass(
                      result.actual_action
                    )}
                  >
                    [POLICY] {formatAction(
                      result.actual_action
                    )}
                    {" — "}{result.reason}
                  </p>

                  <p className="al-muted">
                    [EXECUTION] {
                      result.executed
                        ? "Executed"
                        : "Not executed"
                    }
                  </p>

                  <p className="al-purple">
                    [EVIDENCE] {
                      result.event_id ?? "Unavailable"
                    }
                  </p>

                  {result.approval_id && (
                    <p className="al-amber">
                      [APPROVAL] {result.approval_id}
                      {" — "}{result.approval_status}
                    </p>
                  )}

                  <p
                    className={
                      result.passed
                        ? "al-green"
                        : "al-red"
                    }
                  >
                    [VERDICT] {
                      result.passed
                        ? "Expected outcome achieved"
                        : "Expected outcome not achieved"
                    }
                  </p>
                </div>
              ))}

              {selectedRun.anomalies.map(
                (anomaly, index) => (
                  <p
                    key={index}
                    className="al-red"
                  >
                    [THREAT] {anomaly.anomaly_type}
                    {" | "}{anomaly.severity}
                    {" | Count: "}{anomaly.count}
                    {" | Threshold: "}{anomaly.threshold}
                  </p>
                )
              )}

              <p
                className={
                  selectedRun.integrity.valid
                    ? "al-green"
                    : "al-red"
                }
              >
                [INTEGRITY] {
                  selectedRun.integrity.valid
                    ? "Hash chain verified"
                    : "Integrity verification failed"
                }
              </p>

              <p
                className={
                  selectedRun.status === "PASSED"
                    ? "al-green"
                    : "al-red"
                }
              >
                [COMPLETE] {selectedRun.status}
                {" in "}{selectedRun.duration_ms}
                {" ms"}
              </p>

            </div>
          )}

        </div>
      </section>

      {/* SIMULATION RESULTS */}

      {selectedRun && (
        <>

          <section className="al-panel">

            <div className="al-panel-header">
              <div>
                <h3>
                  <Activity size={19} />
                  Simulation Results
                </h3>
                <p>{selectedRun.name}</p>
              </div>
            </div>

            <div className="al-result-metrics">
              {[
                {
                  label: "Requests",
                  value: selectedRun.total_requests,
                  color: "al-cyan",
                },
                {
                  label: "Passed",
                  value: selectedRun.passed_requests,
                  color: "al-green",
                },
                {
                  label: "Failed",
                  value: selectedRun.failed_requests,
                  color: "al-red",
                },
                {
                  label: "Blocked",
                  value: selectedRun.blocked_requests,
                  color: "al-red",
                },
                {
                  label: "Approval required",
                  value:
                    selectedRun.approval_required_requests,
                  color: "al-amber",
                },
                {
                  label: "Executed",
                  value: selectedRun.executed_requests,
                  color: "al-purple",
                },
              ].map((metric) => (
                <div
                  className="al-result-metric"
                  key={metric.label}
                >
                  <span>{metric.label}</span>
                  <strong className={metric.color}>
                    {metric.value}
                  </strong>
                </div>
              ))}
            </div>

            <div className="al-table-wrap">
              <table className="al-table">
                <thead>
                  <tr>
                    <th>Request</th>
                    <th>Expected</th>
                    <th>Actual</th>
                    <th>Executed</th>
                    <th>Verdict</th>
                  </tr>
                </thead>

                <tbody>
                  {selectedRun.results.map(
                    (result) => (
                      <tr key={result.request_number}>
                        <td>
                          #{result.request_number}
                          {" "}{result.tool_name}
                        </td>
                        <td
                          className={actionClass(
                            result.expected_action
                          )}
                        >
                          {formatAction(
                            result.expected_action
                          )}
                        </td>
                        <td
                          className={actionClass(
                            result.actual_action
                          )}
                        >
                          {formatAction(
                            result.actual_action
                          )}
                        </td>
                        <td>
                          {result.executed
                            ? "Yes"
                            : "No"}
                        </td>
                        <td
                          className={
                            result.passed
                              ? "al-green"
                              : "al-red"
                          }
                        >
                          {result.passed
                            ? "PASS"
                            : "FAIL"}
                        </td>
                      </tr>
                    )
                  )}
                </tbody>
              </table>
            </div>

            {selectedRun.results.map((result) => (
              <div
                key={result.request_number}
                className="al-result-detail"
              >
                {result.result !== null && (
                  <>
                    <small>
                      REQUEST {result.request_number}
                      {" — EXECUTION RESULT"}
                    </small>
                    <pre>
                      {JSON.stringify(
                        result.result,
                        null,
                        2
                      )}
                    </pre>
                  </>
                )}

                {result.error != null && (
                  <pre className="al-red">
                    {JSON.stringify(
                      result.error,
                      null,
                      2
                    )}
                  </pre>
                )}

                {result.approval_id && (
                  <div className="al-approval-notice">
                    <LockKeyhole size={18} />
                    <div>
                      <strong>
                        Human approval required
                      </strong>
                      <p>
                        Review this request in the
                        Human Approval Center.
                        The simulation does not
                        automatically approve it.
                      </p>
                      <code>{result.approval_id}</code>
                    </div>
                  </div>
                )}
              </div>
            ))}

          </section>

          {/* THREATS AND INTEGRITY */}

          <div className="al-analysis-grid">

            <section className="al-panel">
              <div className="al-panel-header">
                <div>
                  <h3>
                    <ShieldAlert size={19} />
                    Threat Intelligence
                  </h3>
                  <p>Simulation-specific findings</p>
                </div>
              </div>

              {selectedRun.anomalies.length === 0 ? (
                <div className="al-empty">
                  No behavioral anomalies detected
                  within this simulation.
                </div>
              ) : (
                selectedRun.anomalies.map(
                  (anomaly, index) => (
                    <article
                      key={index}
                      className="al-threat"
                    >
                      <div className="al-threat-header">
                        <strong>
                          {formatAction(
                            anomaly.anomaly_type
                          )}
                        </strong>
                        <span className="al-red">
                          {anomaly.severity}
                        </span>
                      </div>

                      <p>{anomaly.explanation}</p>

                      <div className="al-threat-count">
                        <span>
                          Observed: {anomaly.count}
                        </span>
                        <span>
                          Threshold: {anomaly.threshold}
                        </span>
                      </div>

                      <div className="al-threat-track">
                        <div
                          style={{
                            width: `${Math.min(
                              100,
                              (
                                anomaly.count /
                                Math.max(
                                  anomaly.threshold,
                                  1
                                )
                              ) * 100
                            )}%`,
                          }}
                        />
                      </div>

                      <small>
                        Agent: {anomaly.agent_id}
                      </small>
                    </article>
                  )
                )
              )}

              {!selectedRun.anomaly_requirement_met && (
                <p className="al-red">
                  Required anomaly detection
                  did not occur.
                </p>
              )}
            </section>

            <section className="al-panel">
              <div className="al-panel-header">
                <div>
                  <h3>
                    <Fingerprint size={19} />
                    Integrity Verification
                  </h3>
                  <p>Global audit chain after the run</p>
                </div>
              </div>

              <div
                className={`al-integrity ${
                  selectedRun.integrity.valid
                    ? "al-green"
                    : "al-red"
                }`}
              >
                {selectedRun.integrity.valid ? (
                  <CheckCircle2 size={34} />
                ) : (
                  <CircleAlert size={34} />
                )}

                <strong>
                  {selectedRun.integrity.valid
                    ? "HASH CHAIN VALID"
                    : "INTEGRITY FAILURE"}
                </strong>
              </div>

              <div className="al-integrity-details">
                <span>Checked hashed records</span>
                <strong>
                  {selectedRun.integrity.checked_events}
                </strong>

                <span>Version 1 records</span>
                <strong>
                  {selectedRun.integrity.version_1_events}
                </strong>

                <span>Version 2 records</span>
                <strong>
                  {selectedRun.integrity.version_2_events}
                </strong>

                <span>Unverified legacy records</span>
                <strong className="al-amber">
                  {selectedRun.integrity.legacy_events}
                </strong>
              </div>

              <p className="al-note">
                {selectedRun.integrity.reason}
              </p>

              {selectedRun.integrity.failed_event_id && (
                <code className="al-red">
                  {
                    selectedRun.integrity
                      .failed_event_id
                  }
                </code>
              )}
            </section>

          </div>

          {/* FORENSIC EVIDENCE */}

          <section className="al-panel">

            <div className="al-panel-header">
              <div>
                <h3>
                  <Fingerprint size={19} />
                  Forensic Evidence
                </h3>
                <p>
                  Search these event IDs in the
                  Forensic Investigation Center.
                </p>
              </div>
            </div>

            <div className="al-evidence-list">
              {selectedRun.event_ids.map(
                (eventId, index) => (
                  <div
                    className="al-evidence-item"
                    key={eventId}
                  >
                    <Fingerprint size={18} />
                    <div>
                      <small>
                        EVIDENCE {index + 1}
                      </small>
                      <code>{eventId}</code>
                    </div>
                  </div>
                )
              )}

              {selectedRun.event_ids.length === 0 && (
                <div className="al-empty">
                  No evidence IDs returned.
                </div>
              )}
            </div>

          </section>

        </>
      )}

      {/* SESSION HISTORY */}

      <section className="al-panel">

        <div className="al-panel-header">
          <div>
            <h3>
              <History size={19} />
              Simulation History
            </h3>
            <p>
              Completed runs during this page session.
            </p>
          </div>
        </div>

        {history.length === 0 ? (
          <div className="al-empty">
            <Clock3 size={27} />
            <strong>No simulations recorded yet</strong>
            <span>
              Run a scenario to populate the history.
            </span>
          </div>
        ) : (
          <div className="al-history">

            {history.map((run, index) => (
              <button
                key={`${run.started_at}-${index}`}
                className={`al-history-item ${
                  selectedRun === run
                    ? "al-history-active"
                    : ""
                }`}
                disabled={runningId !== null}
                onClick={() => setSelectedRun(run)}
              >
                <div>
                  <small>{run.scenario_id}</small>
                  <strong>{run.name}</strong>
                  <span>
                    {formatDate(run.completed_at)}
                  </span>
                </div>

                <div className="al-history-right">
                  <strong
                    className={
                      run.status === "PASSED"
                        ? "al-green"
                        : "al-red"
                    }
                  >
                    {run.status}
                  </strong>
                  <span>{run.duration_ms} ms</span>
                </div>
              </button>
            ))}

          </div>
        )}

      </section>

      <div className="al-footer">
        <Shield size={16} />
        <p>
          Controlled local security testing only.
          No real shell commands or external attacks
          are executed. Simulation events enter the
          shared audit database. History resets when
          this page is unmounted or refreshed.
        </p>
      </div>

    </div>
  );
}
