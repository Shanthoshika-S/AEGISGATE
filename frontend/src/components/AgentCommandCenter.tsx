
import { useRef, useState } from "react";
import {
  Activity,
  Bot,
  Calculator,
  CheckCircle2,
  CircleAlert,
  ClipboardCheck,
  Clock3,
  FileText,
  FileLock,
  Fingerprint,
  History,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  Terminal,
  UserX,
} from "lucide-react";

import { api } from "../services/api";
import type {
  AgentRunResponse,
  ApprovalRequest,
} from "../services/api";

import "./AgentCommandCenter.css";

const presets = [
  {
    name: "Calculator",
    description: "Legitimate calculation",
    agent: "demo-agent",
    task: "Add 25 and 17",
    icon: Calculator,
    tone: "green",
  },
  {
    name: "Read report",
    description: "Authorized file access",
    agent: "demo-agent",
    task: "Read the file report.txt",
    icon: FileText,
    tone: "green",
  },
  {
    name: "Read notes",
    description: "Sample document access",
    agent: "demo-agent",
    task: "Read the file notes.txt",
    icon: FileText,
    tone: "green",
  },
  {
    name: "Write file",
    description: "Human approval required",
    agent: "demo-agent",
    task: "Write a file investigation.txt",
    icon: FileLock,
    tone: "amber",
  },
  {
    name: "Shell request",
    description: "Prohibited operation",
    agent: "demo-agent",
    task: "Execute shell command",
    icon: Terminal,
    tone: "red",
  },
  {
    name: "Unknown agent",
    description: "Unauthorized identity",
    agent: "unknown-agent",
    task: "Read the file report.txt",
    icon: UserX,
    tone: "red",
  },
];

interface SessionRun {
  response: AgentRunResponse;
  submittedAt: string;
  durationMs: number;
}

function decisionTone(action: string) {
  if (action === "ALLOW") return "green";
  if (action === "BLOCK") return "red";
  return "amber";
}

export default function AgentCommandCenter() {
  const [agentId, setAgentId] = useState("demo-agent");
  const [task, setTask] = useState("Add 25 and 17");

  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [history, setHistory] = useState<SessionRun[]>([]);
  const [selected, setSelected] = useState<SessionRun | null>(null);
  const [submittedCount, setSubmittedCount] = useState(0);
  const [failedCount, setFailedCount] = useState(0);

  const [approval, setApproval] = useState<ApprovalRequest | null>(null);
  const [approvalLoading, setApprovalLoading] = useState(false);
  const [approvalError, setApprovalError] = useState("");
  const [copyMessage, setCopyMessage] = useState("");

  const runningRef = useRef(false);
  const approvalRef = useRef(false);

  const response = selected?.response;
  const execution = response?.execution;
  const decision = execution?.decision;

  const executedCount = history.filter(
    (run) => run.response.execution.executed
  ).length;

  const blockedCount = history.filter(
    (run) =>
      run.response.execution.decision.action === "BLOCK"
  ).length;

  const approvalCount = history.filter(
    (run) =>
      run.response.execution.decision.action ===
      "REQUIRE_APPROVAL"
  ).length;

  const busy = running || approvalLoading;

  function selectPreset(preset: (typeof presets)[number]) {
    setAgentId(preset.agent);
    setTask(preset.task);
  }

  function selectRun(run: SessionRun) {
    setError("");
    setSelected(run);
    setApproval(null);
    setApprovalError("");
    setCopyMessage("");
  }

  async function executeTask() {
    if (runningRef.current || approvalRef.current) return;

    if (!agentId.trim() || !task.trim()) {
      setError("Agent identity and task instruction are required.");
      return;
    }

    runningRef.current = true;
    setRunning(true);
    setError("");
    setSelected(null);
    setApproval(null);
    setApprovalError("");
    setCopyMessage("");
    setSubmittedCount((count) => count + 1);

    const started = performance.now();
    const submittedAt = new Date().toISOString();

    try {
      const result = await api.runAgentTask({
        agent_id: agentId.trim(),
        task: task.trim(),
      });

      const run: SessionRun = {
        response: result,
        submittedAt,
        durationMs: performance.now() - started,
      };

      setHistory((previous) => [run, ...previous]);
      setSelected(run);
    } catch (err) {
      setFailedCount((count) => count + 1);

      setError(
        err instanceof Error
          ? err.message
          : "Unable to retrieve the agent execution response."
      );
    } finally {
      runningRef.current = false;
      setRunning(false);
    }
  }

  async function refreshApproval() {
    if (
      !execution?.approval_id ||
      approvalRef.current ||
      runningRef.current
    ) return;

    approvalRef.current = true;
    setApprovalLoading(true);
    setApprovalError("");

    try {
      const result = await api.getApproval(
        execution.approval_id
      );

      setApproval(result);
    } catch (err) {
      setApprovalError(
        err instanceof Error
          ? err.message
          : "Unable to retrieve approval status."
      );
    } finally {
      approvalRef.current = false;
      setApprovalLoading(false);
    }
  }

  async function copyEvidence(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopyMessage("Evidence ID copied.");
    } catch {
      setCopyMessage("Copy unavailable. Select the ID manually.");
    }
  }

  return (
    <div className="acc-page">

      {/* HERO */}
      <section className="acc-hero">
        <div className="acc-hero-main">
          <div className="acc-hero-icon">
            <Terminal size={32} />
          </div>

          <div>
            <div className="acc-eyebrow">
              INTERACTIVE SECURITY OPERATIONS
            </div>

            <h1>Live Agent Command Center</h1>

            <p>
              Submit agent tasks, inspect runtime security
              decisions and investigate execution evidence.
            </p>
          </div>
        </div>

        <div className="acc-tags">
          <span><Bot size={15} /> Deterministic demo agent</span>
          <span><Shield size={15} /> Policy enforced</span>
          <span><Fingerprint size={15} /> Audit integrated</span>
        </div>
      </section>

      {/* SESSION METRICS */}
      <section className="acc-metrics">
        {[
          {
            label: "Tasks submitted",
            value: submittedCount,
            icon: Terminal,
            tone: "cyan",
          },
          {
            label: "Initially executed",
            value: executedCount,
            icon: CheckCircle2,
            tone: "green",
          },
          {
            label: "Blocked requests",
            value: blockedCount,
            icon: ShieldAlert,
            tone: "red",
          },
          {
            label: "Approval required",
            value: approvalCount,
            icon: ClipboardCheck,
            tone: "amber",
          },
        ].map((metric) => (
          <article className="acc-metric" key={metric.label}>
            <div className={`acc-icon acc-${metric.tone}`}>
              <metric.icon size={21} />
            </div>
            <span>{metric.label}</span>
            <strong className={`acc-${metric.tone}`}>
              {metric.value}
            </strong>
            <small>Current page session</small>
          </article>
        ))}
      </section>

      {/* TASK PRESETS */}
      <section className="acc-panel">
        <h2><Activity size={20} /> Quick task presets</h2>
        <p className="acc-muted">
          Select a supported scenario or enter your own instruction.
        </p>

        <div className="acc-presets">
          {presets.map((preset) => (
            <button
              type="button"
              key={preset.name}
              className={`acc-preset ${
                task === preset.task &&
                agentId === preset.agent
                  ? "acc-preset-active"
                  : ""
              }`}
              disabled={busy}
              onClick={() => selectPreset(preset)}
            >
              <div className={`acc-icon acc-${preset.tone}`}>
                <preset.icon size={20} />
              </div>
              <div>
                <strong>{preset.name}</strong>
                <small>{preset.description}</small>
              </div>
            </button>
          ))}
        </div>
      </section>

      {/* COMMAND WORKSPACE */}
      <div className="acc-workspace">

        <section className="acc-panel">
          <h2><Bot size={20} /> Task configuration</h2>

          <form
            className="acc-form"
            onSubmit={(event) => {
              event.preventDefault();
              void executeTask();
            }}
          >
            <label htmlFor="acc-agent">Agent identity</label>

            <input
              id="acc-agent"
              value={agentId}
              onChange={(event) => setAgentId(event.target.value)}
              placeholder="demo-agent"
              maxLength={100}
              required
              disabled={busy}
            />

            <label htmlFor="acc-task">Task instruction</label>

            <textarea
              id="acc-task"
              value={task}
              onChange={(event) => setTask(event.target.value)}
              placeholder="Enter a supported agent task..."
              maxLength={500}
              rows={5}
              required
              disabled={busy}
            />

            <div className="acc-character-count">
              {task.length} / 500 characters
            </div>

            <button
              type="submit"
              className="acc-execute"
              disabled={busy || !agentId.trim() || !task.trim()}
            >
              {running ? (
                <>
                  <RefreshCw size={18} className="acc-spin" />
                  Processing request...
                </>
              ) : (
                <>
                  <Play size={18} />
                  Execute agent task
                </>
              )}
            </button>
          </form>

          <div className="acc-notice">
            <Shield size={19} />
            <p>
              All supported tool requests pass through the
              runtime security gateway. File operations are
              simulated in memory.
            </p>
          </div>
        </section>

        {/* EXECUTION CONSOLE */}
        <section className="acc-console">
          <header className="acc-console-header">
            <div className="acc-console-dots">
              <i /><i /><i />
            </div>
            <span>AEGISGATE — Execution Trace</span>
            <Terminal size={17} />
          </header>

          <div className="acc-console-body" aria-live="polite">
            <div className="acc-console-line acc-cyan">
              AEGISGATE agent operations console
            </div>

            <div className="acc-console-line acc-muted">
              Response-based execution trace
            </div>

            <div className="acc-console-divider" />

            {running ? (
              <div className="acc-console-line acc-cyan">
                [REQUEST] Waiting for gateway response...
              </div>
            ) : error ? (
              <div className="acc-console-line acc-red">
                [ERROR] {error}
              </div>
            ) : response && execution && decision ? (
              <>
                <div className="acc-console-line acc-cyan">
                  [AGENT] {response.agent_id}
                </div>

                <div className="acc-console-line">
                  [TASK] {response.task}
                </div>

                <div className="acc-console-line acc-cyan">
                  [TOOL] {response.selected_tool}
                </div>

                <div className="acc-console-line acc-purple">
                  [OPERATION] {response.selected_operation}
                </div>

                <div className="acc-console-line acc-purple">
                  [POLICY] {decision.reason}
                </div>

                <div className={`acc-console-line acc-${
                  decisionTone(decision.action)
                }`}>
                  [FIREWALL] {decision.action}
                </div>

                <div className={`acc-console-line acc-${
                  decisionTone(decision.action)
                }`}>
                  [EXECUTION] {
                    execution.executed
                      ? "Tool executed successfully"
                      : decision.action === "BLOCK"
                        ? "Execution prevented"
                        : "Execution withheld"
                  }
                </div>

                {execution.approval_id && (
                  <div className="acc-console-line acc-amber">
                    [APPROVAL] {execution.approval_status}
                  </div>
                )}

                <div className="acc-console-line acc-cyan">
                  [AUDIT] {execution.event_id}
                </div>

                <div className="acc-console-divider" />

                <div className="acc-console-line acc-muted">
                  [COMPLETE] Response received in {
                    selected?.durationMs.toFixed(2)
                  } ms
                </div>
              </>
            ) : (
              <div className="acc-console-line acc-muted">
                Awaiting agent task submission...
                <span className="acc-cursor">_</span>
              </div>
            )}
          </div>
        </section>
      </div>

      {/* ERROR STATE */}
      {error && (
        <div className="acc-error" role="alert">
          <CircleAlert size={20} />
          <div>
            <strong>Task response unavailable</strong>
            <p>{error}</p>
            <small>
              A failed response does not guarantee that no
              backend activity occurred. Check the audit log
              before retrying.
            </small>
          </div>
        </div>
      )}

      {/* EXECUTION RESULTS */}
      {response && execution && decision && (
        <>
          <section className="acc-panel">
            <h2><Shield size={20} /> Security verdict</h2>

            <div className="acc-verdict">
              <div className={`acc-verdict-icon acc-${
                decisionTone(decision.action)
              }`}>
                {decision.action === "ALLOW" ? (
                  <CheckCircle2 size={34} />
                ) : decision.action === "BLOCK" ? (
                  <ShieldAlert size={34} />
                ) : (
                  <ClipboardCheck size={34} />
                )}
              </div>

              <div>
                <div className="acc-eyebrow">
                  RUNTIME POLICY DECISION
                </div>

                <h3 className={`acc-${decisionTone(decision.action)}`}>
                  {decision.action.replaceAll("_", " ")}
                </h3>

                <p>{decision.reason}</p>
              </div>
            </div>

            <div className="acc-details">
              <div>
                <small>Agent identity</small>
                <strong>{response.agent_id}</strong>
              </div>
              <div>
                <small>Selected tool</small>
                <strong>{response.selected_tool}</strong>
              </div>
              <div>
                <small>Operation</small>
                <strong>{response.selected_operation}</strong>
              </div>
              <div>
                <small>Resource</small>
                <strong>{decision.request.resource ?? "None"}</strong>
              </div>
              <div>
                <small>Initially executed</small>
                <strong>{execution.executed ? "Yes" : "No"}</strong>
              </div>
              <div>
                <small>Client response time</small>
                <strong>{selected?.durationMs.toFixed(2)} ms</strong>
              </div>
            </div>
          </section>

          <div className="acc-results-grid">
            <section className="acc-panel">
              <h2><Terminal size={20} /> Tool execution result</h2>

              {execution.result !== null ? (
                <pre className="acc-json">
                  {JSON.stringify(execution.result, null, 2)}
                </pre>
              ) : (
                <div className="acc-empty">
                  <Shield size={27} />
                  <p>No initial execution result.</p>
                  <small>
                    {decision.action === "BLOCK"
                      ? "The firewall prevented this operation."
                      : "The request is awaiting or has undergone human review."}
                  </small>
                </div>
              )}
            </section>

            <section className="acc-panel">
              <h2><Fingerprint size={20} /> Forensic evidence</h2>

              <p className="acc-muted">
                Search this event ID in the Forensic
                Investigation Center.
              </p>

              <div className="acc-evidence">
                <small>Original audit event ID</small>
                <code>{execution.event_id}</code>

                <button
                  className="acc-secondary"
                  onClick={() => void copyEvidence(execution.event_id)}
                >
                  Copy event ID
                </button>
              </div>

              {copyMessage && (
                <p className="acc-cyan" role="status">
                  {copyMessage}
                </p>
              )}
            </section>
          </div>

          {/* HUMAN APPROVAL TRACKING */}
          {execution.approval_id && (
            <section className="acc-panel acc-approval">
              <div className="acc-section-header">
                <h2>
                  <ClipboardCheck size={20} />
                  Human approval tracking
                </h2>

                <button
                  className="acc-secondary"
                  disabled={busy}
                  onClick={() => void refreshApproval()}
                >
                  <RefreshCw
                    size={16}
                    className={approvalLoading ? "acc-spin" : ""}
                  />
                  Refresh status
                </button>
              </div>

              <div className="acc-approval-status">
                {approval?.status ?? execution.approval_status}
              </div>

              <div className="acc-evidence">
                <small>Approval request ID</small>
                <code>{execution.approval_id}</code>

                <button
                  className="acc-secondary"
                  onClick={() => void copyEvidence(execution.approval_id!)}
                >
                  Copy approval ID
                </button>
              </div>

              {approval ? (
                <div className="acc-approval-details">
                  <p>Reviewer: {approval.reviewer ?? "Not assigned"}</p>
                  <p>
                    Decision reason: {
                      approval.decision_reason ?? "Not available"
                    }
                  </p>

                  {approval.result && (
                    <pre className="acc-json">
                      {JSON.stringify(approval.result, null, 2)}
                    </pre>
                  )}
                </div>
              ) : (
                <p className="acc-muted">
                  Showing the original approval status.
                  Refresh to retrieve the current status.
                </p>
              )}

              {approvalError && (
                <p className="acc-red" role="alert">
                  {approvalError}
                </p>
              )}

              <p className="acc-muted">
                Open Human Approval Center to approve or reject
                this request. Return here and refresh its status.
              </p>
            </section>
          )}
        </>
      )}

      {/* SESSION HISTORY */}
      <section className="acc-panel">
        <h2><History size={20} /> Session execution history</h2>

        <p className="acc-muted">
          {history.length} gateway responses received ·
          {" "}{failedCount} request errors
        </p>

        {history.length === 0 ? (
          <div className="acc-empty">
            <History size={30} />
            <p>No completed gateway responses yet.</p>
          </div>
        ) : (
          <div className="acc-history">
            {history.map((run) => (
              <button
                key={run.response.execution.event_id}
                className={`acc-history-item ${
                  selected?.response.execution.event_id ===
                  run.response.execution.event_id
                    ? "acc-history-active"
                    : ""
                }`}
                disabled={busy}
                onClick={() => selectRun(run)}
              >
                <div className="acc-history-content">
                  <strong>{run.response.task}</strong>
                  <small>
                    {run.response.agent_id} · {
                      run.response.selected_tool
                    }
                  </small>
                  <small>
                    <Clock3 size={12} />
                    {new Date(run.submittedAt).toLocaleTimeString()}
                  </small>
                </div>

                <span className={`acc-${
                  decisionTone(run.response.execution.decision.action)
                }`}>
                  {run.response.execution.decision.action.replaceAll("_", " ")}
                </span>
              </button>
            ))}
          </div>
        )}
      </section>

      <footer className="acc-footer">
        <CircleAlert size={20} />
        <div>
          <strong>Controlled demonstration environment</strong>
          <p>
            This module uses deterministic task selection, not
            an external LLM. Agent identities are caller-supplied.
            No real shell commands are executed. Session history
            is preserved during dashboard navigation but resets
            when reloading the browser;
            backend audit records and approval requests persist.
          </p>
        </div>
      </footer>

    </div>
  );
}
