
import { useCallback, useEffect, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Clock3,
  CheckCircle2,
  XCircle,
  RefreshCw,
  Eye,
  LockKeyhole,
  Activity,
} from "lucide-react";
import { api } from "../services/api";
import type { ApprovalRequest } from "../services/api";
import "./ApprovalCenter.css";

type ApprovalFilter = "ALL" | "PENDING" | "PROCESSING" | "EXECUTED" | "REJECTED" | "FAILED";

function ApprovalCenter() {
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [selected, setSelected] = useState<ApprovalRequest | null>(null);
  const [filter, setFilter] = useState<ApprovalFilter>("ALL");
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const loadApprovals = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const response = await api.getApprovals(
        filter === "ALL" ? undefined : filter
      );
      setApprovals(response.approvals);

      setSelected((current) => {
        if (!current) return null;
        return response.approvals.find(
          (item) => item.approval_id === current.approval_id
        ) ?? null;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load approvals.");
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadApprovals();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadApprovals]);

  const pendingCount = approvals.filter(
    (item) => item.status === "PENDING"
  ).length;

  const handleDecision = async (decision: "approve" | "reject") => {
    if (!selected || selected.status !== "PENDING") return;

    const confirmed = window.confirm(
      decision === "approve"
        ? "Approve this request and allow its operation to execute once?"
        : "Reject this approval request?"
    );

    if (!confirmed) return;

    setActionLoading(true);
    setError("");
    setMessage("");

    try {
      if (decision === "approve") {
        await api.approveRequest(selected.approval_id);
        setMessage("Request approved. Execution result recorded.");
      } else {
        await api.rejectRequest(selected.approval_id);
        setMessage("Request rejected and recorded in the audit log.");
      }

      await loadApprovals();
    } catch (err) {
      setError(err instanceof Error ? err.message : "The decision could not be completed.");
      await loadApprovals();
    } finally {
      setActionLoading(false);
    }
  };

  const statusClass = (status: string) =>
    `approval-status status-${status.toLowerCase()}`;

  return (
    <div className="approval-page">
      <section className="approval-hero">
        <div>
          <div className="approval-eyebrow">
            <span className="approval-eyebrow-line" />
            HUMAN-IN-THE-LOOP SECURITY
          </div>
          <h2>Human Approval Center</h2>
          <p>
            Review sensitive agent operations before they are allowed to execute.
          </p>
        </div>

        <button
          className="approval-refresh"
          onClick={() => void loadApprovals()}
          disabled={loading || actionLoading}
        >
          <RefreshCw size={16} className={loading ? "approval-spin" : ""} />
          Refresh queue
        </button>
      </section>

      <div className="approval-demo-notice">
        <LockKeyhole size={17} />
        <span>
          <strong>Demo reviewer mode</strong>
          <span>Decisions currently use the local-admin identity. Authentication is not enabled.</span>
        </span>
      </div>

      <div className="approval-metrics">
        <div className="approval-metric">
          <div className="approval-metric-icon cyan"><Clock3 size={19} /></div>
          <div>
            <span>Requests in view</span>
            <strong>{approvals.length}</strong>
          </div>
        </div>

        <div className="approval-metric">
          <div className="approval-metric-icon amber"><ShieldAlert size={19} /></div>
          <div>
            <span>Awaiting review</span>
            <strong>{pendingCount}</strong>
          </div>
        </div>

        <div className="approval-metric">
          <div className="approval-metric-icon green"><ShieldCheck size={19} /></div>
          <div>
            <span>Executed</span>
            <strong>{approvals.filter((item) => item.status === "EXECUTED").length}</strong>
          </div>
        </div>

        <div className="approval-metric">
          <div className="approval-metric-icon red"><XCircle size={19} /></div>
          <div>
            <span>Rejected / Failed</span>
            <strong>
              {approvals.filter((item) => ["REJECTED", "FAILED"].includes(item.status)).length}
            </strong>
          </div>
        </div>
      </div>

      {error && <div className="approval-feedback error">{error}</div>}
      {message && <div className="approval-feedback success">{message}</div>}

      <div className="approval-workspace">
        <section className="approval-queue panel">
          <div className="approval-panel-heading">
            <div>
              <span className="approval-section-label">REQUEST MANAGEMENT</span>
              <h3>Approval queue</h3>
            </div>
            <Activity size={19} />
          </div>

          <div className="approval-filters">
            {(["ALL", "PENDING", "PROCESSING", "EXECUTED", "REJECTED", "FAILED"] as ApprovalFilter[]).map((item) => (
              <button
                key={item}
                className={filter === item ? "selected" : ""}
                onClick={() => {
                  setFilter(item);
                  setSelected(null);
                  setMessage("");
                }}
              >
                {item === "ALL" ? "All" : item}
              </button>
            ))}
          </div>

          {loading ? (
            <div className="approval-empty">
              <RefreshCw className="approval-spin" size={23} />
              <span>Loading approval records...</span>
            </div>
          ) : approvals.length === 0 ? (
            <div className="approval-empty">
              <ShieldCheck size={29} />
              <strong>No requests found</strong>
              <span>There are no approval records for this filter.</span>
            </div>
          ) : (
            <div className="approval-list">
              {approvals.map((item) => (
                <button
                  key={item.approval_id}
                  className={`approval-list-item ${
                    selected?.approval_id === item.approval_id ? "active" : ""
                  }`}
                  onClick={() => {
                    setSelected(item);
                    setMessage("");
                  }}
                >
                  <div className="approval-list-top">
                    <span className={statusClass(item.status)}>{item.status}</span>
                    <span className="approval-date">
                      {new Date(item.created_at).toLocaleString()}
                    </span>
                  </div>
                  <strong>{item.request.tool_name}</strong>
                  <span className="approval-operation">
                    {item.request.operation} · {item.request.agent_id}
                  </span>
                  <span className="approval-id">
                    ID: {item.approval_id.slice(0, 8)}
                  </span>
                </button>
              ))}
            </div>
          )}
        </section>

        <section className="approval-details panel">
          <div className="approval-panel-heading">
            <div>
              <span className="approval-section-label">REQUEST INSPECTION</span>
              <h3>Operation details</h3>
            </div>
            <Eye size={19} />
          </div>

          {!selected ? (
            <div className="approval-empty detail-empty">
              <Eye size={30} />
              <strong>Select a request</strong>
              <span>Choose an item from the queue to inspect its details.</span>
            </div>
          ) : (
            <div className="approval-detail-content">
              <div className="approval-detail-status">
                <span className={statusClass(selected.status)}>{selected.status}</span>
                <span className="approval-id">{selected.approval_id}</span>
              </div>

              <div className="approval-detail-grid">
                <div>
                  <span>AGENT</span>
                  <strong>{selected.request.agent_id}</strong>
                </div>
                <div>
                  <span>TOOL</span>
                  <strong>{selected.request.tool_name}</strong>
                </div>
                <div>
                  <span>OPERATION</span>
                  <strong>{selected.request.operation}</strong>
                </div>
                <div>
                  <span>RESOURCE</span>
                  <strong>{selected.request.resource ?? "Not specified"}</strong>
                </div>
                <div>
                  <span>CREATED</span>
                  <strong>{new Date(selected.created_at).toLocaleString()}</strong>
                </div>
                <div>
                  <span>REVIEWER</span>
                  <strong>{selected.reviewer ?? "Awaiting review"}</strong>
                </div>
              </div>

              <div className="approval-parameters">
                <span className="approval-section-label">REQUEST PARAMETERS</span>
                <pre>{JSON.stringify(selected.request.parameters, null, 2)}</pre>
              </div>

              {selected.decision_reason && (
                <div className="approval-reason">
                  <span className="approval-section-label">DECISION / EXECUTION NOTE</span>
                  <p>{selected.decision_reason}</p>
                </div>
              )}

              {selected.result && (
                <div className="approval-parameters">
                  <span className="approval-section-label">EXECUTION RESULT</span>
                  <pre>{JSON.stringify(selected.result, null, 2)}</pre>
                </div>
              )}

              {selected.status === "PENDING" && (
                <div className="approval-actions">
                  <button
                    className="approval-reject"
                    onClick={() => void handleDecision("reject")}
                    disabled={actionLoading}
                  >
                    <XCircle size={17} />
                    Reject request
                  </button>
                  <button
                    className="approval-approve"
                    onClick={() => void handleDecision("approve")}
                    disabled={actionLoading}
                  >
                    <CheckCircle2 size={17} />
                    Approve & execute
                  </button>
                </div>
              )}

              {selected.status === "PROCESSING" && (
                <div className="approval-processing">
                  <Activity size={17} />
                  This request is currently being processed. No further decision is available.
                </div>
              )}

              {["EXECUTED", "REJECTED", "FAILED"].includes(selected.status) && (
                <div className="approval-final-state">
                  <ShieldCheck size={17} />
                  This request has reached a final state. It cannot be approved or rejected again.
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

export default ApprovalCenter;
