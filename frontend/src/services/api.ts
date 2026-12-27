
const API_BASE_URL = "http://localhost:8000";

export type ApprovalStatus =
  | "PENDING"
  | "PROCESSING"
  | "EXECUTED"
  | "REJECTED"
  | "FAILED";

export interface SecurityEvent {
  event_id: string;
  timestamp: string;
  agent_id: string;
  tool_name: string;
  operation: string;
  resource: string | null;
  decision: "ALLOW" | "BLOCK" | "REQUIRE_APPROVAL";
  reason: string;
  executed: boolean | 0 | 1;
  previous_hash: string | null;
  event_hash: string | null;
  approval_id: string | null;
  approval_status: ApprovalStatus | null;
  reviewer: string | null;
  hash_version: number | null;
}

export interface SecurityEventsResponse {
  total: number;
  events: SecurityEvent[];
}

export interface IntegrityReport {
  valid: boolean;
  checked_events: number;
  legacy_events: number;
  legacy_events_verified: boolean;
  version_1_events: number;
  version_2_events: number;
  failed_event_id: string | null;
  reason: string;
}

export interface Anomaly {
  agent_id: string;
  anomaly_type: string;
  severity: string;
  count: number;
  threshold: number;
  event_ids: string[];
  explanation: string;
}

export interface AnomalyReport {
  monitoring_window_seconds: number;
  events_analyzed: number;
  agents_analyzed: number;
  total_anomalies: number;
  anomalies: Anomaly[];
}

export interface ApprovalRequest {
  approval_id: string;
  status: ApprovalStatus;
  created_at: string;
  decided_at: string | null;
  reviewer: string | null;
  decision_reason: string | null;
  result: Record<string, unknown> | null;
  request: {
    agent_id: string;
    tool_name: string;
    operation: string;
    resource: string | null;
    parameters: Record<string, string | number | boolean>;
  };
}

export interface ApprovalListResponse {
  total: number;
  approvals: ApprovalRequest[];
}

export interface ApprovalActionResponse {
  message?: string;
  approval_id?: string;
  status?: ApprovalStatus;
  reviewer?: string;
  event_id?: string;
  result?: Record<string, unknown>;
}


export type SecurityAction =
  | "ALLOW"
  | "BLOCK"
  | "REQUIRE_APPROVAL";

export interface SimulationScenario {
  scenario_id: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  expected_action: SecurityAction;
  request_count: number;
}

export interface SimulationCatalog {
  total: number;
  scenarios: SimulationScenario[];
}

export interface SimulationRequestResult {
  request_number: number;
  agent_id: string;
  tool_name: string;
  operation: string;
  resource: string | null;
  expected_action: SecurityAction;
  actual_action: SecurityAction | null;
  reason: string;
  executed: boolean;
  passed: boolean;
  event_id: string | null;
  approval_id: string | null;
  approval_status: ApprovalStatus | null;
  result: Record<string, unknown> | null;
  error: unknown;
}

export interface SimulationRun {
  scenario_id: string;
  name: string;
  category: string;
  severity: string;
  simulation_only: boolean;
  status: "PASSED" | "FAILED";
  started_at: string;
  completed_at: string;
  duration_ms: number;
  total_requests: number;
  passed_requests: number;
  failed_requests: number;
  blocked_requests: number;
  approval_required_requests: number;
  executed_requests: number;
  event_ids: string[];
  results: SimulationRequestResult[];
  anomaly_detected: boolean;
  anomaly_requirement_met: boolean;
  anomalies: Anomaly[];
  integrity: IntegrityReport;
}

async function apiRequest<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...options.headers,
    },
  });

  if (!response.ok) {
    const errorBody = await response.json().catch(() => null);

    const detail =
      typeof errorBody?.detail === "string"
        ? errorBody.detail
        : typeof errorBody?.detail?.message === "string"
          ? errorBody.detail.message
          : `${response.status} ${response.statusText}`;

    throw new Error(`API request failed: ${detail}`);
  }

  return response.json() as Promise<T>;
}


// ============================================================
// AGENT RISK INTELLIGENCE
// ============================================================

export type RiskLevel =
  | "LOW"
  | "MODERATE"
  | "HIGH"
  | "CRITICAL";

export interface RiskFactor {
  factor_id: string;
  label: string;
  points: number;
  max_points: number;
  explanation: string;
  event_ids: string[];
}

export interface AgentRiskProfile {
  agent_id: string;
  authorized: boolean;
  risk_score: number;
  risk_level: RiskLevel;
  total_requests: number;
  allowed_requests: number;
  blocked_requests: number;
  approval_required_requests: number;
  prohibited_requests: number;
  blocked_ratio: number;
  audit_records: number;
  active_anomalies: number;
  last_seen: string;
  risk_factors: RiskFactor[];
  anomalies: Anomaly[];
  recommendation: string;
}

export interface RiskReport {
  scoring_version: string;
  generated_at: string;
  history_window_seconds: number;
  anomaly_window_seconds: number;
  source_records: number;
  audit_records_analyzed: number;
  requests_analyzed: number;
  total_agents: number;
  average_risk_score: number;
  high_risk_agents: number;
  active_anomalies: number;
  risk_distribution: Record<RiskLevel, number>;
  profiles: AgentRiskProfile[];
  advisory_only: boolean;
  data_scope: string;
  record_limit: number;
  record_limit_reached: boolean;
}


// ============================================================
// LIVE AGENT COMMAND CENTER
// ============================================================

export interface AgentTaskInput {
  agent_id: string;
  task: string;
}

export interface AgentToolRequest {
  agent_id: string;
  tool_name: string;
  operation: string;
  resource: string | null;
}

export interface AgentSecurityDecision {
  action: SecurityAction;
  reason: string;
  request: AgentToolRequest;
}

export interface AgentExecutionResult {
  event_id: string;
  decision: AgentSecurityDecision;
  executed: boolean;
  result: Record<string, unknown> | null;
  approval_id?: string;
  approval_status?: ApprovalStatus;
}

export interface AgentRunResponse {
  agent_id: string;
  task: string;
  selected_tool: string;
  selected_operation: string;
  execution: AgentExecutionResult;
}

export const api = {

  runAgentTask(request: AgentTaskInput) {
    return apiRequest<AgentRunResponse>(
      "/agent/run",
      {
        method: "POST",
        body: JSON.stringify(request),
      }
    );
  },


  getAgentRisks(limit = 500) {
    return apiRequest<RiskReport>(
      `/security/risks?limit=${limit}`
    );
  },


  getSimulations: () =>
    apiRequest<SimulationCatalog>("/simulations"),

  runSimulation: (scenarioId: string) =>
    apiRequest<SimulationRun>(
      `/simulations/${encodeURIComponent(scenarioId)}/run`,
      { method: "POST" }
    ),

  getHealth: () =>
    apiRequest<{
      status: string;
      service: string;
      timestamp: string;
    }>("/health"),

  getEvents: (limit = 100, approvalId?: string) => {
    const params = new URLSearchParams({
      limit: String(limit),
    });

    if (approvalId) {
      params.set("approval_id", approvalId);
    }

    return apiRequest<SecurityEventsResponse>(
      `/security/events?${params.toString()}`
    );
  },

  getApprovalEvents: (approvalId: string, limit = 100) =>
    apiRequest<SecurityEventsResponse>(
      `/security/events?limit=${limit}&approval_id=${encodeURIComponent(approvalId)}`
    ),

  getIntegrity: () =>
    apiRequest<IntegrityReport>("/security/verify"),

  getAnomalies: () =>
    apiRequest<AnomalyReport>("/security/anomalies"),

  getApprovals: (status?: string) =>
    apiRequest<ApprovalListResponse>(
      `/approvals${status ? `?status=${encodeURIComponent(status)}` : ""}`
    ),

  getApproval: (approvalId: string) =>
    apiRequest<ApprovalRequest>(
      `/approvals/${encodeURIComponent(approvalId)}`
    ),

  approveRequest: (approvalId: string, reviewer = "local-admin") =>
    apiRequest<ApprovalActionResponse>(
      `/approvals/${encodeURIComponent(approvalId)}/approve`,
      {
        method: "POST",
        body: JSON.stringify({ reviewer }),
      }
    ),

  rejectRequest: (
    approvalId: string,
    reviewer = "local-admin",
    reason = "Rejected by human reviewer."
  ) =>
    apiRequest<ApprovalActionResponse>(
      `/approvals/${encodeURIComponent(approvalId)}/reject`,
      {
        method: "POST",
        body: JSON.stringify({ reviewer, reason }),
      }
    ),
};
