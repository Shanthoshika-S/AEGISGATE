
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import {
  Activity,
  Bot,
  BrainCircuit,
  ShieldAlert,
  ShieldCheck,
  Database,
  RefreshCw,
  Clock3,
  Fingerprint,
  CircleAlert,
  ChevronRight,
  LockKeyhole,
  Info,
  Search,
  Radio,
} from "lucide-react";

import { api } from "../services/api";

import type {
  RiskReport,
  RiskLevel,
} from "../services/api";

import "./RiskIntelligence.css";

const riskColors: Record<RiskLevel, string> = {
  LOW: "#4adea4",
  MODERATE: "#fbbf24",
  HIGH: "#fb7185",
  CRITICAL: "#ef4444",
};

const riskLevels: RiskLevel[] = [
  "CRITICAL",
  "HIGH",
  "MODERATE",
  "LOW",
];

function formatTime(timestamp: string) {
  return new Date(timestamp).toLocaleString();
}

function RiskGauge({
  score,
  level,
}: {
  score: number;
  level: RiskLevel;
}) {
  const circumference = 2 * Math.PI * 65;

  return (
    <div className="ri-gauge">
      <svg
        viewBox="0 0 160 160"
        role="img"
        aria-label={`Risk score ${score} out of 100, ${level}`}
      >
        <circle
          cx="80"
          cy="80"
          r="65"
          fill="none"
          stroke="#24354a"
          strokeWidth="10"
        />

        <circle
          cx="80"
          cy="80"
          r="65"
          fill="none"
          stroke={riskColors[level]}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={
            circumference * (1 - score / 100)
          }
          transform="rotate(-90 80 80)"
          className="ri-gauge-progress"
        />
      </svg>

      <div className="ri-gauge-value">
        <strong style={{ color: riskColors[level] }}>
          {score}
        </strong>
        <span>OUT OF 100</span>
      </div>
    </div>
  );
}

export default function RiskIntelligence() {
  const [report, setReport] =
    useState<RiskReport | null>(null);

  const [selectedId, setSelectedId] = useState("");
  const [search, setSearch] = useState("");

  const [filter, setFilter] =
    useState<RiskLevel | "ALL">("ALL");

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(true);

  const mountedRef = useRef(false);
  const inFlightRef = useRef(false);

  const loadRisks = useCallback(async () => {
    if (inFlightRef.current) return;

    inFlightRef.current = true;
    setLoading(true);

    try {
      const data = await api.getAgentRisks(500);

      if (!mountedRef.current) return;

      setReport(data);
      setError("");

      setSelectedId((current) =>
        data.profiles.some(
          (profile) => profile.agent_id === current
        )
          ? current
          : data.profiles[0]?.agent_id ?? ""
      );
    } catch (err) {
      if (!mountedRef.current) return;

      setError(
        err instanceof Error
          ? err.message
          : "Unable to retrieve risk intelligence."
      );
    } finally {
      inFlightRef.current = false;

      if (mountedRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;

    const timer = window.setTimeout(() => {
      void loadRisks();
    }, 0);

    return () => {
      window.clearTimeout(timer);
      mountedRef.current = false;
    };
  }, [loadRisks]);

  useEffect(() => {
    if (!autoRefresh) return;

    const timer = window.setInterval(() => {
      void loadRisks();
    }, 10000);

    return () => window.clearInterval(timer);
  }, [autoRefresh, loadRisks]);

  const profiles = useMemo(
    () => report?.profiles ?? [],
    [report]
  );

  const filteredProfiles = useMemo(() => {
    const query = search.trim().toLowerCase();

    return profiles.filter((profile) => {
      const matchesSearch =
        profile.agent_id.toLowerCase().includes(query);

      const matchesFilter =
        filter === "ALL" ||
        profile.risk_level === filter;

      return matchesSearch && matchesFilter;
    });
  }, [profiles, search, filter]);

  const selected =
    filteredProfiles.find(
      (profile) => profile.agent_id === selectedId
    ) ?? filteredProfiles[0] ?? null;

  const evidenceIds = useMemo(() => {
    if (!selected) return [];

    return Array.from(
      new Set(
        selected.risk_factors
          .filter((factor) => factor.points > 0)
          .flatMap((factor) => factor.event_ids)
      )
    );
  }, [selected]);

  const metrics = [
    {
      label: "Observed agents",
      value: report?.total_agents ?? "—",
      icon: Bot,
      color: "cyan",
      detail: "Agents within observation scope",
    },
    {
      label: "Average risk score",
      value: report
        ? report.average_risk_score.toFixed(1)
        : "—",
      icon: Activity,
      color: "purple",
      detail: "Mean advisory risk score",
    },
    {
      label: "High-risk agents",
      value: report?.high_risk_agents ?? "—",
      icon: ShieldAlert,
      color: "red",
      detail: "High and critical profiles",
    },
    {
      label: "Analyzed requests",
      value: report?.requests_analyzed ?? "—",
      icon: Database,
      color: "green",
      detail: "Original agent requests",
    },
  ];

  return (
    <div className="ri-page">

      <section className="ri-hero">
        <div className="ri-hero-main">
          <div className="ri-hero-icon">
            <BrainCircuit size={30} />
          </div>

          <div>
            <div className="ri-eyebrow">
              BEHAVIORAL INTELLIGENCE MODULE
            </div>

            <h1>Agent Risk Intelligence</h1>

            <p>
              Explainable risk assessment powered by
              runtime security activity and forensic evidence.
            </p>
          </div>
        </div>

        <div className="ri-hero-actions">
          <button
            className={`ri-button ${
              autoRefresh ? "ri-auto-active" : ""
            }`}
            onClick={() => setAutoRefresh((value) => !value)}
            aria-pressed={autoRefresh}
          >
            <Radio size={15} />
            Auto refresh {autoRefresh ? "ON" : "OFF"}
          </button>

          <button
            className="ri-button"
            onClick={() => void loadRisks()}
            disabled={loading}
          >
            <RefreshCw
              size={15}
              className={loading ? "ri-spinning" : ""}
            />
            Refresh
          </button>
        </div>
      </section>

      {error && (
        <div className="ri-warning" role="alert">
          <CircleAlert size={18} />

          <div>
            <strong>Risk intelligence unavailable</strong>
            <p>{error}</p>

            {report && (
              <p>
                Showing the last successful assessment.
                Displayed information may be outdated.
              </p>
            )}
          </div>
        </div>
      )}

      <section className="ri-metrics">
        {metrics.map((metric) => {
          const Icon = metric.icon;

          return (
            <article
              className={`ri-metric ri-${metric.color}`}
              key={metric.label}
            >
              <div className="ri-metric-icon">
                <Icon size={20} />
              </div>

              <span>{metric.label}</span>
              <strong>{metric.value}</strong>
              <small>{metric.detail}</small>
            </article>
          );
        })}
      </section>

      {report && (
        <>
          <section className="ri-overview">

            <article className="ri-panel">
              <div className="ri-panel-heading">
                <Activity size={19} />
                <h2>Risk distribution</h2>
              </div>

              <div className="ri-distribution-bar">
                {riskLevels.map((level) => (
                  <div
                    key={level}
                    title={`${level}: ${
                      report.risk_distribution[level]
                    } agents`}
                    style={{
                      background: riskColors[level],
                      width: `${
                        report.total_agents
                          ? (
                              report.risk_distribution[level] /
                              report.total_agents
                            ) * 100
                          : 0
                      }%`,
                    }}
                  />
                ))}
              </div>

              <div className="ri-distribution-grid">
                {riskLevels.map((level) => (
                  <button
                    key={level}
                    className={`ri-distribution-item ${
                      filter === level
                        ? "ri-distribution-selected"
                        : ""
                    }`}
                    onClick={() =>
                      setFilter(
                        filter === level ? "ALL" : level
                      )
                    }
                    aria-pressed={filter === level}
                  >
                    <span
                      className="ri-dot"
                      style={{
                        background: riskColors[level],
                      }}
                    />

                    <span>{level}</span>

                    <strong
                      style={{ color: riskColors[level] }}
                    >
                      {report.risk_distribution[level]}
                    </strong>
                  </button>
                ))}
              </div>
            </article>

            <article className="ri-panel">
              <div className="ri-panel-heading">
                <Clock3 size={19} />
                <h2>Assessment scope</h2>
              </div>

              <div className="ri-scope-grid">
                <div>
                  <span>Historical window</span>
                  <strong>
                    {report.history_window_seconds / 3600}h
                  </strong>
                </div>

                <div>
                  <span>Anomaly window</span>
                  <strong>
                    {report.anomaly_window_seconds}s
                  </strong>
                </div>

                <div>
                  <span>Audit records analyzed</span>
                  <strong>
                    {report.audit_records_analyzed}
                  </strong>
                </div>

                <div>
                  <span>Source records</span>
                  <strong>
                    {report.source_records} / {report.record_limit}
                  </strong>
                </div>
              </div>

              <p className="ri-timestamp">
                Generated: {formatTime(report.generated_at)}
              </p>

              {report.record_limit_reached && (
                <p className="ri-limit-warning">
                  Record limit reached. Historical coverage
                  may be incomplete.
                </p>
              )}
            </article>
          </section>

          <section className="ri-workspace">

            <article className="ri-panel ri-ranking">
              <div className="ri-panel-heading">
                <Bot size={19} />
                <h2>Agent risk ranking</h2>
              </div>

              <p className="ri-muted">
                Ranked by advisory risk score.
              </p>

              <div className="ri-search">
                <Search size={16} />
                <input
                  value={search}
                  onChange={(event) =>
                    setSearch(event.target.value)
                  }
                  placeholder="Search agent identity..."
                  aria-label="Search agent identity"
                />
              </div>

              <div className="ri-filters">
                {(["ALL", ...riskLevels] as const).map(
                  (level) => (
                    <button
                      key={level}
                      className={
                        filter === level
                          ? "ri-filter-active"
                          : ""
                      }
                      onClick={() => setFilter(level)}
                      aria-pressed={filter === level}
                    >
                      {level}
                    </button>
                  )
                )}
              </div>

              <div className="ri-agent-list">
                {filteredProfiles.length === 0 && (
                  <div className="ri-empty">
                    No matching agent profiles.
                  </div>
                )}

                {filteredProfiles.map((profile) => (
                  <button
                    key={profile.agent_id}
                    className={`ri-agent-card ${
                      selected?.agent_id === profile.agent_id
                        ? "ri-agent-selected"
                        : ""
                    }`}
                    onClick={() =>
                      setSelectedId(profile.agent_id)
                    }
                    aria-pressed={
                      selected?.agent_id === profile.agent_id
                    }
                  >
                    <div className="ri-agent-top">
                      <div className="ri-agent-icon">
                        <Bot size={21} />
                      </div>

                      <div className="ri-agent-identity">
                        <strong>{profile.agent_id}</strong>

                        <span
                          className={
                            profile.authorized
                              ? "ri-authorized"
                              : "ri-unauthorized"
                          }
                        >
                          {profile.authorized
                            ? "Authorized"
                            : "Unauthorized"}
                        </span>
                      </div>

                      <strong
                        className="ri-agent-score"
                        style={{
                          color: riskColors[profile.risk_level],
                        }}
                      >
                        {profile.risk_score}
                      </strong>

                      <ChevronRight size={16} />
                    </div>

                    <div className="ri-progress">
                      <div
                        style={{
                          width: `${profile.risk_score}%`,
                          background:
                            riskColors[profile.risk_level],
                        }}
                      />
                    </div>

                    <div className="ri-agent-bottom">
                      <span
                        style={{
                          color: riskColors[profile.risk_level],
                        }}
                      >
                        {profile.risk_level} RISK
                      </span>

                      <span>
                        {profile.total_requests} requests
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            </article>

            <article className="ri-panel ri-details">
              {selected ? (
                <>
                  <div className="ri-panel-heading">
                    <BrainCircuit size={19} />
                    <h2>Agent risk assessment</h2>
                  </div>

                  <div className="ri-assessment">
                    <RiskGauge
                      score={selected.risk_score}
                      level={selected.risk_level}
                    />

                    <div className="ri-assessment-info">
                      <span className="ri-eyebrow">
                        SELECTED AGENT
                      </span>

                      <h3>{selected.agent_id}</h3>

                      <strong
                        className="ri-level"
                        style={{
                          color: riskColors[selected.risk_level],
                        }}
                      >
                        {selected.risk_level} RISK
                      </strong>

                      <div className="ri-identity-status">
                        <LockKeyhole size={15} />

                        <span
                          className={
                            selected.authorized
                              ? "ri-authorized"
                              : "ri-unauthorized"
                          }
                        >
                          {selected.authorized
                            ? "Authorized by current policy"
                            : "Unauthorized by current policy"}
                        </span>
                      </div>

                      <small>
                        Last observed:{" "}
                        {formatTime(selected.last_seen)}
                      </small>
                    </div>
                  </div>

                  <div className="ri-request-grid">
                    <div>
                      <span>Allowed</span>
                      <strong className="ri-authorized">
                        {selected.allowed_requests}
                      </strong>
                    </div>

                    <div>
                      <span>Blocked</span>
                      <strong className="ri-unauthorized">
                        {selected.blocked_requests}
                      </strong>
                    </div>

                    <div>
                      <span>Approval required</span>
                      <strong className="ri-amber">
                        {selected.approval_required_requests}
                      </strong>
                    </div>

                    <div>
                      <span>Prohibited</span>
                      <strong className="ri-unauthorized">
                        {selected.prohibited_requests}
                      </strong>
                    </div>
                  </div>

                  <div className="ri-ratio">
                    Blocked request ratio:{" "}
                    <strong>
                      {(selected.blocked_ratio * 100).toFixed(1)}%
                    </strong>
                  </div>

                  <div className="ri-section-heading">
                    <Activity size={17} />
                    <h3>Explainable risk factors</h3>
                  </div>

                  <div className="ri-factor-list">
                    {selected.risk_factors.map((factor) => (
                      <div
                        className="ri-factor"
                        key={factor.factor_id}
                      >
                        <div className="ri-factor-top">
                          <strong>{factor.label}</strong>

                          <span
                            className={
                              factor.points > 0
                                ? "ri-factor-positive"
                                : ""
                            }
                          >
                            +{factor.points} / {factor.max_points}
                          </span>
                        </div>

                        <div className="ri-progress">
                          <div
                            style={{
                              width: `${
                                factor.max_points
                                  ? factor.points /
                                    factor.max_points * 100
                                  : 0
                              }%`,
                              background:
                                factor.points > 0
                                  ? "#b69aff"
                                  : "#24354a",
                            }}
                          />
                        </div>

                        <p>{factor.explanation}</p>

                        {factor.event_ids.length > 0 && (
                          <small>
                            {factor.event_ids.length} associated
                            evidence records
                          </small>
                        )}
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <div className="ri-empty">
                  Select an available agent profile to
                  inspect its risk assessment.
                </div>
              )}
            </article>
          </section>

          {selected && (
            <section className="ri-analysis-grid">
              <article className="ri-panel">
                <div className="ri-panel-heading">
                  <ShieldAlert size={19} />
                  <h2>Behavioral intelligence</h2>
                </div>

                <p className="ri-muted">
                  {selected.active_anomalies} active anomalies
                  for the selected agent.
                </p>

                {selected.anomalies.length === 0 ? (
                  <div className="ri-no-anomalies">
                    <ShieldCheck size={25} />
                    <div>
                      <strong>No active anomalies</strong>
                      <p>
                        No configured anomaly rules triggered
                        within the current monitoring window.
                        Historical risk may still remain.
                      </p>
                    </div>
                  </div>
                ) : (
                  selected.anomalies.map((anomaly) => (
                    <div
                      className="ri-anomaly"
                      key={anomaly.anomaly_type}
                    >
                      <div className="ri-factor-top">
                        <strong>
                          {anomaly.anomaly_type.replaceAll("_", " ")}
                        </strong>

                        <span className="ri-unauthorized">
                          {anomaly.severity}
                        </span>
                      </div>

                      <p>{anomaly.explanation}</p>

                      <small>
                        Observed: {anomaly.count} ·
                        Threshold: {anomaly.threshold}
                      </small>
                    </div>
                  ))
                )}

                <div className="ri-recommendation">
                  <div className="ri-section-heading">
                    <Info size={17} />
                    <h3>Security recommendation</h3>
                  </div>

                  <p>{selected.recommendation}</p>

                  {selected.prohibited_requests > 0 && (
                    <p className="ri-amber">
                      Prohibited operations were observed.
                      Review the supporting evidence regardless
                      of the overall risk classification.
                    </p>
                  )}
                </div>
              </article>

              <article className="ri-panel">
                <div className="ri-panel-heading">
                  <Fingerprint size={19} />
                  <h2>Forensic evidence</h2>
                </div>

                <p className="ri-muted">
                  {evidenceIds.length} unique supporting audit
                  records associated with positive risk factors.
                </p>

                <p className="ri-muted">
                  Copy an event ID and search for it in the
                  Forensic Investigation Center.
                </p>

                <div className="ri-evidence-list">
                  {evidenceIds.length === 0 ? (
                    <div className="ri-empty">
                      No contributing evidence records.
                    </div>
                  ) : (
                    evidenceIds.map((eventId) => (
                      <div
                        className="ri-evidence-item"
                        key={eventId}
                      >
                        <Fingerprint size={15} />
                        <code>{eventId}</code>
                      </div>
                    ))
                  )}
                </div>
              </article>
            </section>
          )}

          <footer className="ri-disclaimer">
            <Info size={19} />

            <div>
              <strong>
                Advisory assessment · Scoring v{report.scoring_version}
              </strong>

              <p>{report.data_scope}</p>

              <p>
                Risk scores are heuristic indicators, not
                probabilities of compromise or proof of safety.
                Assessments use current policy and do not
                automatically restrict agents. Audit integrity
                must be verified separately.
              </p>
            </div>
          </footer>
        </>
      )}

      {!report && loading && (
        <div className="ri-panel ri-empty">
          Loading agent risk intelligence...
        </div>
      )}
    </div>
  );
}
