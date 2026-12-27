
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Fingerprint,
  ShieldCheck,
  Database,
  GitBranch,
  Search,
  RefreshCw,
  Download,
  Clock3,
  FileSearch,
  LockKeyhole,
  CircleAlert,
} from "lucide-react";

import { api } from "../services/api";
import type {
  SecurityEvent,
  IntegrityReport,
} from "../services/api";

import "./ForensicCenter.css";

function formatDate(value: string) {
  return new Date(value).toLocaleString();
}

function hashVersion(event: SecurityEvent) {
  if (!event.event_hash) return "Legacy — Unverified";
  if (event.hash_version === null) return "SHA-256 V1";
  if (event.hash_version === 2) return "SHA-256 V2";
  return "Unknown hash version";
}

function executionLabel(event: SecurityEvent) {
  if (event.executed) return "Executed";

  if (
    event.approval_status === "FAILED" &&
    event.reason.includes("interrupted")
  ) {
    return "Execution outcome unknown";
  }

  return "Not executed";
}

function eventLabel(event: SecurityEvent) {
  return event.approval_status ?? event.decision;
}

export default function ForensicCenter() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [integrity, setIntegrity] =
    useState<IntegrityReport | null>(null);

  const [selected, setSelected] =
    useState<SecurityEvent | null>(null);

  const [relatedResult, setRelatedResult] = useState<{
    selection: SecurityEvent;
    events: SecurityEvent[];
    error: string;
  } | null>(null);

  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("ALL");

  const [loading, setLoading] = useState(true);


  const [error, setError] = useState("");


  const loadEvidence = useCallback(async () => {
    setLoading(true);
    setError("");
    setIntegrity(null);

    try {
      const [eventResponse, integrityResponse] =
        await Promise.all([
          api.getEvents(500),
          api.getIntegrity(),
        ]);

      setEvents(eventResponse.events);
      setIntegrity(integrityResponse);

      setSelected((previous) =>
        eventResponse.events.find(
          (event) => event.event_id === previous?.event_id
        ) ?? eventResponse.events[0] ?? null
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to retrieve forensic evidence."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadEvidence();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadEvidence]);

  useEffect(() => {
    if (!selected?.approval_id) return;

    let cancelled = false;
    const selection = selected;

    api.getApprovalEvents(selection.approval_id!, 500)
      .then((response) => {
        if (cancelled) return;

        const evidence = [...response.events].reverse();

        const validCorrelation =
          evidence.some(
            (event) => event.event_id === selection.event_id
          ) &&
          evidence.every(
            (event) => event.approval_id === selection.approval_id
          );

        setRelatedResult({
          selection,
          events: validCorrelation ? evidence : [],
          error: validCorrelation
            ? ""
            : "Related evidence does not match the selected record.",
        });
      })
      .catch((err: unknown) => {
        if (cancelled) return;

        setRelatedResult({
          selection,
          events: [],
          error:
            err instanceof Error
              ? err.message
              : "Unable to retrieve related evidence.",
        });
      });

    return () => {
      cancelled = true;
    };
  }, [selected]);

  const currentRelatedResult =
    relatedResult?.selection === selected
      ? relatedResult
      : null;

  const relatedEvents = !selected
    ? []
    : !selected.approval_id
      ? [selected]
      : currentRelatedResult?.events ?? [];

  const relatedLoading =
    !!selected?.approval_id && !currentRelatedResult;

  const relatedError =
    selected?.approval_id
      ? currentRelatedResult?.error ?? ""
      : "";


  const filteredEvents = useMemo(() => {
    const query = search.trim().toLowerCase();

    return events.filter((event) => {
      const matchesSearch = [
        event.event_id,
        event.agent_id,
        event.tool_name,
        event.operation,
        event.resource,
        event.approval_id,
        event.reviewer,
        event.reason,
      ].some((value) =>
        String(value ?? "").toLowerCase().includes(query)
      );

      const matchesFilter =
        filter === "ALL" ||
        (filter === "CORRELATED" && !!event.approval_id) ||
        (filter === "V2" && event.hash_version === 2) ||
        (filter === "LEGACY" && !event.event_hash) ||
        event.decision === filter ||
        event.approval_status === filter;

      return matchesSearch && matchesFilter;
    });
  }, [events, search, filter]);

  const correlatedCount = events.filter(
    (event) => event.approval_id
  ).length;

  const versionTwoCount = events.filter(
    (event) => event.hash_version === 2
  ).length;

  function exportEvidence() {
    if (
      !selected ||
      loading ||
      error ||
      relatedLoading ||
      relatedError ||
      relatedEvents.length === 0 ||
      !relatedEvents.some(
        (event) => event.event_id === selected.event_id
      ) ||
      relatedEvents.some(
        (event) => event.approval_id !== selected.approval_id
      )
    ) return;

    const evidence = {
      platform: "AEGISGATE",
      export_type: "forensic_investigation",
      exported_at: new Date().toISOString(),
      selected_event: selected,
      approval_id: selected.approval_id,
      related_events: relatedEvents,
      integrity_report: integrity,
      integrity_scope: "Global audit chain at last verification",
      notice:
        "Investigation export, not an independently signed evidence package.",
    };

    const blob = new Blob(
      [JSON.stringify(evidence, null, 2)],
      { type: "application/json" }
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download =
      `aegisgate-evidence-${selected.event_id}.json`;

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="fc-page">
      <section className="fc-hero">
        <div>
          <div className="fc-eyebrow">
            <Fingerprint size={16} />
            DIGITAL FORENSICS / EVIDENCE INTELLIGENCE
          </div>

          <h2>Forensic Investigation Center</h2>

          <p>
            Investigate security decisions, correlate approval
            lifecycles and inspect cryptographic evidence.
          </p>
        </div>

        <button
          className="fc-button"
          onClick={() => void loadEvidence()}
          disabled={loading}
        >
          <RefreshCw
            size={16}
            className={loading ? "spin" : ""}
          />
          {loading ? "Retrieving..." : "Refresh Evidence"}
        </button>
      </section>

      {error && (
        <div className="fc-error">
          <CircleAlert size={18} />
          {error}
        </div>
      )}

      <section className="fc-metrics">
        <article className="fc-metric">
          <Database size={21} />
          <span>LOADED EVIDENCE</span>
          <strong>{events.length}</strong>
          <small>Latest 500 records maximum</small>
        </article>

        <article className="fc-metric fc-purple">
          <GitBranch size={21} />
          <span>CORRELATED RECORDS</span>
          <strong>{correlatedCount}</strong>
          <small>Records linked to approvals</small>
        </article>

        <article className="fc-metric">
          <Fingerprint size={21} />
          <span>VERSION 2 EVIDENCE</span>
          <strong>{versionTwoCount}</strong>
          <small>Loaded records using V2 hashes</small>
        </article>

        <article className="fc-metric fc-green">
          <ShieldCheck size={21} />
          <span>GLOBAL CHAIN INTEGRITY</span>

          <strong
            className={
              integrity?.valid === false ? "fc-danger" : ""
            }
          >
            {integrity
              ? integrity.valid
                ? "Valid"
                : "Failed"
              : "Unknown"}
          </strong>

          <small>
            {integrity
              ? `${integrity.checked_events} hashed records checked`
              : "Verification unavailable"}
          </small>
        </article>
      </section>

      <div className="fc-workspace">
        <section className="fc-panel">
          <header className="fc-panel-header">
            <div>
              <h3>
                <FileSearch size={19} />
                Evidence Explorer
              </h3>
              <p>Locate security records for investigation</p>
            </div>

            <span className="fc-count">
              {filteredEvents.length}
            </span>
          </header>

          <div className="fc-search">
            <Search size={17} />

            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search forensic evidence..."
              aria-label="Search forensic evidence"
            />
          </div>

          <select
            className="fc-select"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            aria-label="Filter forensic evidence"
          >
            <option value="ALL">All evidence</option>
            <option value="CORRELATED">Correlated evidence</option>
            <option value="V2">Version 2 evidence</option>
            <option value="LEGACY">Legacy evidence</option>
            <option value="ALLOW">Allowed</option>
            <option value="BLOCK">Blocked</option>
            <option value="PENDING">Pending approval</option>
            <option value="EXECUTED">Executed approvals</option>
            <option value="REJECTED">Rejected approvals</option>
            <option value="FAILED">Failed approvals</option>
          </select>

          <div className="fc-evidence-list">
            {filteredEvents.map((event) => (
              <button
                key={event.event_id}
                className={`fc-evidence-item ${
                  selected?.event_id === event.event_id
                    ? "fc-selected"
                    : ""
                }`}
                onClick={() => setSelected(event)}
              >
                <div className="fc-item-top">
                  <strong>{event.tool_name}</strong>

                  <span
                    className={`fc-status ${eventLabel(event).toLowerCase()}`}
                  >
                    {eventLabel(event).replaceAll("_", " ")}
                  </span>
                </div>

                <span className="fc-item-operation">
                  {event.operation} · {event.agent_id}
                </span>

                <div className="fc-item-bottom">
                  <code>{event.event_id.slice(0, 12)}</code>

                  {event.approval_id && (
                    <GitBranch size={14} />
                  )}
                </div>

                <small>{formatDate(event.timestamp)}</small>
              </button>
            ))}

            {filteredEvents.length === 0 && (
              <div className="fc-empty">
                <Search size={25} />
                {loading
                  ? "Loading evidence..."
                  : "No matching evidence found."}
              </div>
            )}
          </div>
        </section>

        <div className="fc-investigation">
          {selected ? (
            <>
              <section className="fc-panel">
                <header className="fc-panel-header">
                  <div>
                    <h3>
                      <Fingerprint size={19} />
                      Evidence Details
                    </h3>
                    <p>Selected security record</p>
                  </div>

                  <button
                    className="fc-button"
                    onClick={exportEvidence}
                    disabled={
                      loading ||
                      relatedLoading ||
                      !!relatedError ||
                      !!error ||
                      relatedEvents.length === 0
                    }
                  >
                    <Download size={15} />
                    Export JSON
                  </button>
                </header>

                <div className="fc-details">
                  <div className="fc-wide">
                    <span>EVENT ID</span>
                    <strong>{selected.event_id}</strong>
                  </div>

                  <div>
                    <span>AGENT</span>
                    <strong>{selected.agent_id}</strong>
                  </div>

                  <div>
                    <span>TOOL</span>
                    <strong>{selected.tool_name}</strong>
                  </div>

                  <div>
                    <span>OPERATION</span>
                    <strong>{selected.operation}</strong>
                  </div>

                  <div>
                    <span>RESOURCE</span>
                    <strong>
                      {selected.resource ?? "Not specified"}
                    </strong>
                  </div>

                  <div>
                    <span>SECURITY DECISION</span>
                    <strong>
                      {selected.decision.replaceAll("_", " ")}
                    </strong>
                  </div>

                  <div>
                    <span>EXECUTION</span>
                    <strong>{executionLabel(selected)}</strong>
                  </div>

                  <div>
                    <span>APPROVAL STATUS</span>
                    <strong>
                      {selected.approval_status ?? "Not recorded"}
                    </strong>
                  </div>

                  <div>
                    <span>RECORDED REVIEWER</span>
                    <strong>
                      {selected.reviewer ?? "Not recorded"}
                    </strong>
                  </div>

                  <div className="fc-wide">
                    <span>APPROVAL ID</span>
                    <strong>
                      {selected.approval_id ?? "Not correlated"}
                    </strong>
                  </div>

                  <div className="fc-wide">
                    <span>DECISION REASON</span>
                    <strong>{selected.reason}</strong>
                  </div>

                  <div className="fc-wide">
                    <span>TIMESTAMP</span>
                    <strong>
                      {formatDate(selected.timestamp)}
                    </strong>
                  </div>
                </div>
              </section>

              <section className="fc-panel">
                <header className="fc-panel-header">
                  <div>
                    <h3>
                      <GitBranch size={19} />
                      Investigation Timeline
                    </h3>
                    <p>
                      {selected.approval_id
                        ? "Related approval evidence in chronological order"
                        : "Standalone security event"}
                    </p>
                  </div>
                </header>

                {relatedLoading && (
                  <p className="fc-muted">
                    Retrieving related evidence...
                  </p>
                )}

                {relatedError && (
                  <div className="fc-error">{relatedError}</div>
                )}

                {!relatedLoading && !relatedError &&
                  relatedEvents.length === 0 && (
                    <p className="fc-muted">
                      No related evidence returned.
                    </p>
                  )}

                <div className="fc-timeline">
                  {relatedEvents.map((event) => (
                    <article
                      className="fc-timeline-item"
                      key={event.event_id}
                    >
                      <div className="fc-timeline-dot" />

                      <div className="fc-timeline-top">
                        <span
                          className={`fc-status ${eventLabel(event).toLowerCase()}`}
                        >
                          {eventLabel(event).replaceAll("_", " ")}
                        </span>

                        <small>
                          <Clock3 size={13} />
                          {formatDate(event.timestamp)}
                        </small>
                      </div>

                      <strong>
                        {event.tool_name} / {event.operation}
                      </strong>

                      <p>{event.reason}</p>

                      <small>
                        Reviewer: {event.reviewer ?? "Not recorded"}
                      </small>

                      <small>{executionLabel(event)}</small>

                      <code>{event.event_id}</code>
                    </article>
                  ))}
                </div>
              </section>

              <section className="fc-panel">
                <header className="fc-panel-header">
                  <div>
                    <h3>
                      <LockKeyhole size={19} />
                      Cryptographic Evidence
                    </h3>
                    <p>{hashVersion(selected)}</p>
                  </div>
                </header>

                <div className="fc-hash">
                  <span>PREVIOUS HASH</span>
                  <code>
                    {selected.previous_hash ?? "Not available"}
                  </code>
                </div>

                <div className="fc-hash">
                  <span>EVENT HASH</span>
                  <code>
                    {selected.event_hash ?? "Not available"}
                  </code>
                </div>

                <div className="fc-integrity-note">
                  {integrity?.reason ??
                    "Global integrity verification unavailable."}

                  {integrity && (
                    <p>
                      V1: {integrity.version_1_events} ·
                      V2: {integrity.version_2_events} ·
                      Unverified legacy: {integrity.legacy_events}
                    </p>
                  )}
                </div>
              </section>
            </>
          ) : (
            <section className="fc-panel fc-empty">
              <Fingerprint size={36} />
              Select an evidence record to investigate.
            </section>
          )}
        </div>
      </div>

      <footer className="fc-footer">
        AEGISGATE · Digital Forensics Module ·
        Recorded reviewer identities are not authenticated.
        Hash-chain verification is not an external integrity anchor.
      </footer>
    </div>
  );
}
