import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Activity,
  Ban,
  CheckCircle2,
  Clock,
  Download,
  Search,
  ShieldAlert,
  Terminal,
  X,
} from "lucide-react";
import MetricCard from "../components/MetricCard";
import StatusBadge from "../components/StatusBadge";
import {
  downloadAuditCsv,
  fetchAuditEventDetail,
  fetchAuditEvents,
  fetchAuditStats,
  fetchRelatedAuditEvents,
} from "../services/auditService";

const PAGE_SIZE = 15;

const CATEGORY_OPTIONS = [
  { value: "ALL", label: "All Events" },
  { value: "AI_ASSISTANT", label: "AI Assistant" },
  { value: "SECURITY", label: "Security Events" },
  { value: "TOOL_ACTIONS", label: "Tool Actions" },
  { value: "APPROVAL", label: "Approvals" },
  { value: "EXECUTION", label: "Execution" },
  { value: "SIMULATOR", label: "Attack Simulator" },
  { value: "SYSTEM", label: "System Events" },
];

const SEVERITY_OPTIONS = [
  { value: "ALL", label: "All Severities" },
  { value: "CRITICAL", label: "Critical" },
  { value: "HIGH", label: "High" },
  { value: "MEDIUM", label: "Medium" },
  { value: "LOW", label: "Low" },
  { value: "INFO", label: "Info" },
];

const DECISION_OPTIONS = [
  { value: "ALL", label: "All Decisions" },
  { value: "ALLOW", label: "Allowed" },
  { value: "BLOCK", label: "Blocked" },
  { value: "APPROVAL_REQUIRED", label: "Approval Required" },
  { value: "NOT_APPLICABLE", label: "Not Applicable" },
];

const DATE_OPTIONS = [
  { value: "today", label: "Today" },
  { value: "24h", label: "Last 24 Hours" },
  { value: "7d", label: "Last 7 Days" },
  { value: "30d", label: "Last 30 Days" },
  { value: "all", label: "All Time" },
  { value: "custom", label: "Custom Range" },
];

function formatLocalTimestamp(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

export default function AuditTrail() {
  const [searchParams] = useSearchParams();
  const [search, setSearch] = useState(() => searchParams.get("search") || "");
  const [category, setCategory] = useState(
    () => (searchParams.get("category") || "ALL").toUpperCase()
  );
  const [severity, setSeverity] = useState(
    () => (searchParams.get("severity") || "ALL").toUpperCase()
  );
  const [decision, setDecision] = useState(
    () => (searchParams.get("decision") || "ALL").toUpperCase()
  );
  const [dateRange, setDateRange] = useState(
    () => searchParams.get("range") || "24h"
  );
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [page, setPage] = useState(0);

  const [stats, setStats] = useState({
    total_events: 0,
    critical_events: 0,
    high_severity_events: 0,
    blocked_actions: 0,
    pending_approvals: 0,
    successful_executions: 0,
  });
  const [events, setEvents] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState("");
  const [exporting, setExporting] = useState(false);

  const [selectedEventId, setSelectedEventId] = useState(
    () => searchParams.get("event") || null
  );
  const [detail, setDetail] = useState(null);
  const [related, setRelated] = useState([]);
  const [loadingDetail, setLoadingDetail] = useState(false);

  useEffect(() => {
    const qSearch = searchParams.get("search");
    const qCategory = searchParams.get("category");
    const qSeverity = searchParams.get("severity");
    const qDecision = searchParams.get("decision");
    const qRange = searchParams.get("range");
    const qEvent = searchParams.get("event");

    if (
      qSearch !== null ||
      qCategory !== null ||
      qSeverity !== null ||
      qDecision !== null ||
      qRange !== null ||
      qEvent !== null
    ) {
      setSearch(qSearch || "");
      setCategory((qCategory || "ALL").toUpperCase());
      setSeverity((qSeverity || "ALL").toUpperCase());
      setDecision((qDecision || "ALL").toUpperCase());
      setDateRange(qRange || "all");
      setPage(0);
      if (qEvent) {
        setSelectedEventId(qEvent);
      }
    }
  }, [searchParams]);

  const buildFilterArgs = useCallback(
    () => ({
      search,
      category,
      severity,
      decision,
      dateRange,
      startDate,
      endDate,
      limit: PAGE_SIZE,
      offset: page * PAGE_SIZE,
    }),
    [search, category, severity, decision, dateRange, startDate, endDate, page]
  );

  const loadAuditData = useCallback(async () => {
    setLoading(true);
    setErrorMsg("");
    try {
      const [eventsRes, statsRes] = await Promise.all([
        fetchAuditEvents(buildFilterArgs()),
        fetchAuditStats(),
      ]);
      setEvents(eventsRes?.events || []);
      setTotal(eventsRes?.total || 0);
      setStats(statsRes || {});
    } catch (err) {
      setErrorMsg(
        err.response?.data?.detail || "Failed to load Audit Trail events from backend."
      );
    } finally {
      setLoading(false);
    }
  }, [buildFilterArgs]);

  useEffect(() => {
    loadAuditData();
  }, [loadAuditData]);

  useEffect(() => {
    if (!selectedEventId) {
      setDetail(null);
      setRelated([]);
      return;
    }
    let active = true;
    setLoadingDetail(true);
    Promise.all([
      fetchAuditEventDetail(selectedEventId),
      fetchRelatedAuditEvents(selectedEventId),
    ])
      .then(([det, rel]) => {
        if (!active) return;
        setDetail(det);
        setRelated(rel?.events || []);
      })
      .catch(() => {
        if (active) setDetail(null);
      })
      .finally(() => {
        if (active) setLoadingDetail(false);
      });
    return () => {
      active = false;
    };
  }, [selectedEventId]);

  const handleExportCsv = async () => {
    setExporting(true);
    setErrorMsg("");
    try {
      const blob = await downloadAuditCsv(buildFilterArgs());
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "gatewise_audit_trail.csv";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setErrorMsg(err.response?.data?.detail || "CSV export failed.");
    } finally {
      setExporting(false);
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Audit Trail</h1>
          <p className="page-subtitle">Complete history of security events</p>
        </div>

        <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          <select
            className="select-control"
            value={dateRange}
            onChange={(e) => {
              setDateRange(e.target.value);
              setPage(0);
            }}
            aria-label="Select audit time range"
          >
            {DATE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <button
            type="button"
            className="btn btn-primary"
            onClick={handleExportCsv}
            disabled={exporting}
          >
            <Download size={15} />
            <span>{exporting ? "Exporting..." : "Export CSV"}</span>
          </button>
        </div>
      </div>

      <div className="audit-stats-grid">
        <MetricCard
          icon={Activity}
          iconColor="blue"
          value={String(stats.total_events ?? 0)}
          title="Total Events"
        />
        <MetricCard
          icon={ShieldAlert}
          iconColor="red"
          value={String(stats.critical_events ?? 0)}
          title="Critical Events"
        />
        <MetricCard
          icon={Ban}
          iconColor="red"
          value={String(stats.blocked_actions ?? 0)}
          title="Blocked Actions"
        />
        <MetricCard
          icon={Clock}
          iconColor="orange"
          value={String(stats.pending_approvals ?? 0)}
          title="Pending Approvals"
        />
        <MetricCard
          icon={CheckCircle2}
          iconColor="green"
          value={String(stats.successful_executions ?? 0)}
          title="Successful Executions"
        />
      </div>

      <div className="audit-filters-bar">
        <div className="audit-search-wrap">
          <Search size={15} className="header-search-icon" />
          <input
            type="text"
            className="header-search-input"
            style={{ backgroundColor: "#ffffff" }}
            placeholder="Search event ID, description, tool name, or action ID..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
            aria-label="Search audit events"
          />
        </div>

        <select
          className="select-control"
          value={category}
          onChange={(e) => {
            setCategory(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by category"
        >
          {CATEGORY_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          className="select-control"
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by severity"
        >
          {SEVERITY_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          className="select-control"
          value={decision}
          onChange={(e) => {
            setDecision(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by decision"
        >
          {DECISION_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {dateRange === "custom" ? (
        <div className="audit-filters-bar">
          <label className="form-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span>From:</span>
            <input
              type="date"
              className="text-input"
              value={startDate}
              onChange={(e) => {
                setStartDate(e.target.value);
                setPage(0);
              }}
            />
          </label>
          <label className="form-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span>To:</span>
            <input
              type="date"
              className="text-input"
              value={endDate}
              onChange={(e) => {
                setEndDate(e.target.value);
                setPage(0);
              }}
            />
          </label>
        </div>
      ) : null}

      {errorMsg ? (
        <div className="ai-error-banner" role="alert">
          <span>{errorMsg}</span>
        </div>
      ) : null}

      <div className={`audit-workspace ${selectedEventId ? "with-detail" : ""}`}>
        <div className="card table-card">
          <table className="audit-table">
            <thead>
              <tr>
                <th>Event ID</th>
                <th>Timestamp</th>
                <th>Event Type</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Actor / Source</th>
                <th>Tool</th>
                <th>Risk</th>
                <th>Decision</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={10} style={{ textAlign: "center", color: "#77849A", padding: 24 }}>
                    Loading audit trail...
                  </td>
                </tr>
              ) : events.length === 0 ? (
                <tr>
                  <td colSpan={10} style={{ textAlign: "center", color: "#77849A", padding: 24 }}>
                    No audit events match the selected filters.
                  </td>
                </tr>
              ) : (
                events.map((row) => {
                  const evKey = row.event_uid || String(row.id);
                  const isSelected = selectedEventId === evKey;
                  return (
                    <tr
                      key={row.id}
                      className={`audit-row-clickable ${isSelected ? "selected" : ""}`}
                      onClick={() => setSelectedEventId(evKey)}
                    >
                      <td style={{ fontFamily: "monospace", fontSize: 12 }}>{evKey}</td>
                      <td style={{ whiteSpace: "nowrap" }}>{formatLocalTimestamp(row.created_at)}</td>
                      <td style={{ fontWeight: 600 }}>{row.event_type}</td>
                      <td>{row.event_category}</td>
                      <td>
                        <StatusBadge status={row.severity} />
                      </td>
                      <td>{row.source || "-"}</td>
                      <td>{row.tool_name || "-"}</td>
                      <td>{row.risk_score !== null && row.risk_score !== undefined ? row.risk_score : "-"}</td>
                      <td>
                        <StatusBadge status={row.decision} />
                      </td>
                      <td>
                        <StatusBadge status={row.execution_status} />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>

          <div className="audit-pagination">
            <span>
              Showing {events.length} of {total} event(s) • Page {page + 1} of {totalPages}
            </span>
            <div style={{ display: "flex", gap: 8 }}>
              <button
                type="button"
                className="select-control"
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
              >
                Previous
              </button>
              <button
                type="button"
                className="select-control"
                disabled={page + 1 >= totalPages}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        </div>

        {selectedEventId ? (
          <aside className="card approval-detail-card">
            <div className="sim-result-header" style={{ marginTop: 0 }}>
              <span className="panel-title" style={{ fontSize: 14 }}>
                <Terminal size={16} color="#2865B9" />
                <span>Event Details</span>
              </span>
              <button
                type="button"
                className="header-icon-btn"
                onClick={() => setSelectedEventId(null)}
                aria-label="Close event details"
              >
                <X size={16} />
              </button>
            </div>

            {loadingDetail ? (
              <div style={{ color: "#77849A", fontSize: 13 }}>Loading event details...</div>
            ) : !detail ? (
              <div style={{ color: "#77849A", fontSize: 13 }}>Event details unavailable.</div>
            ) : (
              <div>
                <div className="sim-result-grid">
                  <div>
                    <div className="sim-result-label">Full Event ID</div>
                    <div className="sim-result-value" style={{ fontFamily: "monospace" }}>
                      {detail.event_uid}
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Timestamp</div>
                    <div className="sim-result-value">{formatLocalTimestamp(detail.created_at)}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Event Type</div>
                    <div className="sim-result-value">{detail.event_type}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Severity</div>
                    <div className="sim-result-value">
                      <StatusBadge status={detail.severity} />
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Source</div>
                    <div className="sim-result-value">{detail.source || "-"}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Security Decision</div>
                    <div className="sim-result-value">
                      <StatusBadge status={detail.decision} />
                    </div>
                  </div>
                  <div>
                    <div className="sim-result-label">Action ID</div>
                    <div className="sim-result-value">{detail.action_id ?? "-"}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Approval ID</div>
                    <div className="sim-result-value">{detail.approval_id ?? "-"}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Conversation ID</div>
                    <div className="sim-result-value">{detail.conversation_id ?? "-"}</div>
                  </div>
                  <div>
                    <div className="sim-result-label">Risk Score</div>
                    <div className="sim-result-value">
                      {detail.risk_score !== null && detail.risk_score !== undefined
                        ? `${detail.risk_score}/100`
                        : "-"}
                    </div>
                  </div>
                </div>

                <div className="approval-detail-section">
                  <div className="sim-result-label">Description / Decision Reason</div>
                  <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                    {detail.details || "-"}
                  </div>
                </div>

                {detail.metadata && Object.keys(detail.metadata).length > 0 ? (
                  <div className="approval-detail-section">
                    <div className="sim-result-label">Safe Metadata</div>
                    <pre className="sim-code-block">
                      {JSON.stringify(detail.metadata, null, 2)}
                    </pre>
                  </div>
                ) : null}

                {related.length > 0 ? (
                  <div className="approval-detail-section">
                    <div className="sim-result-label">
                      Correlated Event History ({related.length})
                    </div>
                    <div className="approval-history-list">
                      {related.map((ev) => (
                        <div key={ev.id} className="approval-history-row">
                          <div style={{ display: "flex", justifyContent: "space-between", fontWeight: 600 }}>
                            <span>{ev.event_type}</span>
                            <span style={{ color: "#77849A", fontWeight: 500 }}>
                              {formatLocalTimestamp(ev.created_at)}
                            </span>
                          </div>
                          {ev.details ? (
                            <div style={{ color: "#5b6b84", marginTop: 2 }}>{ev.details}</div>
                          ) : null}
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>
            )}
          </aside>
        ) : null}
      </div>
    </div>
  );
}
