import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Ban,
  Check,
  CheckCircle2,
  Clock,
  Search,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import MetricCard from "../components/MetricCard";
import StatusBadge from "../components/StatusBadge";
import {
  approveRequest,
  fetchApprovalDetail,
  fetchApprovalHistory,
  fetchApprovals,
  fetchApprovalStats,
  rejectRequest,
} from "../services/approvalService";

const FILTER_OPTIONS = [
  { value: "ALL_REQUESTS", label: "All Requests" },
  { value: "PENDING", label: "Pending" },
  { value: "APPROVED", label: "Approved" },
  { value: "REJECTED", label: "Rejected" },
  { value: "EXECUTED", label: "Executed" },
  { value: "RISK_HIGH", label: "High Risk" },
  { value: "RISK_CRITICAL", label: "Critical Risk" },
];

function formatDateTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

export default function ApprovalCenter() {
  const [filterOption, setFilterOption] = useState("ALL_REQUESTS");
  const [searchTerm, setSearchTerm] = useState("");
  const [approvals, setApprovals] = useState([]);
  const [stats, setStats] = useState({
    pending_count: 0,
    approved_count: 0,
    rejected_count: 0,
    executed_count: 0,
    high_risk_pending_count: 0,
    total_count: 0,
  });

  const [selectedId, setSelectedId] = useState(null);
  const [selectedDetail, setSelectedDetail] = useState(null);
  const [historyEvents, setHistoryEvents] = useState([]);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [comment, setComment] = useState("");
  const [confirmAction, setConfirmAction] = useState(null); // "approve" | "reject" | null
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState({ type: "", text: "" });

  const buildQueryParams = useCallback(() => {
    const params = { search: searchTerm };
    if (filterOption === "RISK_HIGH") {
      params.riskLevel = "HIGH";
    } else if (filterOption === "RISK_CRITICAL") {
      params.riskLevel = "CRITICAL";
    } else if (filterOption !== "ALL_REQUESTS") {
      params.status = filterOption;
    }
    return params;
  }, [filterOption, searchTerm]);

  const loadData = useCallback(async () => {
    setLoadingList(true);
    try {
      const [listData, statsData] = await Promise.all([
        fetchApprovals(buildQueryParams()),
        fetchApprovalStats(),
      ]);
      const items = listData?.items || [];
      setApprovals(items);
      setStats(statsData || {});

      setSelectedId((prevSelected) => {
        if (prevSelected && items.some((i) => i.id === prevSelected)) {
          return prevSelected;
        }
        return items.length > 0 ? items[0].id : null;
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Failed to load approval requests.",
      });
    } finally {
      setLoadingList(false);
    }
  }, [buildQueryParams]);

  const loadDetailAndHistory = useCallback(async (approvalId) => {
    if (!approvalId) {
      setSelectedDetail(null);
      setHistoryEvents([]);
      return;
    }
    setLoadingDetail(true);
    try {
      const [detail, hist] = await Promise.all([
        fetchApprovalDetail(approvalId),
        fetchApprovalHistory(approvalId),
      ]);
      setSelectedDetail(detail);
      setHistoryEvents(hist?.events || []);
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Unable to load approval request details.",
      });
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  useEffect(() => {
    setConfirmAction(null);
    setComment("");
    loadDetailAndHistory(selectedId);
  }, [selectedId, loadDetailAndHistory]);

  const handleConfirmDecision = async () => {
    if (!selectedDetail || !confirmAction || submitting) return;
    setSubmitting(true);
    setFeedback({ type: "", text: "" });

    try {
      const fn = confirmAction === "approve" ? approveRequest : rejectRequest;
      const result = await fn(selectedDetail.id, comment);
      setSelectedDetail(result.approval);
      setFeedback({ type: "success", text: result.message });
      setConfirmAction(null);
      setComment("");
      await loadData();
      await loadDetailAndHistory(selectedDetail.id);
    } catch (err) {
      setFeedback({
        type: "error",
        text: err.response?.data?.detail || "Approval decision failed.",
      });
      setConfirmAction(null);
      await loadData();
      await loadDetailAndHistory(selectedDetail.id);
    } finally {
      setSubmitting(false);
    }
  };

  const isPending = selectedDetail?.status === "PENDING";

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Approval Center</h1>
          <p className="page-subtitle">Review and manage pending actions</p>
        </div>

        <button type="button" className="select-control" onClick={loadData}>
          Refresh
        </button>
      </div>

      <div className="metrics-grid">
        <MetricCard
          icon={Clock}
          iconColor="orange"
          value={String(stats.pending_count ?? 0)}
          title="Pending Approvals"
        />
        <MetricCard
          icon={ShieldCheck}
          iconColor="blue"
          value={String(stats.approved_count ?? 0)}
          title="Approved Requests"
        />
        <MetricCard
          icon={Ban}
          iconColor="red"
          value={String(stats.rejected_count ?? 0)}
          title="Rejected Requests"
        />
        <MetricCard
          icon={CheckCircle2}
          iconColor="green"
          value={String(stats.executed_count ?? 0)}
          title="Executed Requests"
        />
      </div>

      <div className="approvals-toolbar">
        <div className="approvals-search-wrap">
          <Search size={15} className="header-search-icon" />
          <input
            type="text"
            className="header-search-input"
            style={{ backgroundColor: "#ffffff" }}
            placeholder="Search by tool name, request ID, or action description..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            aria-label="Search approvals"
          />
        </div>

        <select
          className="select-control"
          value={filterOption}
          onChange={(e) => setFilterOption(e.target.value)}
          aria-label="Filter approval requests"
        >
          {FILTER_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {feedback.text ? (
        <div
          className={feedback.type === "error" ? "ai-error-banner" : "security-pill"}
          style={{ marginBottom: 14, width: "100%", justifyContent: "flex-start" }}
          role="status"
        >
          {feedback.type === "error" ? <AlertTriangle size={15} /> : <CheckCircle2 size={15} />}
          <span>{feedback.text}</span>
        </div>
      ) : null}

      <div className="approvals-workspace">
        <div className="approvals-list">
          {loadingList ? (
            <div className="card" style={{ padding: 20, color: "#77849A", fontSize: 13 }}>
              Loading approval requests...
            </div>
          ) : approvals.length === 0 ? (
            <div className="card" style={{ padding: 24, textAlign: "center", color: "#77849A", fontSize: 13.5 }}>
              No approval requests match the current filters.
            </div>
          ) : (
            approvals.map((req) => {
              const isHighOrCrit = req.risk_level === "HIGH" || req.risk_level === "CRITICAL";
              const isSelected = req.id === selectedId;

              return (
                <div
                  key={req.id}
                  className={`card approval-card approval-card-clickable ${isSelected ? "selected" : ""}`}
                  onClick={() => setSelectedId(req.id)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") setSelectedId(req.id);
                  }}
                >
                  <div className="approval-info">
                    <div className={`approval-icon ${isHighOrCrit ? "high" : "medium"}`}>
                      <AlertTriangle size={19} />
                    </div>

                    <div>
                      <div className="approval-title">
                        {req.tool_name}
                        {req.resource ? `: ${req.resource}` : ""}
                      </div>
                      <div className="approval-meta">
                        <span>ID: #{req.id}</span>
                        {req.request_id ? (
                          <>
                            <span>•</span>
                            <span>Req: {req.request_id.slice(0, 10)}</span>
                          </>
                        ) : null}
                        <span>•</span>
                        <span>By: {req.requested_by}</span>
                        <span>•</span>
                        <span>Score: {req.risk_score}/100</span>
                        <span>•</span>
                        <span>{formatDateTime(req.requested_at)}</span>
                      </div>
                    </div>
                  </div>

                  <div className="approval-actions" style={{ gap: 8 }}>
                    <StatusBadge status={req.risk_level} />
                    <StatusBadge status={req.status} />
                  </div>
                </div>
              );
            })
          )}
        </div>

        <aside className="card approval-detail-card">
          {loadingDetail ? (
            <div style={{ color: "#77849A", fontSize: 13 }}>Loading request details...</div>
          ) : !selectedDetail ? (
            <div style={{ color: "#77849A", fontSize: 13.5 }}>
              Select an approval request to inspect full security details and take action.
            </div>
          ) : (
            <div>
              <div className="sim-result-header" style={{ marginTop: 0 }}>
                <span className="panel-title" style={{ fontSize: 14 }}>
                  <Terminal size={16} color="#2865B9" />
                  <span>Approval #{selectedDetail.id} Details</span>
                </span>
                <StatusBadge status={selectedDetail.status} />
              </div>

              <div className="sim-result-grid">
                <div>
                  <div className="sim-result-label">Request ID</div>
                  <div className="sim-result-value">{selectedDetail.request_id || "-"}</div>
                </div>
                <div>
                  <div className="sim-result-label">Tool Name</div>
                  <div className="sim-result-value">{selectedDetail.tool_name}</div>
                </div>
                <div>
                  <div className="sim-result-label">Risk Score &amp; Level</div>
                  <div className="sim-result-value" style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <span>{selectedDetail.risk_score}/100</span>
                    <StatusBadge status={selectedDetail.risk_level} />
                  </div>
                </div>
                <div>
                  <div className="sim-result-label">Submitted At</div>
                  <div className="sim-result-value">{formatDateTime(selectedDetail.requested_at)}</div>
                </div>
              </div>

              <div className="approval-detail-section">
                <div className="sim-result-label">Proposed Arguments</div>
                <pre className="sim-code-block">
                  {JSON.stringify(selectedDetail.arguments, null, 2)}
                </pre>
              </div>

              {selectedDetail.user_message ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">User Request Context</div>
                  <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                    {selectedDetail.user_message}
                  </div>
                </div>
              ) : null}

              {selectedDetail.ai_explanation ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">AI Explanation</div>
                  <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                    {selectedDetail.ai_explanation}
                  </div>
                </div>
              ) : null}

              <div className="approval-detail-section">
                <div className="sim-result-label">Security Decision Reason</div>
                <div className="sim-result-value" style={{ fontSize: 12.5 }}>
                  {selectedDetail.decision_reason || "-"}
                </div>
              </div>

              <div className="approval-detail-section sim-result-grid">
                <div>
                  <div className="sim-result-label">Prompt Injection Findings</div>
                  <div className="sim-result-value" style={{ fontSize: 12 }}>
                    {selectedDetail.injection_findings?.is_suspicious
                      ? `${selectedDetail.injection_findings.severity}: ${(selectedDetail.injection_findings.matched_patterns || []).join(", ")}`
                      : "None detected"}
                  </div>
                </div>
                <div>
                  <div className="sim-result-label">Policy Evaluation</div>
                  <div className="sim-result-value" style={{ fontSize: 12 }}>
                    {selectedDetail.policy_evaluation?.policy_decision || "APPROVAL_REQUIRED"}
                  </div>
                </div>
              </div>

              {selectedDetail.execution_result ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">Execution Result</div>
                  <pre className="sim-code-block">
                    {JSON.stringify(selectedDetail.execution_result, null, 2)}
                  </pre>
                </div>
              ) : null}

              {selectedDetail.execution_error ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">Execution Error</div>
                  <div className="ai-error-banner" style={{ marginBottom: 0 }}>
                    {selectedDetail.execution_error}
                  </div>
                </div>
              ) : null}

              <div className="approval-detail-section">
                <div className="form-field">
                  <label className="form-label" htmlFor="reviewer-comment">
                    Reviewer Comment (Optional)
                  </label>
                  <input
                    id="reviewer-comment"
                    type="text"
                    className="text-input"
                    placeholder={
                      isPending
                        ? "Add justification for approval or rejection..."
                        : selectedDetail.reviewer_comment || "No comment recorded"
                    }
                    value={isPending ? comment : selectedDetail.reviewer_comment || ""}
                    onChange={(e) => setComment(e.target.value)}
                    disabled={!isPending || submitting}
                  />
                </div>

                {confirmAction && isPending ? (
                  <div className="approval-confirm-box">
                    <div style={{ fontWeight: 600, marginBottom: 8 }}>
                      {confirmAction === "approve"
                        ? "Confirm approval? GATEWISE will revalidate policies and execute via the trusted mock executor."
                        : "Confirm permanent rejection? This action will never be executed."}
                    </div>
                    <div style={{ display: "flex", gap: 8 }}>
                      <button
                        type="button"
                        className={confirmAction === "approve" ? "btn btn-approve" : "btn btn-reject"}
                        onClick={handleConfirmDecision}
                        disabled={submitting}
                      >
                        {submitting
                          ? "Processing..."
                          : confirmAction === "approve"
                          ? "Confirm Approve"
                          : "Confirm Reject"}
                      </button>
                      <button
                        type="button"
                        className="select-control"
                        onClick={() => setConfirmAction(null)}
                        disabled={submitting}
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="approval-actions" style={{ marginTop: 12 }}>
                    <button
                      type="button"
                      className="btn btn-approve"
                      disabled={!isPending || submitting}
                      onClick={() => setConfirmAction("approve")}
                    >
                      <Check size={15} />
                      <span>Approve</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-reject"
                      disabled={!isPending || submitting}
                      onClick={() => setConfirmAction("reject")}
                    >
                      <X size={15} />
                      <span>Reject</span>
                    </button>
                  </div>
                )}
              </div>

              {historyEvents.length > 0 ? (
                <div className="approval-detail-section">
                  <div className="sim-result-label">Decision &amp; Audit History</div>
                  <div className="approval-history-list">
                    {historyEvents.map((ev) => (
                      <div key={ev.id} className="approval-history-row">
                        <div style={{ display: "flex", justifyContent: "space-between", fontWeight: 600 }}>
                          <span>{ev.event_type}</span>
                          <span style={{ color: "#77849A", fontWeight: 500 }}>
                            {formatDateTime(ev.created_at)}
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
      </div>
    </div>
  );
}
