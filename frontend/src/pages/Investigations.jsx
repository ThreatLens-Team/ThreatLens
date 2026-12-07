import { formatSecurityTimestamp } from "../utils/formatTimestamp";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { investigateClientEvent } from "../services/investigations";
import { getDetectionEvidence } from "../services/detectionEvidence";
import {
  getAssessmentReport,
  saveAssessmentDraft,
  submitAssessmentReport,
} from "../services/assessmentReports";
import "./Investigations.css";

function displayValue(value) {
  return value == null || value === "" ? "Not available" : String(value);
}

function parseAiInvestigation(text) {
  const sections = {
    assessment: [],
    findings: [],
    steps: [],
    limitations: [],
  };

  if (typeof text !== "string" || !text.trim()) {
    return sections;
  }

  let currentSection = "assessment";

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    const plain = line
      .replace(/^#{1,6}\s*/, "")
      .replace(/\*\*/g, "")
      .trim();

    const headingMatch = plain.match(
      /^(?:\d+[.)]\s*)?(assessment|security assessment|investigation assessment|summary|investigation summary|overview|analysis|detection interpretation|risk assessment|key findings|findings|observed facts|observed evidence|supporting evidence|evidence|potential threats?|recommended next steps|recommended investigation steps|recommended analyst checks|recommended analyst actions|recommended actions|recommendations|next steps|suggested actions|action items|limitations|limitations and uncertainty|caveats)(?:\s*:\s*(.*))?$/i
    );

    if (headingMatch) {
      const heading = headingMatch[1].toLowerCase();

      if (
        heading.includes("finding") ||
        heading.includes("fact") ||
        heading.includes("evidence") ||
        heading.includes("threat")
      ) {
        currentSection = "findings";
      } else if (
        heading.includes("recommend") ||
        heading.includes("step") ||
        heading.includes("action")
      ) {
        currentSection = "steps";
      } else if (
        heading.includes("limitation") ||
        heading.includes("caveat")
      ) {
        currentSection = "limitations";
      } else {
        currentSection = "assessment";
      }

      if (headingMatch[2]?.trim()) {
        sections[currentSection].push(headingMatch[2].trim());
      }

      continue;
    }

    const cleaned = plain
      .replace(/^[-*•]\s*/, "")
      .replace(/^\d+[.)]\s*/, "")
      .trim();

    if (cleaned) {
      sections[currentSection].push(cleaned);
    }
  }

  return sections;
}

const EMPTY_DRAFT = {
  draft_assessment: "",
  draft_findings: "",
  draft_recommendations: "",
  analyst_notes: "",
};

function reportStatusLabel(status) {
  const labels = {
    draft: "Draft",
    submitted: "Pending Administrator Review",
    needs_revision: "Needs Revision",
    approved: "Approved",
  };

  return labels[status] || status || "Not Started";
}

// Analyst report editing is separate from the AI-generated assessment.
function AssessmentReportEditor({ event, caseRecord }) {
  const clientId = event?.clientId;
  const caseId = caseRecord?.id;

  const [draft, setDraft] = useState({ ...EMPTY_DRAFT });
  const [report, setReport] = useState(null);
  const [caseStatus, setCaseStatus] = useState(
    caseRecord?.status || "investigating"
  );
  const [latestReview, setLatestReview] = useState(null);

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [actionError, setActionError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);

  useEffect(() => {
    const controller = new AbortController();

    setDraft({ ...EMPTY_DRAFT });
    setReport(null);
    setLatestReview(null);
    setCaseStatus(caseRecord?.status || "investigating");
    setLoadError("");
    setActionError("");
    setMessage("");
    setDirty(false);
    setLoading(true);

    if (clientId == null || caseId == null) {
      setLoadError("Investigation case information is unavailable.");
      setLoading(false);
      return () => controller.abort();
    }

    getAssessmentReport(clientId, caseId, controller.signal)
      .then((data) => {
        if (controller.signal.aborted) return;

        const saved = data.report;

        setReport(saved || null);
        setCaseStatus(data.case_status);
        setLatestReview(data.latest_review || null);

        if (saved) {
          setDraft({
            draft_assessment: saved.draft_assessment || "",
            draft_findings: saved.draft_findings || "",
            draft_recommendations:
              saved.draft_recommendations || "",
            analyst_notes: saved.analyst_notes || "",
          });
        }
      })
      .catch((error) => {
        if (!controller.signal.aborted) {
          setLoadError(
            error.message || "Unable to load assessment report."
          );
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => controller.abort();
  }, [clientId, caseId]);

  const editable =
    !loading &&
    !busy &&
    !loadError &&
    caseRecord?.can_edit === true &&
    caseStatus === "investigating" &&
    (!report ||
      report.status === "draft" ||
      report.status === "needs_revision");

  function updateField(field, value) {
    setDraft((current) => ({
      ...current,
      [field]: value,
    }));

    setDirty(true);
    setActionError("");
    setMessage("");
  }

  async function handleSave() {
    if (!editable || clientId == null || caseId == null) {
      return;
    }

    setBusy(true);
    setActionError("");
    setMessage("");

    try {
      const response = await saveAssessmentDraft(
        clientId,
        caseId,
        draft
      );

      setReport(response.report);
      setDirty(false);
      setMessage("Assessment draft saved successfully.");
    } catch (error) {
      setActionError(
        error.message || "Unable to save the assessment."
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmit() {
    if (!editable || clientId == null || caseId == null) {
      return;
    }

    if (!draft.draft_assessment.trim()) {
      setActionError(
        "Please complete the assessment summary before submitting."
      );
      return;
    }

    const confirmed = window.confirm(
      "Submit this assessment for administrator review? " +
        "Editing will be locked until the administrator requests revisions."
    );

    if (!confirmed) return;

    setBusy(true);
    setActionError("");
    setMessage("");

    try {
      // Always save the latest edits before submitting.
      const saved = await saveAssessmentDraft(
        clientId,
        caseId,
        draft
      );

      setReport(saved.report);
      setDirty(false);

      const response = await submitAssessmentReport(
        clientId,
        caseId
      );

      setCaseStatus(response.case_status);

      setReport((current) => ({
        ...current,
        status: response.report_status,
        revision_number: response.revision_number,
      }));

      setLatestReview({
        decision: "pending",
        revision_number: response.revision_number,
        feedback: null,
      });

      setMessage(
        `Revision ${response.revision_number} submitted for administrator review.`
      );
    } catch (error) {
      setActionError(
        error.message || "Unable to submit the assessment."
      );
    } finally {
      setBusy(false);
    }
  }

  const status = reportStatusLabel(report?.status);

  return (
    <div className="investigation-card analyst-report-editor">
      <div className="analyst-report-heading">
        <div>
          <h2>Analyst Assessment Report</h2>
          <p>
            Review the AI investigation and document your own
            verified findings before submitting the report.
          </p>
        </div>

        <span className="analyst-report-status">
          {status}
        </span>
      </div>

      {loading && (
        <p className="investigation-muted" role="status">
          Loading assessment report...
        </p>
      )}

      {loadError && (
        <p className="analyst-report-error" role="alert">
          {loadError}
        </p>
      )}

      {actionError && (
        <p className="analyst-report-error" role="alert">
          {actionError}
        </p>
      )}

      {message && (
        <p className="analyst-report-success" role="status">
          {message}
        </p>
      )}

      {!loading &&
        latestReview?.decision === "needs_revision" && (
          <div className="analyst-report-feedback">
            <h3>Administrator Revision Request</h3>

            <p>
              {latestReview.feedback ||
                "The administrator requested changes to this report."}
            </p>

            <small>
              Revision {latestReview.revision_number}
            </small>
          </div>
        )}

      {!loading && !loadError && (
        <>
          <div className="analyst-report-fields">
            <div className="analyst-report-field">
              <label htmlFor="analyst-assessment">
                Assessment Summary
              </label>

              <textarea
                id="analyst-assessment"
                value={draft.draft_assessment}
                onChange={(e) =>
                  updateField("draft_assessment", e.target.value)
                }
                placeholder="Describe the security activity and your assessment..."
                maxLength={20000}
                rows={5}
                disabled={!editable}
              />
            </div>

            <div className="analyst-report-field">
              <label htmlFor="analyst-findings">
                Key Findings
              </label>

              <textarea
                id="analyst-findings"
                value={draft.draft_findings}
                onChange={(e) =>
                  updateField("draft_findings", e.target.value)
                }
                placeholder="Document verified findings and supporting evidence..."
                maxLength={20000}
                rows={5}
                disabled={!editable}
              />
            </div>

            <div className="analyst-report-field">
              <label htmlFor="analyst-recommendations">
                Recommended Actions
              </label>

              <textarea
                id="analyst-recommendations"
                value={draft.draft_recommendations}
                onChange={(e) =>
                  updateField(
                    "draft_recommendations",
                    e.target.value
                  )
                }
                placeholder="Describe recommended security actions..."
                maxLength={20000}
                rows={4}
                disabled={!editable}
              />
            </div>

            <div className="analyst-report-field">
              <label htmlFor="analyst-notes">
                Analyst Notes
              </label>

              <textarea
                id="analyst-notes"
                value={draft.analyst_notes}
                onChange={(e) =>
                  updateField("analyst_notes", e.target.value)
                }
                placeholder="Add additional investigation notes..."
                maxLength={20000}
                rows={4}
                disabled={!editable}
              />
            </div>
          </div>

          <div className="analyst-report-footer">
            <p>
              {report?.status === "submitted"
                ? "This report is awaiting administrator review."
                : report?.status === "approved"
                  ? "This report has been approved and is read-only."
                  : editable
                    ? dirty
                      ? "You have unsaved changes."
                      : "You can save a draft or submit the report."
                    : busy
                      ? "Processing your request..."
                      : "You do not currently have editing access to this report."}
            </p>

            <div className="analyst-report-buttons">
              <button
                type="button"
                className="analyst-report-save"
                onClick={handleSave}
                disabled={!editable}
              >
                {busy ? "Processing..." : "Save Draft"}
              </button>

              <button
                type="button"
                className="analyst-report-submit"
                onClick={handleSubmit}
                disabled={
                  !editable ||
                  !draft.draft_assessment.trim()
                }
              >
                {busy ? "Processing..." : "Submit Report"}
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function Investigations({ event, events = [], onBack, caseRecord }) {
  const canEdit = caseRecord?.can_edit === true;

  const caseKey =
    event?.id && event.clientId != null
      ? `${event.clientId}:${event.id}`
      : null;

  // Keep AI responses local to their specific investigation.
  const [aiView, setAiView] = useState({
    key: null,
    result: null,
    loading: false,
    error: "",
  });

  const [viewedEvent, setViewedEvent] = useState(null);

  const autoRequestedRef = useRef(new Set());
  const inFlightRef = useRef(new Set());
  const activeCaseRef = useRef(caseKey);
  const mountedRef = useRef(false);

  activeCaseRef.current = caseKey;

  useEffect(() => {
    mountedRef.current = true;

    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    setAiView({
      key: caseKey,
      result: null,
      loading: false,
      error: "",
    });

    setViewedEvent(null);
  }, [caseKey]);

  const aiResult =
    aiView.key === caseKey && aiView.result !== null
      ? aiView.result
      : caseRecord?.ai_result || "";

  const aiLoading =
    aiView.key === caseKey && aiView.loading;

  const aiError =
    aiView.key === caseKey ? aiView.error : "";

  const serverGenerating =
    caseRecord?.ai_state === "generating";

  // A detection-based case uses persisted evidence references.
  // Historical event-based cases retain their original behavior.
  const detectionId = caseRecord?.detection_id || null;

  const evidenceKey =
    detectionId && event?.clientId != null
      ? `${event.clientId}:${detectionId}`
      : "";

  const [evidenceView, setEvidenceView] = useState({
    key: "",
    events: [],
    total: 0,
    loading: false,
    error: "",
  });

  useEffect(() => {
    if (!evidenceKey) {
      setEvidenceView({
        key: "",
        events: [],
        total: 0,
        loading: false,
        error: "",
      });
      return;
    }

    const controller = new AbortController();

    setEvidenceView({
      key: evidenceKey,
      events: [],
      total: 0,
      loading: true,
      error: "",
    });

    getDetectionEvidence(
      event.clientId,
      detectionId,
      controller.signal
    )
      .then((data) => {
        if (controller.signal.aborted) return;

        setEvidenceView({
          key: evidenceKey,
          events: data.events,
          total: data.total,
          loading: false,
          error: "",
        });
      })
      .catch((error) => {
        if (controller.signal.aborted) return;

        setEvidenceView({
          key: evidenceKey,
          events: [],
          total: 0,
          loading: false,
          error: error.message,
        });
      });

    return () => controller.abort();
  }, [evidenceKey, detectionId, event?.clientId]);


  // Rule-based cases correlate ONLY verified evidence references.
  // Historical cases continue using the existing username logic.
  const relatedEvents = useMemo(() => {
    if (!event) return [];

    if (detectionId) {
      if (
        evidenceView.key !== evidenceKey ||
        evidenceView.loading ||
        evidenceView.error
      ) {
        return [];
      }

      const currentEvents = new Map(
        events
          .filter(
            (item) =>
              String(item.clientId) ===
              String(event.clientId)
          )
          .map((item) => [item.id, item])
      );

      return evidenceView.events.map((record) => {
        const existing = currentEvents.get(
          record.event_id
        );

        const epoch = Number(record.event_epoch);

        const timestamp =
          record.event_epoch != null &&
          Number.isFinite(epoch) &&
          epoch >= 0
            ? new Date(epoch * 1000).toISOString()
            : existing?.timestamp || "Not available";

        return {
          ...existing,
          id: record.event_id,
          clientId: event.clientId,
          timestamp,
          eventType: record.event_type,
          status: record.result,
          username: existing?.username || "Not available",
          sourceIP: existing?.sourceIP || "Not available",
          severity: "None",
          description:
            existing?.description ||
            `Correlated ${record.event_type} (${record.result})`,
        };
      });
    }

    const selectedUsername = String(event.username || "")
      .trim()
      .toLowerCase();

    const hasKnownUsername =
      !!selectedUsername &&
      !["unknown", "not available", "n/a"].includes(
        selectedUsername
      );

    const unique = new Map();

    for (const item of [event, ...events]) {
      if (!item?.id) continue;

      const sameClient =
        String(item.clientId) === String(event.clientId);

      const isSelected =
        String(item.id) === String(event.id);

      const sameUsername =
        hasKnownUsername &&
        String(item.username || "")
          .trim()
          .toLowerCase() === selectedUsername;

      if (sameClient && (isSelected || sameUsername)) {
        if (!unique.has(item.id)) {
          unique.set(item.id, item);
        }
      }
    }

    return [...unique.values()].sort((a, b) => {
      const aTime = Date.parse(a.timestamp);
      const bTime = Date.parse(b.timestamp);

      if (
        Number.isFinite(aTime) &&
        Number.isFinite(bTime)
      ) {
        return bTime - aTime;
      }

      return String(b.timestamp || "").localeCompare(
        String(a.timestamp || "")
      );
    });
  }, [
    event,
    events,
    detectionId,
    evidenceKey,
    evidenceView,
  ]);

  const parsedAi = useMemo(
    () => parseAiInvestigation(aiResult),
    [aiResult]
  );

  const handleGenerateInvestigation = useCallback(
    async (regenerate = false) => {
      if (
        !canEdit ||
        !event?.id ||
        event.clientId == null ||
        !caseKey ||
        inFlightRef.current.has(caseKey)
      ) {
        return;
      }

      const requestedKey = caseKey;

      inFlightRef.current.add(requestedKey);

      setAiView((previous) => ({
        key: requestedKey,
        result:
          previous.key === requestedKey
            ? previous.result
            : null,
        loading: true,
        error: "",
      }));

      try {
        const response = await investigateClientEvent(
          event.clientId,
          event.id,
          undefined,
          regenerate
        );

        if (
          mountedRef.current &&
          activeCaseRef.current === requestedKey
        ) {
          setAiView({
            key: requestedKey,
            result: response.investigation || "",
            loading: false,
            error: "",
          });
        }
      } catch (error) {
        if (
          mountedRef.current &&
          activeCaseRef.current === requestedKey
        ) {
          setAiView((previous) => ({
            key: requestedKey,
            result:
              previous.key === requestedKey
                ? previous.result
                : null,
            loading: false,
            error:
              error.status === 409
                ? "Analysis is already running, or this investigation cannot be modified."
                : error.message ||
                  "Unable to generate AI analysis.",
          }));
        }
      } finally {
        inFlightRef.current.delete(requestedKey);
      }
    },
    [canEdit, caseKey, event?.clientId, event?.id]
  );

  // Generate AI only for an editable case without saved AI.
  useEffect(() => {
    if (
      !caseKey ||
      !caseRecord ||
      !canEdit ||
      caseRecord.ai_result ||
      caseRecord.ai_state === "generating" ||
      autoRequestedRef.current.has(caseKey)
    ) {
      return;
    }

    autoRequestedRef.current.add(caseKey);
    void handleGenerateInvestigation(false);
  }, [
    caseKey,
    caseRecord,
    canEdit,
    handleGenerateInvestigation,
  ]);

  if (!event) {
    return (
      <section className="investigation-page">
        <button
          type="button"
          className="investigation-back"
          onClick={onBack}
        >
          ← Back to Investigations
        </button>

        <h1 className="investigation-title">
          Security Investigation
        </h1>

        <p>
          Select an investigation to view its security evidence.
        </p>
      </section>
    );
  }

  if (viewedEvent) {
    const detailFields = [
      ["Event ID", viewedEvent.id],
      ["Event Type", viewedEvent.eventType],
      ["Username", viewedEvent.username],
      ["Source IP", viewedEvent.sourceIP],
      ["Timestamp", viewedEvent.timestamp],
      ["Severity", viewedEvent.severity],
      ["Event Result", viewedEvent.status],
      ["Description", viewedEvent.description],
    ];

    return (
      <section className="investigation-page">
        <button
          type="button"
          className="investigation-back"
          onClick={() => setViewedEvent(null)}
        >
          ← Back to Investigation
        </button>

        <h1 className="investigation-title">
          IAM Event Details
        </h1>

        <div className="investigation-card investigation-event-view">
          <h2>Security Event Evidence</h2>

          {detailFields.map(([label, value]) => (
            <div
              className="investigation-detail-row"
              key={label}
            >
              <span>{label}</span>
              <strong>{displayValue(value)}</strong>
            </div>
          ))}
        </div>
      </section>
    );
  }

  const severity = String(event.severity || "Unknown");
  const lowerSeverity = severity.toLowerCase();

  const severityClass = [
    "low",
    "medium",
    "high",
  ].includes(lowerSeverity)
    ? lowerSeverity
    : "unknown";

  const caseStatus = String(
    caseRecord?.status || "investigating"
  );

  const caseStatusLabel =
    caseStatus === "review"
      ? "Review"
      : caseStatus === "verified"
        ? "Verified"
        : "Investigating";

  return (
    <section className="investigation-page">
      <button
        type="button"
        className="investigation-back"
        onClick={onBack}
      >
        ← Back to Investigations
      </button>

      <h1 className="investigation-title">
        Security Investigation
      </h1>

      <div className="investigation-main-grid">
        <div className="investigation-left-column">
          <div className="investigation-card">
            <h2>Selected Event</h2>

            <div className="investigation-detail-row">
              <span>Event ID</span>
              <strong>{displayValue(event.id)}</strong>
            </div>

            <div className="investigation-detail-row">
              <span>Event Type</span>
              <strong>
                {displayValue(event.eventType)}
              </strong>
            </div>

            <div className="investigation-detail-row">
              <span>Username</span>
              <strong>
                {displayValue(event.username)}
              </strong>
            </div>

            <div className="investigation-detail-row">
              <span>Source IP</span>
              <strong>
                {displayValue(event.sourceIP)}
              </strong>
            </div>

            <div className="investigation-detail-row">
              <span>Timestamp</span>
              <strong>
                {formatSecurityTimestamp(event.timestamp)}
              </strong>
            </div>

            <div className="investigation-detail-row">
              <span>Severity</span>

              <strong>
                <span
                  className={`investigation-severity investigation-severity-${severityClass}`}
                >
                  {severity}
                </span>
              </strong>
            </div>

            <div className="investigation-detail-row">
              <span>Status</span>

              <strong
                className={`investigation-status investigation-status-${caseStatus}`}
              >
                <span className="investigation-status-dot" />
                {caseStatusLabel}
              </strong>
            </div>
          </div>

          <div className="investigation-card">
            <h2>
              {detectionId
                ? "Correlated IAM Evidence"
                : "Related User Activity"}
            </h2>

            {detectionId &&
              evidenceView.key === evidenceKey &&
              !evidenceView.loading &&
              !evidenceView.error && (
                <p className="investigation-muted">
                  {relatedEvents.length} verified supporting IAM
                  {relatedEvents.length === 1
                    ? " event"
                    : " events"}
                </p>
              )}

            <div className="investigation-timeline">
              {detectionId &&
              (evidenceView.key !== evidenceKey ||
                evidenceView.loading) ? (
                <p className="investigation-muted" role="status">
                  Loading correlated IAM evidence...
                </p>
              ) : detectionId && evidenceView.error ? (
                <p className="investigation-muted" role="alert">
                  Unable to load detection evidence:
                  {" "}{evidenceView.error}
                </p>
              ) : relatedEvents.length === 0 ? (
                <p className="investigation-muted">
                  No supporting IAM events are available.
                </p>
              ) : (
                relatedEvents.map((item) => {
                  const type = String(
                    item.eventType || ""
                  );

                  const dotClass =
                    type === "LOGIN_SUCCESS"
                      ? "success"
                      : type === "LOGIN_FAILURE"
                        ? "failure"
                        : type === "UNAUTHORIZED_ACCESS"
                          ? "unauthorized"
                          : "neutral";

                  return (
                    <button
                      type="button"
                      className="investigation-timeline-item"
                      key={item.id}
                      onClick={() =>
                        setViewedEvent(item)
                      }
                      aria-label={`View details for event ${item.id}`}
                    >
                      <span
                        className={`investigation-timeline-dot investigation-timeline-dot-${dotClass}`}
                        aria-hidden="true"
                      />

                      <span className="investigation-timeline-time">
                        {formatSecurityTimestamp(item.timestamp)}
                      </span>

                      <span className="investigation-timeline-content">
                        <strong>
                          {displayValue(item.eventType)}
                        </strong>

                        <small>
                          {item.description ||
                            displayValue(item.sourceIP)}
                        </small>
                      </span>

                      <span
                        className="investigation-timeline-arrow"
                        aria-hidden="true"
                      >
                        ›
                      </span>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </div>

        <div className="investigation-card investigation-ai-card">
          <div className="investigation-ai-header">
            <div className="investigation-ai-heading">
              <span
                className="investigation-ai-icon"
                aria-hidden="true"
              >
                ✧
              </span>

              <div>
                <h2>AI Investigation</h2>

                <p className="investigation-muted">
                  AI assessment based on available IAM
                  security evidence.
                </p>
              </div>
            </div>

            {canEdit && (
              <button
                type="button"
                className="investigation-ai-button"
                onClick={() =>
                  handleGenerateInvestigation(true)
                }
                disabled={
                  aiLoading ||
                  (serverGenerating && !aiLoading)
                }
              >
                {aiLoading ||
                (serverGenerating && !aiResult)
                  ? "Analyzing..."
                  : "↻ Run analysis again"}
              </button>
            )}
          </div>

          {aiLoading && (
            <p
              className="investigation-ai-message"
              role="status"
            >
              Analyzing security evidence and saving
              the assessment...
            </p>
          )}

          {aiError && (
            <p
              className="investigation-ai-error"
              role="alert"
            >
              {aiError}
            </p>
          )}

          {!aiResult && !aiLoading && (
            <p
              className="investigation-ai-message"
              role="status"
            >
              {serverGenerating
                ? "AI analysis is in progress. The saved results will appear when the investigation list refreshes."
                : canEdit
                  ? aiError
                    ? "The assessment could not be completed. Use Run analysis again to retry."
                    : "Preparing the AI investigation..."
                  : "No saved AI assessment is available for this investigation."}
            </p>
          )}

          {aiResult && (
            <div className="investigation-ai-results">
              <div className="investigation-ai-section">
                <h3>ASSESSMENT</h3>

                {parsedAi.assessment.length > 0 ? (
                  parsedAi.assessment.map(
                    (line, index) => (
                      <p key={index}>{line}</p>
                    )
                  )
                ) : (
                  <p className="investigation-muted">
                    No separate assessment was provided.
                  </p>
                )}
              </div>

              <div className="investigation-ai-section">
                <h3>KEY FINDINGS</h3>

                {parsedAi.findings.length > 0 ? (
                  <ul>
                    {parsedAi.findings.map(
                      (line, index) => (
                        <li key={index}>{line}</li>
                      )
                    )}
                  </ul>
                ) : (
                  <p className="investigation-muted">
                    No separate findings were provided.
                  </p>
                )}
              </div>

              <div className="investigation-ai-section">
                <h3>RECOMMENDED NEXT STEPS</h3>

                {parsedAi.steps.length > 0 ? (
                  <ol>
                    {parsedAi.steps.map(
                      (line, index) => (
                        <li key={index}>{line}</li>
                      )
                    )}
                  </ol>
                ) : (
                  <p className="investigation-muted">
                    No separate next steps were provided.
                  </p>
                )}
              </div>

              {parsedAi.limitations.length > 0 && (
                <div className="investigation-ai-section">
                  <h3>LIMITATIONS</h3>

                  {parsedAi.limitations.map(
                    (line, index) => (
                      <p key={index}>{line}</p>
                    )
                  )}
                </div>
              )}

              <p className="investigation-ai-disclaimer">
                AI-generated findings require analyst verification.
              </p>
            </div>
          )}
        </div>
      </div>

      <AssessmentReportEditor
        event={event}
        caseRecord={caseRecord}
      />
    </section>
  );
}

export default Investigations;
