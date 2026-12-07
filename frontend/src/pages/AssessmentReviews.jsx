import { formatTimestamp } from "../utils/formatTimestamp";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  getPendingAssessments,
  getAssessmentHistory,
  getAssessmentDetails,
  approveAssessment,
  requestAssessmentRevision,
} from "../services/assessmentReviews";

import "./AssessmentReviews.css";

function displayStatus(decision) {
  if (decision === "pending") return "Pending Review";
  if (decision === "approved") return "Approved";
  if (decision === "needs_revision") return "Needs Revision";
  return decision || "Unknown";
}

function getEventType(event) {
  return event?.event_type || "Unknown";
}

function AssessmentReviews({ onAssessmentReviewed }) {
  const [pending, setPending] = useState([]);
  const [history, setHistory] = useState([]);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyFilter, setHistoryFilter] = useState("All");

  const [selectedAssessment, setSelectedAssessment] = useState(null);
  const [selectedDetails, setSelectedDetails] = useState(null);

  const reportRef = useRef(null);
  const assessmentButtonRef = useRef(null);
  const scrollPendingRef = useRef(false);

  const [feedback, setFeedback] = useState("");
  const [showRevisionForm, setShowRevisionForm] = useState(false);

  const [loading, setLoading] = useState(true);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [detailError, setDetailError] = useState("");
  const [message, setMessage] = useState("");

  const refreshAssessments = useCallback(async () => {
    const [pendingData, historyData] = await Promise.all([
      getPendingAssessments(),
      getAssessmentHistory(),
    ]);

    setPending(pendingData.assessments || []);
    setHistory(historyData.assessments || []);
  }, []);

  useEffect(() => {
    let active = true;

    async function loadAssessments() {
      setLoading(true);
      setError("");

      try {
        const [pendingData, historyData] = await Promise.all([
          getPendingAssessments(),
          getAssessmentHistory(),
        ]);

        if (!active) return;

        setPending(pendingData.assessments || []);
        setHistory(historyData.assessments || []);
      } catch (err) {
        if (active) {
          setError(err.message || "Unable to load assessments.");
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    loadAssessments();

    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (
      selectedAssessment &&
      !detailsLoading &&
      scrollPendingRef.current &&
      reportRef.current
    ) {
      scrollPendingRef.current = false;

      const reducedMotion = window.matchMedia(
        "(prefers-reduced-motion: reduce)"
      ).matches;

      reportRef.current.scrollIntoView({
        behavior: reducedMotion ? "instant" : "smooth",
        block: "start",
      });
    }
  }, [selectedAssessment, detailsLoading]);

  async function openAssessment(assessment, button) {
    assessmentButtonRef.current = button;
    scrollPendingRef.current = true;
    setSelectedAssessment(assessment);
    setSelectedDetails(null);
    setDetailsLoading(true);
    setDetailError("");
    setMessage("");
    setFeedback("");
    setShowRevisionForm(false);

    try {
      const details = await getAssessmentDetails(
        assessment.report_id
      );

      setSelectedDetails(details);
    } catch (err) {
      setDetailError(
        err.message || "Unable to retrieve the assessment."
      );
    } finally {
      setDetailsLoading(false);
    }
  }

  function closeAssessment() {
    scrollPendingRef.current = false;

    const button = assessmentButtonRef.current;

    setSelectedAssessment(null);

    requestAnimationFrame(() => {
      if (!button?.isConnected) return;

      const reducedMotion = window.matchMedia(
        "(prefers-reduced-motion: reduce)"
      ).matches;

      button.focus({ preventScroll: true });

      button.scrollIntoView({
        behavior: reducedMotion ? "instant" : "smooth",
        block: "center",
      });
    });
    setSelectedDetails(null);
    setDetailError("");
    setMessage("");
    setFeedback("");
    setShowRevisionForm(false);
  }

  async function handleReview(action) {
    if (!selectedAssessment || submitting) return;

    if (action === "revision" && !feedback.trim()) {
      setDetailError("Please enter feedback before requesting a revision.");
      return;
    }

    const confirmed = window.confirm(
      action === "approve"
        ? "Approve this submitted assessment?"
        : "Return this assessment to the analyst for revision?"
    );

    if (!confirmed) return;

    setSubmitting(true);
    setDetailError("");
    setMessage("");

    try {
      if (action === "approve") {
        await approveAssessment(selectedAssessment.report_id);
      } else {
        await requestAssessmentRevision(
          selectedAssessment.report_id,
          feedback.trim()
        );
      }

      // The review decision was successfully saved.
      onAssessmentReviewed?.();

      await refreshAssessments();

      setMessage(
        action === "approve"
          ? "Assessment approved successfully."
          : "Assessment returned to the analyst for revision."
      );

      setShowRevisionForm(false);
      setFeedback("");
      setSelectedAssessment(null);
      setSelectedDetails(null);
    } catch (err) {
      setDetailError(
        err.message || "Unable to complete the review."
      );

      onAssessmentReviewed?.();

      // A decision may have been saved even if refreshing failed.
      try {
        await refreshAssessments();
      } catch {
        setError("Unable to refresh assessments. Reload the page.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  const filteredHistory = history.filter(
    (assessment) =>
      historyFilter === "All" ||
      displayStatus(assessment.decision) === historyFilter
  );

  const approvedCount = history.filter(
    (assessment) => assessment.decision === "approved"
  ).length;

  const revisionCount = history.filter(
    (assessment) => assessment.decision === "needs_revision"
  ).length;

  const selectedVersion = selectedDetails?.versions?.find(
    (version) => version.id === selectedAssessment?.version_id
  );

  const selectedReport = selectedDetails?.report;

  const canReview =
    selectedAssessment?.decision === "pending" &&
    selectedReport?.status === "submitted" &&
    selectedReport?.case_status === "review" &&
    selectedAssessment?.revision_number ===
      selectedReport?.revision_number &&
    selectedVersion?.decision === "pending";

  function renderAssessmentTable(assessments) {
    return (
      <div className="assessment-table-wrapper">
        <table className="assessment-table">
          <thead>
            <tr>
              <th>Event ID</th>
              <th>Client</th>
              <th>Event Type</th>
              <th>Analyst</th>
              <th>Status</th>
              <th>Action</th>
            </tr>
          </thead>

          <tbody>
            {assessments.map((assessment) => {
              const status = displayStatus(assessment.decision);

              return (
                <tr key={assessment.version_id}>
                  <td>{assessment.event_id}</td>
                  <td>{assessment.client_name}</td>
                  <td>{getEventType(assessment.event)}</td>
                  <td>{assessment.analyst}</td>
                  <td>
                    <span
                      className={`assessment-status ${status
                        .toLowerCase()
                        .replaceAll(" ", "-")}`}
                    >
                      {status}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="assessment-view-button"
                      onClick={(event) =>
                        openAssessment(assessment, event.currentTarget)
                      }
                    >
                      View Assessment
                    </button>
                  </td>
                </tr>
              );
            })}

            {assessments.length === 0 && (
              <tr>
                <td colSpan={6}>
                  No assessments to display.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <div className="assessment-reviews">

      <p className="assessment-description">
        Review security investigation reports submitted by analysts.
      </p>

      {error && (
        <p className="assessment-error" role="alert">
          {error}
        </p>
      )}

      {message && (
        <p className="assessment-success" role="status">
          {message}
        </p>
      )}

      {loading ? (
        <p>Loading assessments...</p>
      ) : (
        <>
          <div className="assessment-stats">
            <div className="assessment-stat-card">
              <h3>{pending.length}</h3>
              <p>Pending Review</p>
            </div>

            <div className="assessment-stat-card">
              <h3>{approvedCount}</h3>
              <p>Approved</p>
            </div>

            <div className="assessment-stat-card">
              <h3>{revisionCount}</h3>
              <p>Needs Revision</p>
            </div>
          </div>

          <div className="assessment-panel">
            <div className="assessment-panel-header">
              <div>
                <h3>Pending Assessments</h3>
                <p className="assessment-section-description">
                  Reports awaiting administrator review and approval.
                </p>
              </div>

              <span className="assessment-pending-count">
                {pending.length} Pending
              </span>
            </div>

            {renderAssessmentTable(pending)}
          </div>

          <div className="assessment-panel">
            <div className="assessment-history-header">
              <div>
                <h3>Assessment History</h3>
                <p className="assessment-section-description">
                  Previously approved reports and assessments
                  returned for revision.
                </p>
              </div>

              <button
                type="button"
                className="assessment-view-button"
                aria-expanded={historyOpen}
                aria-controls="assessment-history-content"
                onClick={() => setHistoryOpen(!historyOpen)}
              >
                {historyOpen ? "Hide History" : "View History"}
                {" "}({history.length})
              </button>
            </div>

            {historyOpen && (
              <div
                id="assessment-history-content"
                className="assessment-history-content"
              >
                <div className="assessment-history-toolbar">
                  <label htmlFor="assessment-history-filter">
                    Filter by Status
                  </label>

                  <select
                    id="assessment-history-filter"
                    value={historyFilter}
                    onChange={(event) =>
                      setHistoryFilter(event.target.value)
                    }
                  >
                    <option value="All">All Statuses</option>
                    <option value="Approved">Approved</option>
                    <option value="Needs Revision">
                      Needs Revision
                    </option>
                  </select>
                </div>

                {renderAssessmentTable(filteredHistory)}
              </div>
            )}
          </div>

          {selectedAssessment && (
            <div
              ref={reportRef}
              className="assessment-panel assessment-detail"
            >
              <div className="assessment-panel-header">
                <h3>
                  Investigation Report — {selectedAssessment.event_id}
                </h3>

                <button
                  type="button"
                  className="assessment-view-button"
                  onClick={closeAssessment}
                  disabled={submitting}
                >
                  Close
                </button>
              </div>

              {detailError && (
                <p className="assessment-error" role="alert">
                  {detailError}
                </p>
              )}

              {detailsLoading && <p>Loading report details...</p>}

              {!detailsLoading && selectedReport && selectedVersion && (
                <>
                  <div className="assessment-detail-grid">
                    <div>
                      <span>Client</span>
                      <strong>{selectedReport.client_name}</strong>
                    </div>

                    <div>
                      <span>Analyst</span>
                      <strong>{selectedReport.analyst}</strong>
                    </div>

                    <div>
                      <span>Event Type</span>
                      <strong>
                        {getEventType(selectedReport.event)}
                      </strong>
                    </div>

                    <div>
                      <span>Revision</span>
                      <strong>
                        {selectedVersion.revision_number}
                      </strong>
                    </div>

                    <div>
                      <span>Review Status</span>
                      <strong>
                        {displayStatus(selectedVersion.decision)}
                      </strong>
                    </div>

                    <div>
                      <span>Submitted</span>
                      <strong>
                        {formatTimestamp(selectedVersion.submitted_at, { fallback: "Unknown" })}
                      </strong>
                    </div>
                  </div>

                  <div className="assessment-report-section">
                    <h4>Investigation Summary</h4>
                    <p>
                      {selectedVersion.submitted_assessment ||
                        "Not provided"}
                    </p>
                  </div>

                  <div className="assessment-report-section">
                    <h4>Analyst Findings</h4>
                    <p>
                      {selectedVersion.submitted_findings ||
                        "Not provided"}
                    </p>
                  </div>

                  <div className="assessment-report-section">
                    <h4>Recommended Actions</h4>
                    <p>
                      {selectedVersion.submitted_recommendations ||
                        "Not provided"}
                    </p>
                  </div>

                  <div className="assessment-report-section">
                    <h4>Analyst Notes</h4>
                    <p>
                      {selectedVersion.submitted_notes ||
                        "Not provided"}
                    </p>
                  </div>

                  {!canReview && (
                    <div className="assessment-report-section">
                      <h4>Review Decision</h4>
                      <p>
                        {displayStatus(selectedVersion.decision)}
                      </p>
                      <p>
                        Feedback:{" "}
                        {selectedVersion.feedback || "No feedback"}
                      </p>
                    </div>
                  )}

                  {canReview && (
                    <div className="assessment-review-actions">
                      <p>
                        Review the submitted assessment before making
                        a decision.
                      </p>

                      <button
                        type="button"
                        className="assessment-action-button approve"
                        onClick={() => handleReview("approve")}
                        disabled={submitting}
                      >
                        {submitting
                          ? "Processing..."
                          : "Approve Assessment"}
                      </button>

                      <button
                        type="button"
                        className="assessment-action-button revision"
                        onClick={() =>
                          setShowRevisionForm(!showRevisionForm)
                        }
                        disabled={submitting}
                      >
                        Request Revision
                      </button>

                      {showRevisionForm && (
                        <div className="assessment-revision-form">
                          <label htmlFor="assessment-revision-feedback">
                            Feedback for Analyst
                          </label>

                          <textarea
                            id="assessment-revision-feedback"
                            value={feedback}
                            onChange={(event) =>
                              setFeedback(event.target.value)
                            }
                            maxLength={5000}
                            rows={4}
                            placeholder="Explain what the analyst should revise..."
                          />

                          <button
                            type="button"
                            className="assessment-action-button revision"
                            onClick={() => handleReview("revision")}
                            disabled={submitting || !feedback.trim()}
                          >
                            Send Revision Request
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </>
              )}

              {!detailsLoading && selectedDetails && !selectedVersion && (
                <p>
                  The requested report version could not be found.
                </p>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}

export default AssessmentReviews;
