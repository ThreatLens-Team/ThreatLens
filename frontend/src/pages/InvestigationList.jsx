
import { useEffect, useState } from "react";
import { getClientCases } from "../services/cases";
import { openDetectionCase } from "../services/detectionCases";

import "./InvestigationList.css";

export default function InvestigationList({
  clientId,
  clientName,
  attackAlerts = [],
  canCreate = false,
  alertsLoading = false,
  detectionUnavailable = false,
  onOpenCase,
  revisions = [],
  revisionError = "",
  onOpenRevision,
}) {
  const [cases, setCases] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [showPicker, setShowPicker] = useState(false);
  const [selectedDetectionId, setSelectedDetectionId] = useState("");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState("");
  const [openingRevisionId, setOpeningRevisionId] = useState(null);
  const [revisionOpenError, setRevisionOpenError] = useState("");

  // Load investigations for the selected client.
  useEffect(() => {
    const controller = new AbortController();

    setCases([]);
    setError("");
    setLoading(true);
    setShowPicker(false);
    setSelectedDetectionId("");
    setRevisionOpenError("");

    if (!clientId) {
      setLoading(false);
      return () => controller.abort();
    }

    getClientCases(clientId, controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) {
          setCases(data.cases || []);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setError(err.message);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => controller.abort();
  }, [clientId]);

  // Only rule-based attack alerts can open new investigations. The API
  // independently verifies analyst permissions, client assignment and evidence.
  const availableAlerts = attackAlerts.filter(
    (alert) =>
      alert?.recordKind === "detection" &&
      alert.detectionId &&
      String(alert.clientId) === String(clientId) &&
      !cases.some((item) => item.detection_id === alert.detectionId)
  );

  async function handleCreateCase(e) {
    e.preventDefault();

    if (
      !canCreate || !clientId || creating || alertsLoading ||
      detectionUnavailable ||
      !availableAlerts.some((alert) => alert.detectionId === selectedDetectionId)
    ) return;

    setCreating(true);
    setCreateError("");

    try {
      const result = await openDetectionCase(clientId, selectedDetectionId);
      // The server assigns the owner. Existing cases remain with their owner.
      onOpenCase(result.case);
    } catch (err) {
      setCreateError(err.message || "Unable to start this investigation.");
    } finally {
      setCreating(false);
    }
  }

  const activeCount = cases.filter(
    (item) =>
      item.status === "investigating" ||
      item.status === "review"
  ).length;

  function statusLabel(status) {
    const labels = {
      investigating: "Investigating",
      review: "Review",
      verified: "Verified",
    };

    return labels[status] || status;
  }

  async function handleOpenRevision(revision) {
    if (!onOpenRevision || openingRevisionId != null) return;
    setOpeningRevisionId(revision.report_id);
    setRevisionOpenError("");
    try {
      await onOpenRevision(revision);
    } catch (err) {
      setRevisionOpenError(
        err.message || "Unable to open this investigation."
      );
    } finally {
      setOpeningRevisionId(null);
    }
  }

  return (
    <section className="case-list-panel">
      {revisions.length > 0 && (
        <section className="case-revisions-panel" aria-label="Reports needing revision">
          <div className="case-revisions-heading">
            <div className="case-revision-heading-text">
              <span className="case-revision-symbol" aria-hidden="true">!</span>
              <div>
                <h2>Reports Needing Revision</h2>
                <p>Administrator feedback on assessments you submitted. Update and resubmit the report for review.</p>
              </div>
            </div>
            <span className="case-revisions-count">
              {revisions.length} {revisions.length === 1 ? "report" : "reports"}
            </span>
          </div>

          <div className="case-revision-list">
            {revisions.map((revision) => (
              <article className="case-revision-card" key={revision.report_id}>
                <div className="case-revision-top">
                  <div>
                    <strong className="case-revision-id">
                      {revision.event_id}
                    </strong>
                    <p className="case-revision-meta">
                      {revision.event_type} · {revision.client_name} · INV-{String(revision.case_id).padStart(4, "0")}
                    </p>
                  </div>
                  <span className="case-revision-status">Needs Revision</span>
                </div>

                <div className="case-revision-feedback">
                  <strong>Administrator Feedback</strong>
                  <p>{revision.feedback || "Please review the administrator's requested changes."}</p>
                </div>

                <div className="case-revision-footer">
                  <span className="case-revision-context">
                    Revision {revision.revision_number} returned for updates
                  </span>
                  <button
                    type="button"
                    className="case-revision-open-button"
                    disabled={openingRevisionId != null}
                    onClick={() => handleOpenRevision(revision)}
                  >
                    {openingRevisionId === revision.report_id
                      ? "Opening..."
                      : "Open & Revise Report"}
                  </button>
                </div>
              </article>
            ))}
          </div>
          {revisionOpenError && (
            <p role="alert" className="case-revision-error">{revisionOpenError}</p>
          )}
        </section>
      )}

      {revisionError && (
        <p role="alert" className="case-revision-error">
          Unable to load revision requests: {revisionError}
        </p>
      )}

      <div className="case-list-header">
        <div>
          <h2>Active Investigations</h2>
          <p>
            Investigations opened and visible in the{" "}
            {clientName || "selected"} workspace.
          </p>
          <span className="case-list-count">
            {activeCount} active investigations
          </span>
        </div>

        <div className="case-list-actions">
          {canCreate && (
            <button
              type="button"
              className="case-new-button"
              aria-expanded={showPicker}
              aria-controls="case-detection-picker"
              disabled={!clientId}
              onClick={() => {
                setShowPicker((open) => !open);
                setSelectedDetectionId("");
                setCreateError("");
              }}
            >
              {showPicker ? "Cancel" : "+ Create Investigation"}
            </button>
          )}
        </div>
      </div>

      {canCreate && showPicker && (
        <form
          id="case-detection-picker"
          className="case-event-picker"
          onSubmit={handleCreateCase}
        >
          <label htmlFor="case-detection-select">
            Select a detected attack alert
          </label>

          <select
            id="case-detection-select"
            value={selectedDetectionId}
            onChange={(e) => setSelectedDetectionId(e.target.value)}
            required
            disabled={alertsLoading || detectionUnavailable || availableAlerts.length === 0 || creating}
          >
            <option value="">Select an attack alert...</option>
            {availableAlerts.map((alert) => (
              <option key={alert.detectionId} value={alert.detectionId}>
                {alert.eventType} — {alert.severity} risk — {alert.id}
              </option>
            ))}
          </select>

          {alertsLoading ? (
            <p role="status">Loading detected attack alerts...</p>
          ) : detectionUnavailable ? (
            <p role="alert">Attack detection data is temporarily unavailable. Please try again later.</p>
          ) : availableAlerts.length === 0 ? (
            <p role="status">No new detected attacks are available for investigation in this client workspace.</p>
          ) : (
            <p>Only rule-based attack alerts are eligible. Normal IAM events and preliminary AI findings cannot start investigations.</p>
          )}

          {createError && <p role="alert">{createError}</p>}

          <button
            type="submit"
            className="case-new-button"
            disabled={
              !selectedDetectionId || creating || alertsLoading ||
              detectionUnavailable || availableAlerts.length === 0
            }
          >
            {creating ? "Opening..." : "Start Investigation"}
          </button>
        </form>
      )}

      {loading && (
        <p role="status">
          Loading investigations...
        </p>
      )}

      {error && (
        <p role="alert">{error}</p>
      )}

      {!loading && !error && (
        <div className="case-table-scroll">
          <table className="case-table">
            <thead>
              <tr>
                <th>Investigation ID</th>
                <th>Event ID</th>
                <th>Event Type</th>
                <th>Owner</th>
                <th>Status</th>
              </tr>
            </thead>

            <tbody>
              {cases.map((item) => (
                <tr key={item.id}>
                  <td>
                    <button
                      type="button"
                      className="case-id-button"
                      onClick={() => onOpenCase(item)}
                    >
                      INV-{String(item.id).padStart(4, "0")}
                    </button>
                  </td>

                  <td>{item.event_id}</td>

                  <td>
                    {item.event?.event_type || "UNKNOWN"}
                  </td>

                  <td>{item.owner}</td>

                  <td>
                    <span
                      className={`case-status case-status-${item.status}`}
                    >
                      <span
                        className="case-status-dot"
                        aria-hidden="true"
                      />
                      {statusLabel(item.status)}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {cases.length === 0 && (
            <p className="case-empty">
              No investigations have been opened
              for this client yet.
            </p>
          )}
        </div>
      )}
    </section>
  );
}
