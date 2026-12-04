
import { useEffect, useRef, useState } from "react";
import {
  getClients,
  getClientAssignments,
  createClient,
  getActiveAnalysts,
  assignAnalystToClient,
  removeAnalystFromClient,
} from "../services/clients";

import "./ClientManagement.css";

function ClientManagement() {
  const [clients, setClients] = useState([]);
  const [assignments, setAssignments] = useState([]);
  const [analysts, setAnalysts] = useState([]);

  const [newClientName, setNewClientName] = useState("");
  const [selectedAnalystId, setSelectedAnalystId] = useState("");
  const [selectedClientId, setSelectedClientId] = useState("");

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [assigning, setAssigning] = useState(false);

  const [removingAssignment, setRemovingAssignment] =
    useState(null);

  const [pendingRemoval, setPendingRemoval] = useState(null);
  const removalDialogRef = useRef(null);

  const [removalError, setRemovalError] = useState("");
  const [removalMessage, setRemovalMessage] = useState("");

  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    const controller = new AbortController();

    async function loadData() {
      try {
        const [clientData, assignmentData, analystData] =
          await Promise.all([
            getClients(controller.signal),
            getClientAssignments(controller.signal),
            getActiveAnalysts(controller.signal),
          ]);

        if (controller.signal.aborted) return;

        setClients(clientData.clients || []);
        setAssignments(assignmentData.assignments || []);
        setAnalysts(analystData.analysts || []);
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err.message);
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    loadData();

    return () => controller.abort();
  }, []);

  async function handleCreateClient(event) {
    event.preventDefault();

    const name = newClientName.trim();
    if (!name || saving || loading) return;

    setSaving(true);
    setError("");
    setMessage("");

    try {
      const client = await createClient(name);

      setClients((previous) =>
        [...previous, client].sort((a, b) =>
          a.name.localeCompare(b.name)
        )
      );

      setNewClientName("");
      setMessage("Client created successfully.");
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  const assignmentExists = assignments.some(
    (assignment) =>
      String(assignment.user_id) ===
        String(selectedAnalystId) &&
      String(assignment.client_id) ===
        String(selectedClientId)
  );

  async function handleAssignAnalyst(event) {
    event.preventDefault();

    if (
      !selectedAnalystId ||
      !selectedClientId ||
      assigning ||
      removingAssignment ||
      loading ||
      assignmentExists
    ) {
      return;
    }

    setAssigning(true);
    setRemovalError("");
    setRemovalMessage("");
    setError("");
    setMessage("");

    try {
      await assignAnalystToClient(
        selectedAnalystId,
        selectedClientId
      );

      const assignmentData = await getClientAssignments();

      setAssignments(assignmentData.assignments || []);

      setSelectedAnalystId("");
      setSelectedClientId("");

      setMessage("Analyst assigned successfully.");
    } catch (err) {
      setError(err.message);
    } finally {
      setAssigning(false);
    }
  }

  useEffect(() => {
    const dialog = removalDialogRef.current;

    if (pendingRemoval && dialog && !dialog.open) {
      dialog.showModal();
    }

    return () => {
      if (dialog?.open) {
        dialog.close();
      }
    };
  }, [pendingRemoval]);

  function cancelRemoval() {
    setPendingRemoval(null);
  }

  async function confirmRemoval() {
    if (!pendingRemoval) return;

    const assignment = pendingRemoval;
    setPendingRemoval(null);

    await handleRemoveAssignment(assignment);
  }

  async function handleRemoveAssignment(assignment) {
    if (removingAssignment || assigning || loading) return;

    setRemovalError("");
    setRemovalMessage("");



    const assignmentKey =
      `${assignment.user_id}-${assignment.client_id}`;

    setRemovingAssignment(assignmentKey);
    setError("");
    setMessage("");

    try {
      await removeAnalystFromClient(
        assignment.user_id,
        assignment.client_id
      );

      setAssignments((previous) =>
        previous.filter(
          (item) =>
            !(
              item.user_id === assignment.user_id &&
              item.client_id === assignment.client_id
            )
        )
      );

      setRemovalMessage("Analyst access removed successfully.");

      // Refresh the assignment list after the deletion.
      try {
        const data = await getClientAssignments();
        setAssignments(data.assignments || []);
      } catch {
        setRemovalMessage(
          "Access removed successfully. Reload the page " +
          "to retrieve the latest assignment list."
        );
      }
    } catch (err) {
      setRemovalError(
        err.message || "Unable to remove analyst access."
      );
    } finally {
      setRemovingAssignment(null);
    }
  }

  return (
    <div className="client-management">
      {pendingRemoval && (
        <dialog
          ref={removalDialogRef}
          className="client-removal-dialog"
          aria-labelledby="client-removal-title"
          aria-describedby="client-removal-description"
          onCancel={(event) => {
            event.preventDefault();
            cancelRemoval();
          }}
        >
          <div className="client-removal-header">
            <h3 id="client-removal-title">
              Remove Analyst Access?
            </h3>

            <button
              type="button"
              className="client-dialog-close"
              aria-label="Close confirmation"
              onClick={cancelRemoval}
            >
              ×
            </button>
          </div>

          <p id="client-removal-description">
            You are about to revoke the following
            client assignment.
          </p>

          <div className="client-removal-details">
            <div>
              <span>Security Analyst</span>
              <strong>
                {pendingRemoval.analyst_email}
              </strong>
            </div>

            <div>
              <span>Client Organization</span>
              <strong>
                {pendingRemoval.client_name}
              </strong>
            </div>
          </div>

          <p className="client-removal-notice">
            Existing investigations and assessment history
            will be preserved. The analyst will lose access
            to this client's workspace if removal is permitted.
          </p>

          <div className="client-removal-actions">
            <button
              type="button"
              className="client-dialog-cancel"
              onClick={cancelRemoval}
              autoFocus
            >
              Cancel
            </button>

            <button
              type="button"
              className="client-dialog-confirm"
              onClick={confirmRemoval}
            >
              Remove Access
            </button>
          </div>
        </dialog>
      )}

      <h2>Client Management</h2>
      <p>
        Manage client organizations and analyst assignments.
      </p>

      {error && <p role="alert">{error}</p>}
      {message && <p role="status">{message}</p>}

      {/* REGISTER CLIENT */}
      <div className="client-management-section">
        <h3>Register New Client</h3>

        <form onSubmit={handleCreateClient}>
          <div className="client-management-field">
            <label htmlFor="new-client-name">
              Client Organization Name
            </label>

            <input
              id="new-client-name"
              type="text"
              placeholder="Enter client name..."
              value={newClientName}
              onChange={(event) =>
                setNewClientName(event.target.value)
              }
              maxLength={100}
              required
            />
          </div>

          <button type="submit" disabled={saving || loading}>
            {saving ? "Creating..." : "Add Client"}
          </button>
        </form>
      </div>

      {/* ASSIGN ANALYST */}
      <div className="client-management-section">
        <h3>Assign Analyst to Client</h3>

        <p className="client-management-description">
          Grant an existing security analyst access to a
          registered client organization.
        </p>

        <form onSubmit={handleAssignAnalyst}>
          <div className="client-management-field">
            <label htmlFor="assign-analyst">
              Security Analyst
            </label>

            <select
              id="assign-analyst"
              value={selectedAnalystId}
              onChange={(event) =>
                setSelectedAnalystId(event.target.value)
              }
              required
              disabled={loading || assigning}
            >
              <option value="">Select analyst...</option>

              {analysts.map((analyst) => (
                <option key={analyst.id} value={analyst.id}>
                  {analyst.email}
                </option>
              ))}
            </select>
          </div>

          <div className="client-management-field">
            <label htmlFor="assign-client">
              Client Organization
            </label>

            <select
              id="assign-client"
              value={selectedClientId}
              onChange={(event) =>
                setSelectedClientId(event.target.value)
              }
              required
              disabled={loading || assigning}
            >
              <option value="">Select client...</option>

              {clients.map((client) => (
                <option key={client.id} value={client.id}>
                  {client.name}
                </option>
              ))}
            </select>
          </div>

          <button
            type="submit"
            disabled={
              loading ||
              assigning ||
              Boolean(removingAssignment) ||
              !selectedAnalystId ||
              !selectedClientId ||
              assignmentExists
            }
          >
            {assigning ? "Assigning..." : "Assign Analyst"}
          </button>
        </form>

        {assignmentExists && (
          <p className="client-management-hint">
            This analyst is already assigned to the
            selected client.
          </p>
        )}
      </div>

      {/* REGISTERED CLIENTS */}
      <div className="client-management-section">
        <h3>Registered Clients</h3>

        {loading ? (
          <p className="client-management-empty">
            Loading clients...
          </p>
        ) : clients.length === 0 ? (
          <p className="client-management-empty">
            No registered clients found.
          </p>
        ) : (
          <div className="client-management-table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Client</th>
                  <th>Status</th>
                  <th>Assigned Analysts</th>
                </tr>
              </thead>

              <tbody>
                {clients.map((client) => (
                  <tr key={client.id}>
                    <td>{client.name}</td>

                    <td>
                      <span
                        className={`client-status ${
                          client.is_active
                            ? "active"
                            : "inactive"
                        }`}
                      >
                        {client.is_active
                          ? "Active"
                          : "Inactive"}
                      </span>
                    </td>

                    <td>
                      {
                        assignments.filter(
                          (assignment) =>
                            String(assignment.client_id) ===
                            String(client.id)
                        ).length
                      }
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* ANALYST ASSIGNMENTS */}
      <div className="client-management-section">
        <h3>Analyst Assignments</h3>

        <p className="client-management-description">
          Manage analyst access to client organizations.
          At least one active analyst must remain assigned
          when removing access.
        </p>

        {removalError && (
          <p role="alert">{removalError}</p>
        )}

        {removalMessage && (
          <p role="status">{removalMessage}</p>
        )}

        {loading ? (
          <p className="client-management-empty">
            Loading analyst assignments...
          </p>
        ) : assignments.length === 0 ? (
          <p className="client-management-empty">
            No analyst assignments found.
          </p>
        ) : (
          <div className="client-management-table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Analyst</th>
                  <th>Client</th>
                  <th>Assigned At</th>
                  <th>Action</th>
                </tr>
              </thead>

              <tbody>
                {assignments.map((assignment) => (
                  <tr
                    key={`${assignment.user_id}-${assignment.client_id}`}
                  >
                    <td>{assignment.analyst_email}</td>
                    <td>{assignment.client_name}</td>
                    <td>
                      {assignment.assigned_at ||
                        "Not available"}
                    </td>

                    <td>
                      <button
                        type="button"
                        className="client-remove-access"
                        disabled={
                          Boolean(removingAssignment) ||
                          assigning
                        }
                        aria-label={
                          `Remove ${assignment.analyst_email} ` +
                          `from ${assignment.client_name}`
                        }
                        onClick={() =>
                          setPendingRemoval(assignment)
                        }
                      >
                        {removingAssignment ===
                          `${assignment.user_id}-${assignment.client_id}`
                          ? "Removing..."
                          : "Remove Access"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default ClientManagement;
