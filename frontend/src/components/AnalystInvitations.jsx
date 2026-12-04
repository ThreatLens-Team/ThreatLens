import { useEffect, useRef, useState } from "react";

import {
  getInvitations,
  createInvitation,
  resendInvitation,
  revokeInvitation,
} from "../services/invitations";

import "./AnalystInvitations.css";

const STATUS_LABELS = {
  pending: "Pending",
  accepted: "Accepted",
  expired: "Expired",
  revoked: "Revoked",
  delivery_failed: "Delivery Failed",
};

function formatDate(value) {
  if (!value) return "Not available";

  const normalized =
    value.replace(" ", "T") + "Z";

  const date = new Date(normalized);

  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return date.toLocaleString();
}

function AnalystInvitations() {
  const [email, setEmail] = useState("");
  const [invitations, setInvitations] = useState([]);

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const [pendingAction, setPendingAction] = useState(null);
  const dialogRef = useRef(null);
  const busyRef = useRef(false);

  useEffect(() => {
    const controller = new AbortController();

    async function loadInvitations() {
      try {
        const data = await getInvitations(
          controller.signal
        );

        if (!controller.signal.aborted) {
          setInvitations(data.invitations || []);
        }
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

    loadInvitations();

    return () => controller.abort();
  }, []);

  useEffect(() => {
    const dialog = dialogRef.current;

    if (pendingAction && dialog && !dialog.open) {
      dialog.showModal();
    }

    return () => {
      if (dialog?.open) {
        dialog.close();
      }
    };
  }, [pendingAction]);

  async function refreshInvitations() {
    const data = await getInvitations();

    setInvitations(data.invitations || []);
  }

  async function runOperation(operation) {
    if (busyRef.current) return;

    busyRef.current = true;
    setBusy(true);
    setError("");
    setMessage("");

    try {
      const result = await operation();

      setMessage(
        result.message || "Operation completed."
      );
    } catch (err) {
      setError(
        err.message || "Invitation request failed."
      );
    } finally {
      // Refresh even if delivery failed because the
      // backend may have created a failed invitation.
      try {
        await refreshInvitations();
      } catch {
        setError((previous) =>
          previous
            ? `${previous} Refresh the invitation list before retrying.`
            : "Unable to refresh invitations. Refresh the list before retrying."
        );
      }

      busyRef.current = false;
      setBusy(false);
    }
  }

  async function handleInvite(event) {
    event.preventDefault();

    const recipient = email.trim().toLowerCase();

    if (!recipient || busyRef.current || loading) {
      return;
    }

    await runOperation(async () => {
      const result = await createInvitation(
        recipient
      );

      setEmail("");

      return result;
    });
  }

  async function handleRefresh() {
    if (busyRef.current || loading) return;

    busyRef.current = true;
    setBusy(true);
    setError("");
    setMessage("");

    try {
      await refreshInvitations();
    } catch (err) {
      setError(err.message);
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  function requestAction(action, invitation) {
    if (busyRef.current) return;

    setPendingAction({
      action,
      invitation,
    });
  }

  async function confirmAction() {
    if (!pendingAction || busyRef.current) {
      return;
    }

    const { action, invitation } = pendingAction;

    setPendingAction(null);

    await runOperation(() =>
      action === "resend"
        ? resendInvitation(invitation.id)
        : revokeInvitation(invitation.id)
    );
  }

  const pendingCount = invitations.filter(
    (item) => item.status === "pending"
  ).length;

  const acceptedEmails = new Set(
    invitations
      .filter((item) => item.status === "accepted")
      .map((item) => item.email.toLowerCase())
  );

  const pendingEmails = new Set(
    invitations
      .filter((item) => item.status === "pending")
      .map((item) => item.email.toLowerCase())
  );

  const duplicateEmail =
    pendingEmails.has(email.trim().toLowerCase());

  return (
    <div className="analyst-invitations">

      <section className="user-management-section">

        <div className="user-management-header">
          <h3>Invite New Analyst</h3>
        </div>

        <p className="invitation-description">
          Send a secure invitation allowing a new analyst
          to create their own ThreatLens account.
        </p>

        <form
          className="invitation-form"
          onSubmit={handleInvite}
        >
          <div className="invitation-field">
            <label htmlFor="invitation-email">
              Analyst Email Address
            </label>

            <input
              id="invitation-email"
              type="email"
              value={email}
              placeholder="Enter analyst email address..."
              onChange={(event) =>
                setEmail(event.target.value)
              }
              maxLength={254}
              autoComplete="off"
              disabled={busy || loading}
              required
            />
          </div>

          <button
            type="submit"
            className="invitation-send"
            disabled={
              busy ||
              loading ||
              !email.trim() ||
              duplicateEmail
            }
          >
            {busy ? "Please wait..." : "Send Invitation"}
          </button>
        </form>

        {duplicateEmail && (
          <p className="invitation-hint">
            An outstanding invitation already exists
            for this email address.
          </p>
        )}

        <p className="invitation-security-note">
          Invitations expire after 24 hours and can
          only be used once. New analysts receive no
          client access until assigned.
        </p>

        {error && (
          <p className="invitation-error" role="alert">
            {error}
          </p>
        )}

        {message && (
          <p className="invitation-success" role="status">
            {message}
          </p>
        )}

      </section>

      <section className="user-management-section">

        <div className="invitation-list-header">
          <div>
            <h3>Analyst Invitations</h3>

            <span className="invitation-count">
              {pendingCount} pending
            </span>
          </div>

          <button
            type="button"
            className="invitation-refresh"
            disabled={busy || loading}
            onClick={handleRefresh}
          >
            Refresh
          </button>
        </div>

        <p className="invitation-description">
          Track invitation status and manage outstanding
          account activation links.
        </p>

        {loading ? (
          <p className="user-management-empty">
            Loading invitations...
          </p>
        ) : invitations.length === 0 ? (
          <p className="user-management-empty">
            No analyst invitations found.
          </p>
        ) : (
          <div className="user-management-table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Status</th>
                  <th>Delivery</th>
                  <th>Created At</th>
                  <th>Expires At</th>
                  <th>Actions</th>
                </tr>
              </thead>

              <tbody>
                {invitations.map((item) => {
                  const address = item.email.toLowerCase();

                  const canResend =
                    item.status !== "accepted" &&
                    !acceptedEmails.has(address) &&
                    (
                      item.status === "pending" ||
                      !pendingEmails.has(address)
                    );

                  return (
                    <tr key={item.id}>
                      <td>{item.email}</td>

                      <td>
                        <span
                          className={
                            `invitation-status ${item.status}`
                          }
                        >
                          {STATUS_LABELS[item.status] ||
                            item.status}
                        </span>
                      </td>

                      <td>
                        {item.delivery_status === "sent"
                          ? "Sent"
                          : item.delivery_status === "failed"
                            ? "Failed"
                            : "Pending"}
                      </td>

                      <td>
                        {formatDate(item.created_at)}
                      </td>

                      <td>
                        {formatDate(item.expires_at)}
                      </td>

                      <td>
                        {item.status === "accepted" ? (
                          <span className="invitation-muted">
                            Account created
                          </span>
                        ) : (
                          <div className="invitation-actions">
                            {canResend && (
                              <button
                                type="button"
                                className="invitation-resend"
                                disabled={busy}
                                onClick={() =>
                                  requestAction("resend", item)
                                }
                              >
                                Resend
                              </button>
                            )}

                            {item.status === "pending" && (
                              <button
                                type="button"
                                className="invitation-revoke"
                                disabled={busy}
                                onClick={() =>
                                  requestAction("revoke", item)
                                }
                              >
                                Revoke
                              </button>
                            )}

                            {!canResend &&
                              item.status !== "pending" && (
                                <span className="invitation-muted">
                                  Link inactive
                                </span>
                              )}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

      </section>

      {pendingAction && (
        <dialog
          ref={dialogRef}
          className="invitation-dialog"
          aria-labelledby="invitation-dialog-title"
          aria-describedby="invitation-dialog-description"
          onCancel={(event) => {
            event.preventDefault();
            setPendingAction(null);
          }}
        >
          <h3 id="invitation-dialog-title">
            {pendingAction.action === "resend"
              ? "Resend Invitation?"
              : "Revoke Invitation?"}
          </h3>

          <div className="invitation-dialog-recipient">
            <span>Analyst Email Address</span>
            <strong>
              {pendingAction.invitation.email}
            </strong>
          </div>

          <p id="invitation-dialog-description">
            {pendingAction.action === "resend"
              ? "A new activation link will be sent. The previous invitation link will no longer be valid."
              : "This activation link will become invalid. The invitation history will remain in ThreatLens."}
          </p>

          <div className="invitation-dialog-actions">
            <button
              type="button"
              className="invitation-cancel"
              autoFocus
              onClick={() => setPendingAction(null)}
            >
              Cancel
            </button>

            <button
              type="button"
              className={
                pendingAction.action === "resend"
                  ? "invitation-send"
                  : "invitation-revoke"
              }
              onClick={confirmAction}
            >
              {pendingAction.action === "resend"
                ? "Resend Invitation"
                : "Revoke Invitation"}
            </button>
          </div>
        </dialog>
      )}

    </div>
  );
}

export default AnalystInvitations;
