import { useEffect, useRef, useState } from "react";

import threatLensLogo from "../assets/threatlens-logo.png";

import {
  validateInvitation,
  activateAccount,
} from "../services/invitations";

import "./Login.css";
import "./ActivateAccount.css";

function ActivateAccount({ invitationToken }) {
  const tokenRef = useRef(invitationToken);
  const submittingRef = useRef(false);

  const [invitation, setInvitation] = useState(null);

  const [status, setStatus] = useState(
    invitationToken ? "checking" : "invalid"
  );

  const [retryVersion, setRetryVersion] = useState(0);

  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");

  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!tokenRef.current) return;

    const controller = new AbortController();

    setStatus("checking");
    setError("");

    async function checkInvitation() {
      try {
        const result = await validateInvitation(
          tokenRef.current,
          controller.signal
        );

        if (controller.signal.aborted) return;

        if (
          typeof result.email !== "string" ||
          result.role !== "analyst"
        ) {
          throw new Error("Invalid invitation response.");
        }

        setInvitation(result);
        setStatus("ready");

      } catch (err) {
        if (controller.signal.aborted) return;

        setInvitation(null);

        if (err.status === 400) {
          tokenRef.current = null;
          setStatus("invalid");
        } else {
          setError(
            err.status === 429
              ? "Too many requests. Please try again later."
              : "Unable to verify the invitation. Please try again."
          );

          setStatus("unavailable");
        }
      }
    }

    checkInvitation();

    return () => controller.abort();

  }, [retryVersion]);

  const passwordLength = Array.from(password).length;

  const validLength =
    passwordLength >= 15 &&
    passwordLength <= 128;

  const passwordsMatch =
    password.length > 0 &&
    password === confirmation;

  async function handleActivate(event) {
    event.preventDefault();

    if (
      submittingRef.current ||
      !tokenRef.current ||
      status !== "ready" ||
      !validLength ||
      !passwordsMatch
    ) {
      return;
    }

    submittingRef.current = true;

    setSubmitting(true);
    setError("");

    try {
      await activateAccount(
        tokenRef.current,
        password,
        confirmation
      );

      tokenRef.current = null;

      setPassword("");
      setConfirmation("");
      setShowPassword(false);
      setInvitation(null);
      setStatus("success");

    } catch (err) {
      if (err.status === 400) {
        // The invitation may have expired or been revoked
        // since the page originally loaded.
        if (
          err.message === "Invalid or unavailable invitation."
        ) {
          tokenRef.current = null;

          setPassword("");
          setConfirmation("");
          setInvitation(null);
          setStatus("invalid");

        } else {
          setError(err.message);
        }

      } else if (err.status === 429) {
        setError(
          "Too many requests. Please try again later."
        );

      } else {
        setError(
          "Unable to confirm account activation. " +
          "If the account was created, you can sign in " +
          "using your new password."
        );
      }

    } finally {
      submittingRef.current = false;
      setSubmitting(false);
    }
  }

  function returnToSignIn() {
    tokenRef.current = null;
    setPassword("");
    setConfirmation("");

    window.location.replace("/");
  }

  return (
    <div className="login-page activation-page">

      <div className="login-container activation-container">

        <div className="login-brand">
          <img
            src={threatLensLogo}
            alt="ThreatLens"
            className="login-brand-image"
          />
        </div>

        {status === "checking" && (
          <section
            className="login-form activation-state"
            aria-live="polite"
          >
            <div
              className="activation-spinner"
              aria-hidden="true"
            />

            <h2>Verifying Invitation</h2>

            <p>
              Checking your secure ThreatLens invitation...
            </p>
          </section>
        )}

        {status === "invalid" && (
          <section className="login-form activation-state">

            <span
              className="activation-state-icon invalid"
              aria-hidden="true"
            >
              !
            </span>

            <h2>Invitation Unavailable</h2>

            <p role="alert">
              This invitation is invalid, expired,
              revoked, or has already been used.
            </p>

            <p>
              If you refreshed this page, reopen the
              original invitation email. Otherwise,
              contact your ThreatLens administrator
              for a new invitation.
            </p>

            <button
              type="button"
              className="login-submit"
              onClick={returnToSignIn}
            >
              Return to ThreatLens
            </button>

          </section>
        )}

        {status === "unavailable" && (
          <section className="login-form activation-state">

            <h2>Unable to Verify Invitation</h2>

            <p role="alert">{error}</p>

            <button
              type="button"
              className="login-submit"
              onClick={() =>
                setRetryVersion((version) => version + 1)
              }
            >
              Try Again
            </button>

            <button
              type="button"
              className="activation-secondary"
              onClick={returnToSignIn}
            >
              Return to ThreatLens
            </button>

          </section>
        )}

        {status === "ready" && invitation && (
          <form
            className="login-form activation-form"
            onSubmit={handleActivate}
          >

            <h2>Activate Your Account</h2>

            <p className="login-description">
              You have been invited to join ThreatLens.
              Create your password to get started.
            </p>

            <label htmlFor="activation-email">
              Email Address
            </label>

            <input
              id="activation-email"
              type="email"
              value={invitation.email}
              autoComplete="username"
              readOnly
              className="activation-readonly"
            />

            <label htmlFor="activation-role">
              Account Role
            </label>

            <input
              id="activation-role"
              type="text"
              value="Security Analyst"
              readOnly
              className="activation-readonly"
            />

            <label htmlFor="activation-password">
              Create Password
            </label>

            <div className="password-field">

              <input
                id="activation-password"
                type={showPassword ? "text" : "password"}
                value={password}
                placeholder="Create your password"
                autoComplete="new-password"
                onChange={(event) =>
                  setPassword(event.target.value)
                }
                disabled={submitting}
                required
              />

              <button
                type="button"
                aria-label={
                  showPassword
                    ? "Hide passwords"
                    : "Show passwords"
                }
                onClick={() =>
                  setShowPassword((previous) => !previous)
                }
              >
                {showPassword ? "Hide" : "Show"}
              </button>

            </div>

            <label htmlFor="activation-confirmation">
              Confirm Password
            </label>

            <input
              id="activation-confirmation"
              type={showPassword ? "text" : "password"}
              value={confirmation}
              placeholder="Confirm your password"
              autoComplete="new-password"
              onChange={(event) =>
                setConfirmation(event.target.value)
              }
              disabled={submitting}
              required
            />

            <div className="activation-password-rules">

              <div
                className={
                  validLength ? "satisfied" : ""
                }
              >
                <span aria-hidden="true">
                  {validLength ? "✓" : "○"}
                </span>

                Password contains 15–128 characters
              </div>

              <div
                className={
                  passwordsMatch ? "satisfied" : ""
                }
              >
                <span aria-hidden="true">
                  {passwordsMatch ? "✓" : "○"}
                </span>

                Passwords match
              </div>

            </div>

            {error && (
              <p className="login-error" role="alert">
                {error}
              </p>
            )}

            <button
              className="login-submit"
              type="submit"
              disabled={
                submitting ||
                !validLength ||
                !passwordsMatch
              }
            >
              {submitting
                ? "Activating Account..."
                : "Activate Account"}
            </button>

            <p className="activation-security-note">
              Your password is private. ThreatLens
              administrators cannot retrieve it.
            </p>

          </form>
        )}

        {status === "success" && (
          <section
            className="login-form activation-state"
            aria-live="polite"
          >

            <span
              className="activation-state-icon success"
              aria-hidden="true"
            >
              ✓
            </span>

            <h2>Account Activated</h2>

            <p>
              Your ThreatLens account has been created
              successfully.
            </p>

            <p>
              You can now sign in with your email address
              and your new password.
            </p>

            <p>
              Your administrator must assign you to a
              client before you can access its security
              information.
            </p>

            <button
              type="button"
              className="login-submit"
              onClick={returnToSignIn}
            >
              Continue to ThreatLens
            </button>

            <p className="activation-security-note">
              If another account is already signed in
              on this browser, sign out before using
              your new account.
            </p>

          </section>
        )}

        <p className="activation-footer">
          ThreatLens · Secure Account Activation
        </p>

      </div>
    </div>
  );
}

export default ActivateAccount;
