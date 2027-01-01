import { useEffect, useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Info,
  KeyRound,
  Mail,
  Phone,
  ShieldAlert,
} from "lucide-react";

import {
  RecoveryApiError,
  fetchRemediationSummary,
  remediateEmail,
  remediatePassword,
  remediatePhone,
} from "../api";
import type {
  RemediationIOCResponse,
  RemediationSummaryResponse,
} from "../contracts";
import { AnomalyList, IocToggle } from "./AnomalyList";

export interface RemediationStepProps {
  summary?: RemediationSummaryResponse | null;
  passwordRemediated: boolean;
  onPasswordRemediated: () => void;
  onDeviceReverifyRequired?: () => void;
  onContinue: () => void;
  onActionRecorded?: (action: string) => void;
  onIocReported?: (response: RemediationIOCResponse) => void;
}

type StrengthLevel = "weak" | "fair" | "good" | "strong";

function evaluatePasswordStrength(password: string): {
  level: StrengthLevel;
  label: string;
} {
  let score = 0;
  if (password.length >= 12) score += 1;
  if (password.length >= 16) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/\d/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;

  if (score <= 1) return { level: "weak", label: "Weak" };
  if (score === 2) return { level: "fair", label: "Fair" };
  if (score === 3) return { level: "good", label: "Good" };
  return { level: "strong", label: "Strong" };
}

export function RemediationStep({
  summary: externalSummary,
  passwordRemediated,
  onPasswordRemediated,
  onDeviceReverifyRequired,
  onContinue,
  onActionRecorded,
  onIocReported,
}: RemediationStepProps) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const loadAbortRef = useRef<AbortController | null>(null);
  const actionAbortRef = useRef<AbortController | null>(null);
  const onDeviceReverifyRequiredRef = useRef(onDeviceReverifyRequired);
  const baseId = useId();

  useEffect(() => {
    onDeviceReverifyRequiredRef.current = onDeviceReverifyRequired;
  }, [onDeviceReverifyRequired]);

  const [loadedSummary, setLoadedSummary] =
    useState<RemediationSummaryResponse | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);

  const [actionError, setActionError] = useState<string | null>(null);
  const [actionStatus, setActionStatus] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [passwordError, setPasswordError] = useState<string | null>(null);

  const summary =
    externalSummary !== undefined ? externalSummary : loadedSummary;
  const loading =
    externalSummary === undefined &&
    loadedSummary === null &&
    loadError === null;

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  useEffect(() => {
    if (externalSummary !== undefined) {
      return;
    }
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;

    fetchRemediationSummary({ signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted) return;
        setLoadedSummary(res);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (
          err instanceof RecoveryApiError &&
          err.status === 403 &&
          err.code === "device_reverify_required" &&
          onDeviceReverifyRequiredRef.current !== undefined
        ) {
          onDeviceReverifyRequiredRef.current();
          return;
        }
        setLoadError(
          "Unable to load your recovery summary right now. Please retry.",
        );
      });

    return () => {
      controller.abort();
    };
  }, [externalSummary, reloadTick]);

  useEffect(() => {
    return () => {
      actionAbortRef.current?.abort();
    };
  }, []);

  function nextActionSignal(): AbortSignal {
    actionAbortRef.current?.abort();
    const controller = new AbortController();
    actionAbortRef.current = controller;
    return controller.signal;
  }

  async function handleEmailAction(
    restorePrimary: boolean,
    restoreBackup: boolean,
  ) {
    if (busyAction !== null) return;
    setActionError(null);
    setActionStatus(null);
    setBusyAction("email");
    const signal = nextActionSignal();

    try {
      await remediateEmail(
        { restore_primary: restorePrimary, restore_backup: restoreBackup },
        { signal },
      );
      if (signal.aborted) return;
      const msg = restorePrimary
        ? "Original email settings restored."
        : "Current email settings kept.";
      setActionStatus(msg);
      onActionRecorded?.(msg);
    } catch {
      if (signal.aborted) return;
      setActionError("Unable to update email settings right now.");
    } finally {
      if (!signal.aborted) {
        setBusyAction(null);
      }
    }
  }

  async function handlePhoneAction(restore: boolean) {
    if (busyAction !== null) return;
    setActionError(null);
    setActionStatus(null);
    setBusyAction("phone");
    const signal = nextActionSignal();

    try {
      await remediatePhone({ restore }, { signal });
      if (signal.aborted) return;
      const msg = restore
        ? "Original phone number restored."
        : "Current phone setting kept.";
      setActionStatus(msg);
      onActionRecorded?.(msg);
    } catch {
      if (signal.aborted) return;
      setActionError("Unable to update phone settings right now.");
    } finally {
      if (!signal.aborted) {
        setBusyAction(null);
      }
    }
  }

  async function handlePasswordSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busyAction !== null) return;
    setPasswordError(null);
    setActionError(null);
    setActionStatus(null);

    if (newPassword.length < 12) {
      setPasswordError("Use a new password of at least 12 characters.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordError("Passwords do not match.");
      return;
    }

    setBusyAction("password");
    const signal = nextActionSignal();

    try {
      // Password-only update: do NOT send reset_e2ee: true without wrapped key bytes.
      await remediatePassword(
        { new_password: newPassword, reset_e2ee: false },
        { signal },
      );
      if (signal.aborted) return;
      setNewPassword("");
      setConfirmPassword("");
      const msg = "Sign-in password updated.";
      setActionStatus(msg);
      onActionRecorded?.(msg);
      onPasswordRemediated();
    } catch {
      if (signal.aborted) return;
      setActionError("Unable to update your password right now.");
    } finally {
      if (!signal.aborted) {
        setBusyAction(null);
      }
    }
  }

  const strength =
    newPassword.length > 0 ? evaluatePasswordStrength(newPassword) : null;

  return (
    <section className="card" aria-labelledby={`${baseId}-heading`}>
      <div className="card-header">
        <h2
          id={`${baseId}-heading`}
          ref={headingRef}
          tabIndex={-1}
          className="card-title"
        >
          Review &amp; Remediate Account Changes
        </h2>
        <p className="card-subtitle">
          Review email, phone, MFA, and session activity, and set a new sign-in
          password before completing recovery.
        </p>
      </div>

      <div className="card-body">
        {loading ? (
          <p className="card-subtitle" role="status">
            Loading recovery summary...
          </p>
        ) : null}

        {loadError !== null ? (
          <div className="banner banner--error" role="alert">
            <p className="banner-body">{loadError}</p>
            <div className="button-row">
              <button
                type="button"
                className="btn btn--secondary"
                onClick={() => {
                  setLoadError(null);
                  setReloadTick((prev) => prev + 1);
                }}
              >
                Retry
              </button>
            </div>
          </div>
        ) : null}

        {actionError !== null ? (
          <div className="banner banner--error" role="alert">
            <p className="banner-body">{actionError}</p>
          </div>
        ) : null}

        {actionStatus !== null ? (
          <div className="banner banner--success" role="status">
            <p className="banner-body">
              <CheckCircle2 size={16} aria-hidden="true" /> {actionStatus}
            </p>
          </div>
        ) : null}

        {summary !== null ? (
          <>
            <div className="summary-item">
              <div className="field-label">
                <span>
                  <Mail size={16} aria-hidden="true" /> Primary &amp; backup
                  emails
                </span>
              </div>
              <p className="field-hint">
                Original primary email:{" "}
                <span className="mono">{summary.original_primary_email}</span>
              </p>

              {summary.changed_primary_emails.length > 0 ? (
                <ul className="summary-list">
                  {summary.changed_primary_emails.map((changedEmail) => (
                    <li key={changedEmail} className="summary-item">
                      <div className="field-label">
                        <span className="mono">{changedEmail}</span>
                        <span className="badge badge--warning">
                          <AlertTriangle size={14} aria-hidden="true" /> Changed
                        </span>
                      </div>
                      <IocToggle
                        idPrefix={`email-${changedEmail}`}
                        kind="email_change"
                        value={changedEmail}
                        onReported={onIocReported}
                      />
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="field-hint">No primary email changes recorded.</p>
              )}

              {summary.original_backup_emails.length > 0 ? (
                <p className="field-hint">
                  Original backup emails:{" "}
                  <span className="mono">
                    {summary.original_backup_emails.join(", ")}
                  </span>
                </p>
              ) : null}

              <div className="button-row">
                <button
                  type="button"
                  className="btn btn--primary"
                  disabled={busyAction !== null}
                  onClick={() => void handleEmailAction(true, true)}
                >
                  Restore original emails
                </button>
                <button
                  type="button"
                  className="btn btn--secondary"
                  disabled={busyAction !== null}
                  onClick={() => void handleEmailAction(false, false)}
                >
                  Keep current emails
                </button>
              </div>
            </div>

            {summary.has_original_phone ? (
              <div className="summary-item">
                <div className="field-label">
                  <span>
                    <Phone size={16} aria-hidden="true" /> Phone number
                  </span>
                </div>
                <p className="field-hint">
                  A phone number existed on your account before recovery.
                </p>
                <div className="button-row">
                  <button
                    type="button"
                    className="btn btn--primary"
                    disabled={busyAction !== null}
                    onClick={() => void handlePhoneAction(true)}
                  >
                    Restore original phone
                  </button>
                  <button
                    type="button"
                    className="btn btn--secondary"
                    disabled={busyAction !== null}
                    onClick={() => void handlePhoneAction(false)}
                  >
                    Keep current phone
                  </button>
                </div>
                <p className="field-hint">
                  Flagging a phone number directly as suspicious is not yet
                  available in the browser portal.
                </p>
              </div>
            ) : null}

            <div className="summary-item">
              <div className="field-label">
                <span>
                  <KeyRound size={16} aria-hidden="true" /> Set a new sign-in
                  password (required)
                </span>
                {passwordRemediated ? (
                  <span className="badge badge--success">
                    <CheckCircle2 size={14} aria-hidden="true" /> Updated
                  </span>
                ) : (
                  <span className="badge badge--warning">Required</span>
                )}
              </div>

              <div className="banner banner--info">
                <p className="banner-title">
                  <Info size={16} aria-hidden="true" /> End-to-end encryption
                  (E2EE) notice
                </p>
                <p className="banner-body">
                  Changing your password here updates your sign-in password
                  only. You will be prompted to re-encrypt or reset your E2EE
                  keys inside the Concord Voice desktop or mobile app on your
                  next sign-in.
                </p>
              </div>

              <form
                className="form"
                onSubmit={(e) => void handlePasswordSubmit(e)}
              >
                <div className="field">
                  <label
                    className="field-label"
                    htmlFor={`${baseId}-new-password`}
                  >
                    New password
                  </label>
                  <input
                    id={`${baseId}-new-password`}
                    name="new_password"
                    type="password"
                    className="input"
                    required
                    autoComplete="new-password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                  />
                  {strength !== null ? (
                    <div className="strength-meter" aria-live="polite">
                      <div className="strength-bar">
                        <div
                          className={`strength-fill strength-fill--${strength.level}`}
                        />
                      </div>
                      <p className="strength-label">
                        Strength: {strength.label} (checked locally)
                      </p>
                    </div>
                  ) : null}
                </div>

                <div className="field">
                  <label
                    className="field-label"
                    htmlFor={`${baseId}-confirm-password`}
                  >
                    Confirm new password
                  </label>
                  <input
                    id={`${baseId}-confirm-password`}
                    name="confirm_password"
                    type="password"
                    className="input"
                    required
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                  />
                </div>

                {passwordError !== null ? (
                  <p className="field-error" role="alert">
                    {passwordError}
                  </p>
                ) : null}

                <button
                  type="submit"
                  className="btn btn--primary"
                  disabled={busyAction !== null}
                >
                  {busyAction === "password"
                    ? "Updating password..."
                    : "Update sign-in password"}
                </button>
              </form>
            </div>

            <div className="summary-item">
              <div className="field-label">
                <span>
                  <ShieldAlert size={16} aria-hidden="true" /> MFA factors
                  (read-only)
                </span>
              </div>
              <div className="banner banner--info">
                <p className="banner-body">
                  MFA factor editing is temporarily unavailable inside the
                  browser recovery portal (503). Review any factors added after
                  the change below and flag anything you do not recognize.
                </p>
              </div>
              {summary.post_change_mfa_methods.length > 0 ? (
                <ul className="summary-list">
                  {summary.post_change_mfa_methods.map((method) => (
                    <li key={method} className="summary-item">
                      <div className="field-label">
                        <span className="mono">{method}</span>
                        <span className="badge badge--danger">
                          <AlertTriangle size={14} aria-hidden="true" /> Added
                          after change
                        </span>
                      </div>
                      <IocToggle
                        idPrefix={`mfa-${method}`}
                        kind="mfa_factor"
                        value={method}
                        metadata={{ factor_type: method }}
                        onReported={onIocReported}
                      />
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="field-hint">
                  No MFA factors were added after the change.
                </p>
              )}
            </div>

            <div className="field">
              <h3 className="card-title">Session activity &amp; anomalies</h3>
              <AnomalyList
                anomalies={summary.anomalies}
                onIocReported={onIocReported}
              />
            </div>
          </>
        ) : null}
      </div>

      <div className="card-footer">
        <button
          type="button"
          className="btn btn--primary"
          disabled={
            !passwordRemediated ||
            loading ||
            summary === null ||
            loadError !== null ||
            busyAction !== null
          }
          onClick={onContinue}
        >
          Continue to final review
        </button>
        {!passwordRemediated ? (
          <p className="field-hint">
            Set a new sign-in password above to continue.
          </p>
        ) : loadError !== null ? (
          <p className="field-hint">
            Your recovery summary failed to load. Retry loading it above to
            continue.
          </p>
        ) : summary === null ? (
          <p className="field-hint">
            Wait for your recovery summary to finish loading before continuing.
          </p>
        ) : null}
      </div>
    </section>
  );
}
