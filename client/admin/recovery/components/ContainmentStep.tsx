import { useEffect, useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import { AlertTriangle, Info, Lock, ShieldAlert } from "lucide-react";

import { RecoveryApiError, confirmContainment } from "../api";
import type { ContainmentConfirmResponse } from "../contracts";

export type ContainmentMode = "warning" | "auth";

export interface ContainmentStepProps {
  mode: ContainmentMode;
  onContinue: () => void;
  onBack: () => void;
  onExit: () => void;
  onConfirmed: (response: ContainmentConfirmResponse) => void;
}

const UNIFORM_CONTAINMENT_ERROR =
  "We could not verify those recovery details. Check your information and try again.";

const NO_CHANNEL_ERROR =
  "Recovery is unavailable because no verified recovery channel exists on this account.";

const GENERIC_CONTAINMENT_ERROR =
  "Unable to start account recovery right now. Please try again later.";

function mapContainmentError(err: unknown): string {
  if (err instanceof RecoveryApiError) {
    if (err.status === 401 || err.code === "recovery_containment_failed") {
      return UNIFORM_CONTAINMENT_ERROR;
    }
    if (err.status === 409 && err.code === "recovery_unavailable_no_channel") {
      return NO_CHANNEL_ERROR;
    }
  }
  return GENERIC_CONTAINMENT_ERROR;
}

export function ContainmentStep({
  mode,
  onContinue,
  onBack,
  onExit,
  onConfirmed,
}: ContainmentStepProps) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const abortRef = useRef<AbortController | null>(null);
  const baseId = useId();

  const [email, setEmail] = useState("");
  const [oldPassword, setOldPassword] = useState("");
  const [mfaMethod, setMfaMethod] = useState<"totp" | "backup_code">("totp");
  const [mfaCode, setMfaCode] = useState("");
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    headingRef.current?.focus();
  }, [mode]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;

    setErrorMessage(null);
    setSubmitting(true);

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const trimmedReason = reason.trim();
      const response = await confirmContainment(
        {
          email: email.trim(),
          old_password: oldPassword,
          mfa_method: mfaMethod,
          mfa_code: mfaCode.trim(),
          ...(trimmedReason.length > 0 ? { reason: trimmedReason } : {}),
        },
        { signal: controller.signal },
      );
      if (controller.signal.aborted) return;
      onConfirmed(response);
    } catch (err) {
      if (controller.signal.aborted) return;
      setErrorMessage(mapContainmentError(err));
    } finally {
      if (!controller.signal.aborted) {
        setSubmitting(false);
      }
    }
  }

  if (mode === "warning") {
    return (
      <section className="card" aria-labelledby={`${baseId}-heading`}>
        <div className="card-header">
          <h2
            id={`${baseId}-heading`}
            ref={headingRef}
            tabIndex={-1}
            className="card-title"
          >
            Security Warning &amp; Containment
          </h2>
          <p className="card-subtitle">
            Read these steps carefully before locking your account into Recovery
            Mode.
          </p>
        </div>

        <div className="card-body">
          <div className="banner banner--warning" role="alert">
            <p className="banner-title">
              <AlertTriangle size={16} aria-hidden="true" /> Suspected device
              compromise?
            </p>
            <p className="banner-body">
              If you suspect malware or compromise on this device, stop using it
              immediately. Continue recovery from another clean device on a
              separate network (for example, a mobile phone on cellular data,
              not the same Wi-Fi network).
            </p>
          </div>

          <div className="banner banner--info">
            <p className="banner-title">
              <Info size={16} aria-hidden="true" /> Info-stealer risks
            </p>
            <p className="banner-body">
              Info-stealing malware can access your email account, delete
              recovery or verification codes, and create hidden email forwarding
              rules so attackers intercept future security messages. Check your
              email account rules and security settings from a clean device.
            </p>
          </div>

          <div className="banner banner--error">
            <p className="banner-title">
              <ShieldAlert size={16} aria-hidden="true" /> What Recovery Mode
              does
            </p>
            <ul className="banner-body">
              <li>
                Locks your account into{" "}
                <span className="mono">in_recovery</span> state immediately.
              </li>
              <li>
                Revokes all active sessions across all devices immediately.
              </li>
              <li>Blocks normal account access until recovery is completed.</li>
              <li>
                Enforces a 72-hour <span className="mono">post_recovery</span>{" "}
                lock after completion to prevent further sensitive changes.
              </li>
            </ul>
          </div>
        </div>

        <div className="card-footer">
          <div className="button-row">
            <button
              type="button"
              className="btn btn--primary"
              onClick={onContinue}
            >
              Continue
            </button>
            <button
              type="button"
              className="btn btn--secondary"
              onClick={onExit}
            >
              Exit
            </button>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="card" aria-labelledby={`${baseId}-heading`}>
      <div className="card-header">
        <h2
          id={`${baseId}-heading`}
          ref={headingRef}
          tabIndex={-1}
          className="card-title"
        >
          Lock Account &amp; Verify Previous Credentials
        </h2>
        <p className="card-subtitle">
          Enter your previous primary email address, previous password, and a
          pre-change MFA code to place your account into Recovery Mode.
        </p>
      </div>

      <div className="card-body">
        {errorMessage !== null ? (
          <div className="banner banner--error" role="alert">
            <p className="banner-title">
              <Lock size={16} aria-hidden="true" /> Containment failed
            </p>
            <p className="banner-body">{errorMessage}</p>
          </div>
        ) : null}

        <div className="banner banner--info">
          <p className="banner-title">
            <Info size={16} aria-hidden="true" /> Google / Apple SSO note
          </p>
          <p className="banner-body">
            Google/Apple SSO browser re-verification is not yet available in
            this portal. Use your previous password and a TOTP or backup code.
          </p>
        </div>

        <form className="form" onSubmit={(e) => void handleSubmit(e)}>
          <div className="field">
            <label className="field-label" htmlFor={`${baseId}-email`}>
              Previous primary email
            </label>
            <input
              id={`${baseId}-email`}
              name="email"
              type="email"
              className="input"
              required
              autoComplete="off"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          <div className="field">
            <label className="field-label" htmlFor={`${baseId}-old-password`}>
              Previous password
            </label>
            <input
              id={`${baseId}-old-password`}
              name="old_password"
              type="password"
              className="input"
              required
              autoComplete="off"
              value={oldPassword}
              onChange={(e) => setOldPassword(e.target.value)}
            />
          </div>

          <div className="field">
            <label className="field-label" htmlFor={`${baseId}-mfa-method`}>
              Pre-change MFA method
            </label>
            <select
              id={`${baseId}-mfa-method`}
              name="mfa_method"
              className="select"
              value={mfaMethod}
              onChange={(e) => {
                const value = e.target.value;
                if (value === "totp" || value === "backup_code") {
                  setMfaMethod(value);
                }
              }}
            >
              <option value="totp">Authenticator app (TOTP)</option>
              <option value="backup_code">Backup code</option>
              <option value="webauthn" disabled>
                Security key / passkey (WebAuthn — unavailable in this portal)
              </option>
            </select>
            <p className="field-hint">
              WebAuthn / passkey verification is currently unavailable in this
              browser recovery portal.
            </p>
          </div>

          <div className="field">
            <label className="field-label" htmlFor={`${baseId}-mfa-code`}>
              MFA code
            </label>
            <input
              id={`${baseId}-mfa-code`}
              name="mfa_code"
              type="text"
              className="input mono"
              required
              autoComplete="off"
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
            />
          </div>

          <div className="field">
            <label className="field-label" htmlFor={`${baseId}-reason`}>
              Reason (optional)
            </label>
            <textarea
              id={`${baseId}-reason`}
              name="reason"
              className="textarea"
              maxLength={500}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </div>

          <div className="button-row">
            <button
              type="submit"
              className="btn btn--danger"
              disabled={submitting}
            >
              {submitting ? "Locking account..." : "Lock account & continue"}
            </button>
            <button
              type="button"
              className="btn btn--secondary"
              onClick={onBack}
              disabled={submitting}
            >
              Back
            </button>
            <button
              type="button"
              className="btn btn--ghost"
              onClick={onExit}
              disabled={submitting}
            >
              Exit
            </button>
          </div>
        </form>
      </div>
    </section>
  );
}
