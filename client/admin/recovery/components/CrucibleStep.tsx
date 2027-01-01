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
  reverifyCrucible,
  sendCrucibleCode,
  verifyCrucibleFactor,
} from "../api";
import type { CrucibleChannel, DeliverableCrucibleChannel } from "../contracts";

export interface CrucibleStepProps {
  requiredChannels: CrucibleChannel[];
  verifiedChannels: CrucibleChannel[];
  initialReverifyRequired?: boolean;
  onChannelVerified: (
    channel: CrucibleChannel,
    cruciblePassed: boolean,
  ) => void;
  onPassed: () => void;
}

const COOLDOWN_SECONDS = 60;

const DELIVERABLE_CHANNELS: readonly DeliverableCrucibleChannel[] = [
  "primary_email",
  "backup_email",
  "phone",
];

function isDeliverableChannel(
  channel: CrucibleChannel,
): channel is DeliverableCrucibleChannel {
  return DELIVERABLE_CHANNELS.some((item) => item === channel);
}

function channelLabel(channel: DeliverableCrucibleChannel): string {
  switch (channel) {
    case "primary_email":
      return "Primary email";
    case "backup_email":
      return "Backup email";
    case "phone":
      return "Phone (SMS)";
  }
}

function channelIcon(channel: DeliverableCrucibleChannel) {
  switch (channel) {
    case "primary_email":
    case "backup_email":
      return <Mail size={16} aria-hidden="true" />;
    case "phone":
      return <Phone size={16} aria-hidden="true" />;
  }
}

function mapCrucibleError(err: unknown): {
  needsReverify: boolean;
  message: string;
} {
  if (err instanceof RecoveryApiError) {
    if (err.status === 403 && err.code === "device_reverify_required") {
      return {
        needsReverify: true,
        message:
          "Please re-verify your previous password and pre-change MFA code to continue on this device.",
      };
    }
    if (err.status === 401 || err.code === "crucible_verification_failed") {
      return {
        needsReverify: false,
        message: "Verification failed. Check your input and try again.",
      };
    }
    if (err.status === 429 || err.code === "challenge_rate_limited") {
      return {
        needsReverify: false,
        message:
          "Too many verification attempts. Wait before trying again, or your challenge attempts may be exhausted.",
      };
    }
  }
  return {
    needsReverify: false,
    message: "Unable to complete verification right now. Please try again.",
  };
}

export function CrucibleStep({
  requiredChannels,
  verifiedChannels,
  initialReverifyRequired = false,
  onChannelVerified,
  onPassed,
}: CrucibleStepProps) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const mountedRef = useRef(true);
  const controllersRef = useRef<Set<AbortController>>(new Set());
  const baseId = useId();

  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [reverifyRequired, setReverifyRequired] = useState(
    initialReverifyRequired,
  );
  const [phoneUnavailable, setPhoneUnavailable] = useState(false);

  const [reverifyPassword, setReverifyPassword] = useState("");
  const [reverifyMfaMethod, setReverifyMfaMethod] = useState<
    "totp" | "backup_code"
  >("totp");
  const [reverifyMfaCode, setReverifyMfaCode] = useState("");
  const [reverifying, setReverifying] = useState(false);

  const [channelCodes, setChannelCodes] = useState<Record<string, string>>({});
  const [cooldowns, setCooldowns] = useState<Record<string, number>>({});
  const [sendingChannel, setSendingChannel] = useState<string | null>(null);
  const [verifyingChannel, setVerifyingChannel] = useState<string | null>(null);

  const [oldPasswordInput, setOldPasswordInput] = useState("");
  const [mfaMethod, setMfaMethod] = useState<"totp" | "backup_code">("totp");
  const [mfaCode, setMfaCode] = useState("");

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    const controllers = controllersRef.current;
    return () => {
      mountedRef.current = false;
      for (const controller of controllers) {
        controller.abort();
      }
      controllers.clear();
    };
  }, []);

  const hasActiveCooldown = Object.values(cooldowns).some((v) => v > 0);

  useEffect(() => {
    if (!hasActiveCooldown) return;
    const intervalId = window.setInterval(() => {
      setCooldowns((prev) => {
        const next: Record<string, number> = {};
        for (const [key, val] of Object.entries(prev)) {
          if (val > 1) {
            next[key] = val - 1;
          }
        }
        return next;
      });
    }, 1000);
    return () => {
      window.clearInterval(intervalId);
    };
  }, [hasActiveCooldown]);

  const verifiedSet = new Set<CrucibleChannel>(verifiedChannels);
  const requiredDeliverable = requiredChannels.filter(isDeliverableChannel);
  const isPrimaryOnly =
    requiredChannels.length === 1 && requiredChannels[0] === "primary_email";
  const oldPasswordVerified = verifiedSet.has("old_password");
  const mfaVerified =
    verifiedSet.has("totp") ||
    verifiedSet.has("backup_code") ||
    verifiedSet.has("webauthn");

  function createRequestController(): AbortController {
    const controller = new AbortController();
    controllersRef.current.add(controller);
    return controller;
  }

  function releaseRequestController(controller: AbortController) {
    controllersRef.current.delete(controller);
  }

  async function handleReverify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (reverifying) return;
    setErrorMessage(null);
    setStatusMessage(null);
    setReverifying(true);
    const controller = createRequestController();
    const { signal } = controller;

    try {
      const res = await reverifyCrucible(
        {
          old_password: reverifyPassword,
          mfa_method: reverifyMfaMethod,
          mfa_code: reverifyMfaCode.trim(),
        },
        { signal },
      );
      if (signal.aborted) return;
      if (res.reverified) {
        setReverifyRequired(false);
        setReverifyPassword("");
        setReverifyMfaCode("");
        setStatusMessage("Device re-verified. You may continue verification.");
      } else {
        setErrorMessage("Device re-verification failed. Please try again.");
      }
    } catch (err) {
      if (signal.aborted) return;
      const mapped = mapCrucibleError(err);
      setErrorMessage(mapped.message);
    } finally {
      releaseRequestController(controller);
      if (mountedRef.current) {
        setReverifying(false);
      }
    }
  }

  async function handleSendCode(channel: DeliverableCrucibleChannel) {
    if (sendingChannel !== null) return;
    const remaining = cooldowns[channel] ?? 0;
    if (remaining > 0) return;

    setErrorMessage(null);
    setStatusMessage(null);
    setSendingChannel(channel);
    const controller = createRequestController();
    const { signal } = controller;

    try {
      await sendCrucibleCode({ channel }, { signal });
      if (signal.aborted) return;
      setCooldowns((prev) => ({ ...prev, [channel]: COOLDOWN_SECONDS }));
      setStatusMessage(
        `A verification code was sent to your ${channelLabel(channel).toLowerCase()}.`,
      );
    } catch (err) {
      if (signal.aborted) return;
      if (
        channel === "phone" &&
        err instanceof RecoveryApiError &&
        err.status === 503
      ) {
        setPhoneUnavailable(true);
        return;
      }
      const mapped = mapCrucibleError(err);
      if (mapped.needsReverify) {
        setReverifyRequired(true);
      }
      setErrorMessage(mapped.message);
    } finally {
      releaseRequestController(controller);
      if (mountedRef.current) {
        setSendingChannel(null);
      }
    }
  }

  async function handleVerifyChannel(
    event: FormEvent<HTMLFormElement>,
    channel: DeliverableCrucibleChannel,
  ) {
    event.preventDefault();
    if (verifyingChannel !== null) return;
    const code = (channelCodes[channel] ?? "").trim();
    if (code.length === 0) return;

    setErrorMessage(null);
    setStatusMessage(null);
    setVerifyingChannel(channel);
    const controller = createRequestController();
    const { signal } = controller;

    try {
      const res = await verifyCrucibleFactor({ channel, code }, { signal });
      if (signal.aborted) return;
      if (res.verified) {
        setChannelCodes((prev) => ({ ...prev, [channel]: "" }));
        onChannelVerified(res.channel, res.crucible_passed);
        setStatusMessage(`${channelLabel(channel)} verified.`);
        if (res.crucible_passed) {
          onPassed();
        }
      } else {
        setErrorMessage("Verification failed. Check the code and try again.");
      }
    } catch (err) {
      if (signal.aborted) return;
      const mapped = mapCrucibleError(err);
      if (mapped.needsReverify) {
        setReverifyRequired(true);
      }
      setErrorMessage(mapped.message);
    } finally {
      releaseRequestController(controller);
      if (mountedRef.current) {
        setVerifyingChannel(null);
      }
    }
  }

  async function handleVerifyOldPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (verifyingChannel !== null || oldPasswordInput.length === 0) return;

    setErrorMessage(null);
    setStatusMessage(null);
    setVerifyingChannel("old_password");
    const controller = createRequestController();
    const { signal } = controller;

    try {
      const res = await verifyCrucibleFactor(
        { channel: "old_password", old_password: oldPasswordInput },
        { signal },
      );
      if (signal.aborted) return;
      if (res.verified) {
        setOldPasswordInput("");
        onChannelVerified(res.channel, res.crucible_passed);
        setStatusMessage("Previous password verified.");
        if (res.crucible_passed) {
          onPassed();
        }
      } else {
        setErrorMessage("Verification failed. Check your input and try again.");
      }
    } catch (err) {
      if (signal.aborted) return;
      const mapped = mapCrucibleError(err);
      if (mapped.needsReverify) {
        setReverifyRequired(true);
      }
      setErrorMessage(mapped.message);
    } finally {
      releaseRequestController(controller);
      if (mountedRef.current) {
        setVerifyingChannel(null);
      }
    }
  }

  async function handleVerifyMfa(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (verifyingChannel !== null || mfaCode.trim().length === 0) return;

    setErrorMessage(null);
    setStatusMessage(null);
    setVerifyingChannel(mfaMethod);
    const controller = createRequestController();
    const { signal } = controller;

    try {
      const res = await verifyCrucibleFactor(
        { channel: mfaMethod, code: mfaCode.trim() },
        { signal },
      );
      if (signal.aborted) return;
      if (res.verified) {
        setMfaCode("");
        onChannelVerified(res.channel, res.crucible_passed);
        setStatusMessage("Pre-change MFA verified.");
        if (res.crucible_passed) {
          onPassed();
        }
      } else {
        setErrorMessage("Verification failed. Check your code and try again.");
      }
    } catch (err) {
      if (signal.aborted) return;
      const mapped = mapCrucibleError(err);
      if (mapped.needsReverify) {
        setReverifyRequired(true);
      }
      setErrorMessage(mapped.message);
    } finally {
      releaseRequestController(controller);
      if (mountedRef.current) {
        setVerifyingChannel(null);
      }
    }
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
          Verify Your Identity
        </h2>
        <p className="card-subtitle">
          Complete every required verification factor to unlock account
          remediation.
        </p>
      </div>

      <div className="card-body">
        {errorMessage !== null ? (
          <div className="banner banner--error" role="alert">
            <p className="banner-title">
              <AlertTriangle size={16} aria-hidden="true" /> Verification issue
            </p>
            <p className="banner-body">{errorMessage}</p>
          </div>
        ) : null}

        {statusMessage !== null ? (
          <div className="banner banner--success" role="status">
            <p className="banner-body">
              <CheckCircle2 size={16} aria-hidden="true" /> {statusMessage}
            </p>
          </div>
        ) : null}

        {isPrimaryOnly ? (
          <div className="banner banner--info">
            <p className="banner-title">
              <Info size={16} aria-hidden="true" /> Primary email only
            </p>
            <p className="banner-body">
              Only your primary email channel is on file for code delivery. You
              must still verify your previous password and pre-change MFA factor
              to complete identity verification.
            </p>
          </div>
        ) : null}

        {reverifyRequired ? (
          <div className="banner banner--warning" role="alert">
            <p className="banner-title">
              <ShieldAlert size={16} aria-hidden="true" /> Device
              re-verification required
            </p>
            <p className="banner-body">
              Your session changed devices or requires re-authentication. Enter
              your previous password and a pre-change MFA code to continue.
            </p>
            <form className="form" onSubmit={(e) => void handleReverify(e)}>
              <div className="field">
                <label
                  className="field-label"
                  htmlFor={`${baseId}-reverify-password`}
                >
                  Previous password
                </label>
                <input
                  id={`${baseId}-reverify-password`}
                  type="password"
                  className="input"
                  required
                  autoComplete="off"
                  value={reverifyPassword}
                  onChange={(e) => setReverifyPassword(e.target.value)}
                />
              </div>
              <div className="field">
                <label
                  className="field-label"
                  htmlFor={`${baseId}-reverify-method`}
                >
                  Pre-change MFA method
                </label>
                <select
                  id={`${baseId}-reverify-method`}
                  className="select"
                  value={reverifyMfaMethod}
                  onChange={(e) => {
                    const value = e.target.value;
                    if (value === "totp" || value === "backup_code") {
                      setReverifyMfaMethod(value);
                    }
                  }}
                >
                  <option value="totp">Authenticator app (TOTP)</option>
                  <option value="backup_code">Backup code</option>
                  <option value="webauthn" disabled>
                    Security key / passkey (WebAuthn — unavailable)
                  </option>
                </select>
              </div>
              <div className="field">
                <label
                  className="field-label"
                  htmlFor={`${baseId}-reverify-code`}
                >
                  MFA code
                </label>
                <input
                  id={`${baseId}-reverify-code`}
                  type="text"
                  className="input mono"
                  required
                  autoComplete="off"
                  value={reverifyMfaCode}
                  onChange={(e) => setReverifyMfaCode(e.target.value)}
                />
              </div>
              <button
                type="submit"
                className="btn btn--primary"
                disabled={reverifying}
              >
                {reverifying ? "Re-verifying..." : "Re-verify device"}
              </button>
            </form>
          </div>
        ) : null}

        {requiredDeliverable.map((channel) => {
          const isVerified = verifiedSet.has(channel);
          const cooldown = cooldowns[channel] ?? 0;
          const isSending = sendingChannel === channel;
          const isVerifying = verifyingChannel === channel;
          const codeValue = channelCodes[channel] ?? "";
          const showPhone503 = channel === "phone" && phoneUnavailable;

          return (
            <div key={channel} className="summary-item">
              <div className="field-label">
                <span>
                  {channelIcon(channel)} {channelLabel(channel)}
                </span>
                {isVerified ? (
                  <span className="badge badge--success">
                    <CheckCircle2 size={14} aria-hidden="true" /> Verified
                  </span>
                ) : (
                  <span className="badge badge--warning">Required</span>
                )}
              </div>

              {showPhone503 ? (
                <div className="banner banner--warning" role="alert">
                  <p className="banner-title">
                    SMS delivery temporarily unavailable
                  </p>
                  <p className="banner-body">
                    The phone verification service is temporarily unavailable
                    (503). Do not retry repeatedly; try again later or contact
                    your server administrator if the issue persists.
                  </p>
                </div>
              ) : null}

              {!isVerified ? (
                <form
                  className="form"
                  onSubmit={(e) => void handleVerifyChannel(e, channel)}
                >
                  <div className="button-row">
                    <button
                      type="button"
                      className="btn btn--secondary"
                      disabled={isSending || cooldown > 0 || showPhone503}
                      onClick={() => void handleSendCode(channel)}
                    >
                      {cooldown > 0
                        ? `Resend in ${cooldown}s`
                        : isSending
                          ? "Sending..."
                          : "Send code"}
                    </button>
                  </div>
                  <div className="field">
                    <label
                      className="field-label"
                      htmlFor={`${baseId}-code-${channel}`}
                    >
                      6-digit {channelLabel(channel).toLowerCase()} code
                    </label>
                    <input
                      id={`${baseId}-code-${channel}`}
                      type="text"
                      inputMode="numeric"
                      className="input mono"
                      autoComplete="off"
                      maxLength={6}
                      value={codeValue}
                      onChange={(e) =>
                        setChannelCodes((prev) => ({
                          ...prev,
                          [channel]: e.target.value,
                        }))
                      }
                    />
                  </div>
                  <button
                    type="submit"
                    className="btn btn--primary"
                    disabled={isVerifying || codeValue.trim().length === 0}
                  >
                    {isVerifying
                      ? "Verifying..."
                      : `Verify ${channelLabel(channel).toLowerCase()}`}
                  </button>
                </form>
              ) : null}
            </div>
          );
        })}

        <div className="summary-item">
          <div className="field-label">
            <span>
              <KeyRound size={16} aria-hidden="true" /> Previous password
            </span>
            {oldPasswordVerified ? (
              <span className="badge badge--success">
                <CheckCircle2 size={14} aria-hidden="true" /> Verified
              </span>
            ) : (
              <span className="badge badge--warning">Required</span>
            )}
          </div>
          {!oldPasswordVerified ? (
            <form
              className="form"
              onSubmit={(e) => void handleVerifyOldPassword(e)}
            >
              <div className="field">
                <label
                  className="field-label"
                  htmlFor={`${baseId}-old-password`}
                >
                  Enter your previous password
                </label>
                <input
                  id={`${baseId}-old-password`}
                  type="password"
                  className="input"
                  required
                  autoComplete="off"
                  value={oldPasswordInput}
                  onChange={(e) => setOldPasswordInput(e.target.value)}
                />
              </div>
              <button
                type="submit"
                className="btn btn--primary"
                disabled={
                  verifyingChannel === "old_password" ||
                  oldPasswordInput.length === 0
                }
              >
                {verifyingChannel === "old_password"
                  ? "Verifying..."
                  : "Verify previous password"}
              </button>
            </form>
          ) : null}
        </div>

        <div className="summary-item">
          <div className="field-label">
            <span>
              <ShieldAlert size={16} aria-hidden="true" /> Pre-change MFA
            </span>
            {mfaVerified ? (
              <span className="badge badge--success">
                <CheckCircle2 size={14} aria-hidden="true" /> Verified
              </span>
            ) : (
              <span className="badge badge--warning">Required</span>
            )}
          </div>
          {!mfaVerified ? (
            <form className="form" onSubmit={(e) => void handleVerifyMfa(e)}>
              <div className="field">
                <label className="field-label" htmlFor={`${baseId}-mfa-method`}>
                  MFA factor
                </label>
                <select
                  id={`${baseId}-mfa-method`}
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
                    Security key / passkey (WebAuthn — unavailable)
                  </option>
                </select>
                <p className="field-hint">
                  WebAuthn / passkey verification is currently unavailable in
                  this browser recovery portal.
                </p>
              </div>
              <div className="field">
                <label className="field-label" htmlFor={`${baseId}-mfa-code`}>
                  Pre-change MFA code
                </label>
                <input
                  id={`${baseId}-mfa-code`}
                  type="text"
                  className="input mono"
                  required
                  autoComplete="off"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                />
              </div>
              <button
                type="submit"
                className="btn btn--primary"
                disabled={
                  verifyingChannel === mfaMethod || mfaCode.trim().length === 0
                }
              >
                {verifyingChannel === mfaMethod
                  ? "Verifying..."
                  : "Verify pre-change MFA"}
              </button>
            </form>
          ) : (
            <p className="field-hint">
              If your account had two or more MFA families enrolled prior to the
              change (for example, TOTP and WebAuthn), note that WebAuthn /
              passkey verification is currently unavailable in this browser
              recovery portal.
            </p>
          )}
        </div>
      </div>
    </section>
  );
}
