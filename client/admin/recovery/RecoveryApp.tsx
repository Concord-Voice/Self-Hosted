import { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, LogOut, RotateCcw } from "lucide-react";

import {
  RecoveryApiError,
  fetchPortalStatus,
  logoutRecoveryPortal,
  setOnPortalSessionInvalid,
} from "./api";
import type {
  CompleteRecoveryResponse,
  ContainmentConfirmResponse,
  CrucibleChannel,
  PortalStatusResponse,
} from "./contracts";
import { CompleteStep } from "./components/CompleteStep";
import { ContainmentStep } from "./components/ContainmentStep";
import { CrucibleStep } from "./components/CrucibleStep";
import { RemediationStep } from "./components/RemediationStep";
import { StepIndicator } from "./components/StepIndicator";
import type { RecoveryWizardStep } from "./components/StepIndicator";

type RecoveryStepView =
  | "loading"
  | "error"
  | "warning"
  | "auth"
  | "crucible"
  | "remediation"
  | "affirm"
  | "complete"
  | "exited";

function wizardStepForView(view: RecoveryStepView): RecoveryWizardStep | null {
  switch (view) {
    case "warning":
    case "auth":
      return 1;
    case "crucible":
      return 2;
    case "remediation":
      return 3;
    case "affirm":
    case "complete":
      return 4;
    case "loading":
    case "error":
    case "exited":
      return null;
  }
}

export function RecoveryApp() {
  const statusHeadingRef = useRef<HTMLHeadingElement>(null);
  const bootAbortRef = useRef<AbortController | null>(null);
  const logoutAbortRef = useRef<AbortController | null>(null);

  const [step, setStep] = useState<RecoveryStepView>("loading");
  const [bootAttempt, setBootAttempt] = useState(0);
  const [bootError, setBootError] = useState<string | null>(null);
  const [hasPortalSession, setHasPortalSession] = useState(false);

  const [requiredChannels, setRequiredChannels] = useState<CrucibleChannel[]>(
    [],
  );
  const [verifiedChannels, setVerifiedChannels] = useState<CrucibleChannel[]>(
    [],
  );
  const [passwordRemediated, setPasswordRemediated] = useState(false);
  const [crucibleReverifyRequired, setCrucibleReverifyRequired] =
    useState(false);
  const [actionsSummary, setActionsSummary] = useState<string[]>([]);
  const [iocCount, setIocCount] = useState(0);
  const [postRecoveryUntil, setPostRecoveryUntil] = useState<
    string | undefined
  >(undefined);

  const clearSensitiveState = useCallback(
    (preservePostRecoveryUntil?: string) => {
      setRequiredChannels([]);
      setVerifiedChannels([]);
      setPasswordRemediated(false);
      setCrucibleReverifyRequired(false);
      setActionsSummary([]);
      setIocCount(0);
      setHasPortalSession(false);
      setPostRecoveryUntil(preservePostRecoveryUntil);
    },
    [],
  );

  const applyHydratedStatus = useCallback((status: PortalStatusResponse) => {
    setBootError(null);

    if (status.state === "post_recovery") {
      setRequiredChannels([]);
      setVerifiedChannels([]);
      setPasswordRemediated(false);
      setActionsSummary([]);
      setIocCount(0);
      setHasPortalSession(false);
      setPostRecoveryUntil(status.post_recovery_until);
      setStep("complete");
      return;
    }

    if (status.state === "in_recovery") {
      setHasPortalSession(true);
      setRequiredChannels(status.required_channels);
      setVerifiedChannels(status.verified_channels);
      setPasswordRemediated(status.password_remediated);
      setPostRecoveryUntil(undefined);

      if (status.crucible_verified) {
        setStep("remediation");
      } else {
        setStep("crucible");
      }
      return;
    }

    setHasPortalSession(false);
    setPostRecoveryUntil(undefined);
    setStep("warning");
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    bootAbortRef.current = controller;

    fetchPortalStatus({ signal: controller.signal })
      .then((status) => {
        if (controller.signal.aborted) return;
        applyHydratedStatus(status);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof RecoveryApiError && err.status === 401) {
          setBootError(null);
          setHasPortalSession(false);
          setStep("warning");
          return;
        }
        setBootError(
          "Unable to check your recovery status right now. Please try again or start over.",
        );
        setStep("error");
      });

    return () => {
      controller.abort();
      if (bootAbortRef.current === controller) {
        bootAbortRef.current = null;
      }
    };
  }, [bootAttempt, applyHydratedStatus]);

  useEffect(() => {
    setOnPortalSessionInvalid(() => {
      bootAbortRef.current?.abort();
      clearSensitiveState();
      setBootError(
        "Your recovery portal session expired or was revoked. Start again to continue.",
      );
      setStep("warning");
    });
    return () => {
      setOnPortalSessionInvalid(null);
    };
  }, [clearSensitiveState]);

  useEffect(() => {
    if (step === "error" || step === "exited") {
      statusHeadingRef.current?.focus();
    }
  }, [step]);

  useEffect(() => {
    const handlePageHide = () => {
      bootAbortRef.current?.abort();
      clearSensitiveState();
      setStep("exited");
    };
    window.addEventListener("pagehide", handlePageHide);
    return () => {
      window.removeEventListener("pagehide", handlePageHide);
    };
  }, [clearSensitiveState]);

  useEffect(() => {
    return () => {
      logoutAbortRef.current?.abort();
      clearSensitiveState();
    };
  }, [clearSensitiveState]);

  const handleExit = useCallback(() => {
    const shouldLogout = hasPortalSession;
    clearSensitiveState();
    setBootError(null);
    setStep("exited");

    if (shouldLogout) {
      logoutAbortRef.current?.abort();
      const controller = new AbortController();
      logoutAbortRef.current = controller;
      void logoutRecoveryPortal({ signal: controller.signal }).catch(() => {
        // Best-effort logout: local in-memory state is already wiped.
      });
    }
  }, [hasPortalSession, clearSensitiveState]);

  const handleRetryBoot = useCallback(() => {
    setBootError(null);
    setStep("loading");
    setBootAttempt((prev) => prev + 1);
  }, []);

  const handleStartOver = useCallback(() => {
    clearSensitiveState();
    setBootError(null);
    setStep("warning");
  }, [clearSensitiveState]);

  const handleContainmentConfirmed = useCallback(
    (response: ContainmentConfirmResponse) => {
      setHasPortalSession(true);
      setRequiredChannels(response.required_channels);
      setVerifiedChannels([]);
      setPasswordRemediated(false);
      setActionsSummary(["Account locked into Recovery Mode."]);
      setIocCount(0);
      setPostRecoveryUntil(undefined);
      setStep("crucible");
    },
    [],
  );

  const handleChannelVerified = useCallback(
    (channel: CrucibleChannel, cruciblePassed: boolean) => {
      setVerifiedChannels((prev) =>
        prev.includes(channel) ? prev : [...prev, channel],
      );
      if (cruciblePassed) {
        setStep("remediation");
      }
    },
    [],
  );

  const handleCruciblePassed = useCallback(() => {
    setCrucibleReverifyRequired(false);
    setStep("remediation");
  }, []);

  const handleDeviceReverifyRequired = useCallback(() => {
    setCrucibleReverifyRequired(true);
    setStep("crucible");
  }, []);

  const handlePasswordRemediated = useCallback(() => {
    setPasswordRemediated(true);
  }, []);

  const handleActionRecorded = useCallback((action: string) => {
    setActionsSummary((prev) => [...prev, action]);
  }, []);

  const handleIocReported = useCallback(() => {
    setIocCount((prev) => prev + 1);
  }, []);

  const handleCompleted = useCallback(
    (response: CompleteRecoveryResponse) => {
      clearSensitiveState(response.post_recovery_until);
      setStep("complete");
    },
    [clearSensitiveState],
  );

  const activeWizardStep = wizardStepForView(step);
  const showFooterExit =
    hasPortalSession && step !== "complete" && step !== "exited";
  const finalActionsSummary =
    iocCount > 0
      ? [
          ...actionsSummary,
          `Flagged ${iocCount} suspicious item${iocCount === 1 ? "" : "s"} for review.`,
        ]
      : actionsSummary;

  return (
    <div className="recovery-shell">
      <div className="recovery-container">
        <header className="recovery-header">
          <p className="recovery-brand">Concord Voice</p>
          <h1 className="recovery-title">Account Recovery Portal</h1>
          <p className="recovery-subtitle">
            Secure standalone recovery workflow for compromised accounts.
          </p>
        </header>

        {activeWizardStep !== null ? (
          <StepIndicator currentStep={activeWizardStep} />
        ) : null}

        <main aria-label="Account recovery">
          {step === "loading" ? (
            <section className="card" aria-busy="true">
              <div className="card-body">
                <p className="card-subtitle" role="status">
                  Checking recovery session status...
                </p>
              </div>
            </section>
          ) : null}

          {step === "error" ? (
            <section className="card" aria-labelledby="recovery-error-heading">
              <div className="card-header">
                <h2
                  id="recovery-error-heading"
                  ref={statusHeadingRef}
                  tabIndex={-1}
                  className="card-title"
                >
                  Unable to Check Recovery Status
                </h2>
              </div>
              <div className="card-body">
                <div className="banner banner--error" role="alert">
                  <p className="banner-title">
                    <AlertTriangle size={16} aria-hidden="true" /> Connection
                    problem
                  </p>
                  <p className="banner-body">
                    {bootError ??
                      "Unable to reach the recovery service right now."}
                  </p>
                </div>
              </div>
              <div className="card-footer">
                <div className="button-row">
                  <button
                    type="button"
                    className="btn btn--primary"
                    onClick={handleRetryBoot}
                  >
                    <RotateCcw size={16} aria-hidden="true" /> Try again
                  </button>
                  <button
                    type="button"
                    className="btn btn--secondary"
                    onClick={handleStartOver}
                  >
                    Start over
                  </button>
                </div>
              </div>
            </section>
          ) : null}

          {step === "warning" ? (
            <ContainmentStep
              mode="warning"
              onContinue={() => setStep("auth")}
              onBack={() => setStep("warning")}
              onExit={handleExit}
              onConfirmed={handleContainmentConfirmed}
            />
          ) : null}

          {step === "auth" ? (
            <ContainmentStep
              mode="auth"
              onContinue={() => setStep("auth")}
              onBack={() => setStep("warning")}
              onExit={handleExit}
              onConfirmed={handleContainmentConfirmed}
            />
          ) : null}

          {step === "crucible" ? (
            <CrucibleStep
              requiredChannels={requiredChannels}
              verifiedChannels={verifiedChannels}
              initialReverifyRequired={crucibleReverifyRequired}
              onChannelVerified={handleChannelVerified}
              onPassed={handleCruciblePassed}
            />
          ) : null}

          {step === "remediation" ? (
            <RemediationStep
              passwordRemediated={passwordRemediated}
              onPasswordRemediated={handlePasswordRemediated}
              onDeviceReverifyRequired={handleDeviceReverifyRequired}
              onContinue={() => setStep("affirm")}
              onActionRecorded={handleActionRecorded}
              onIocReported={handleIocReported}
            />
          ) : null}

          {step === "affirm" ? (
            <CompleteStep
              mode="affirm"
              actionsSummary={finalActionsSummary}
              onCompleted={handleCompleted}
            />
          ) : null}

          {step === "complete" ? (
            <CompleteStep
              mode="complete"
              postRecoveryUntil={postRecoveryUntil}
              onCompleted={handleCompleted}
            />
          ) : null}

          {step === "exited" ? (
            <section className="card" aria-labelledby="recovery-exited-heading">
              <div className="card-header">
                <h2
                  id="recovery-exited-heading"
                  ref={statusHeadingRef}
                  tabIndex={-1}
                  className="card-title"
                >
                  <CheckCircle2 size={20} aria-hidden="true" /> Exited Recovery
                  Portal
                </h2>
                <p className="card-subtitle">
                  All in-memory recovery data on this page has been cleared.
                </p>
              </div>
              <div className="card-body">
                <div className="banner banner--info">
                  <p className="banner-body">
                    You may safely close this browser tab. If you started
                    recovery and need to resume later, return to this page.
                  </p>
                </div>
              </div>
              <div className="card-footer">
                <button
                  type="button"
                  className="btn btn--secondary"
                  onClick={handleStartOver}
                >
                  Start over
                </button>
              </div>
            </section>
          ) : null}
        </main>

        <footer className="recovery-footer">
          <p>
            This recovery portal uses zero browser storage and zero URL tokens.
            All sensitive state stays in memory only and is cleared when you
            exit or complete recovery.
          </p>
          {showFooterExit ? (
            <div className="button-row">
              <button
                type="button"
                className="btn btn--ghost"
                onClick={handleExit}
              >
                <LogOut size={16} aria-hidden="true" /> Exit recovery
              </button>
            </div>
          ) : null}
        </footer>
      </div>
    </div>
  );
}
