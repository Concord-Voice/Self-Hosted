import { useEffect, useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import { CheckCircle2, ExternalLink, Lock, ShieldCheck } from "lucide-react";

import { completeRecovery } from "../api";
import type { CompleteRecoveryResponse } from "../contracts";

export type CompleteStepMode = "affirm" | "complete";

export interface CompleteStepProps {
  mode: CompleteStepMode;
  actionsSummary?: string[];
  postRecoveryUntil?: string;
  onCompleted: (response: CompleteRecoveryResponse) => void;
}

interface ExternalLinkItem {
  label: string;
  href: string;
}

const IRP_LINKS: readonly ExternalLinkItem[] = [
  {
    label: "CISA Secure Our World",
    href: "https://www.cisa.gov/secure-our-world",
  },
  {
    label: "NIST Cybersecurity Resource Center",
    href: "https://csrc.nist.gov",
  },
  { label: "EFF Surveillance Self-Defense", href: "https://ssd.eff.org" },
  { label: "OWASP Foundation", href: "https://owasp.org" },
  {
    label: "Google Account Recovery",
    href: "https://support.google.com/accounts/answer/7682439",
  },
  {
    label: "Apple Account Recovery",
    href: "https://support.apple.com/en-us/118574",
  },
  {
    label: "Microsoft Account Recovery",
    href: "https://support.microsoft.com/en-us/account-billing/help-with-the-microsoft-account-recovery-form-b19c02d1-a782-dee6-93c3-dc8113b20c42",
  },
];

function formatTimestamp(iso: string | undefined): string {
  if (!iso) return "72 hours from completion";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  try {
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(parsed);
  } catch {
    return parsed.toUTCString();
  }
}

export function CompleteStep({
  mode,
  actionsSummary = [],
  postRecoveryUntil,
  onCompleted,
}: CompleteStepProps) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const abortRef = useRef<AbortController | null>(null);
  const baseId = useId();

  const [affirmItems, setAffirmItems] = useState(false);
  const [affirmSessions, setAffirmSessions] = useState(false);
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
    if (submitting || !affirmItems || !affirmSessions) return;

    setErrorMessage(null);
    setSubmitting(true);
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const res = await completeRecovery(
        {
          affirm_reviewed_items: affirmItems,
          affirm_sessions_reviewed: affirmSessions,
        },
        { signal: controller.signal },
      );
      if (controller.signal.aborted) return;
      onCompleted(res);
    } catch {
      if (controller.signal.aborted) return;
      setErrorMessage(
        "Unable to complete recovery right now. Confirm all required steps are done and try again.",
      );
    } finally {
      if (!controller.signal.aborted) {
        setSubmitting(false);
      }
    }
  }

  if (mode === "complete") {
    return (
      <section className="card" aria-labelledby={`${baseId}-heading`}>
        <div className="card-header">
          <h2
            id={`${baseId}-heading`}
            ref={headingRef}
            tabIndex={-1}
            className="card-title"
          >
            <CheckCircle2 size={20} aria-hidden="true" /> Recovery Complete
          </h2>
          <p className="card-subtitle">
            Recovery Mode has been removed and your account is now protected by
            a Post-Recovery lock.
          </p>
        </div>

        <div className="card-body">
          <div className="banner banner--warning" role="alert">
            <p className="banner-title">
              <Lock size={16} aria-hidden="true" /> 72-hour Post-Recovery lock
            </p>
            <p className="banner-body">
              Primary email, backup email, and password changes are locked until{" "}
              <span className="mono">{formatTimestamp(postRecoveryUntil)}</span>
              .
            </p>
          </div>

          <div className="banner banner--info">
            <p className="banner-title">
              <ShieldCheck size={16} aria-hidden="true" /> Next step
            </p>
            <p className="banner-body">
              Close this browser tab and sign in fresh inside the Concord Voice
              desktop or mobile app using your new sign-in password.
            </p>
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
          Confirm Recovery &amp; Security Checklist
        </h2>
        <p className="card-subtitle">
          Review the actions completed and recommended hardening steps before
          exiting Recovery Mode.
        </p>
      </div>

      <div className="card-body">
        {errorMessage !== null ? (
          <div className="banner banner--error" role="alert">
            <p className="banner-body">{errorMessage}</p>
          </div>
        ) : null}

        {actionsSummary.length > 0 ? (
          <div className="summary-item">
            <h3 className="card-title">Actions taken</h3>
            <ul className="summary-list">
              {actionsSummary.map((item) => (
                <li key={item} className="field-hint">
                  <CheckCircle2 size={14} aria-hidden="true" /> {item}
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        <div className="summary-item">
          <h3 className="card-title">Security recommendations</h3>
          <ul className="summary-list">
            <li className="field-hint">
              Remediate or wipe any compromised operating system before signing
              in on that device again.
            </li>
            <li className="field-hint">
              Regain control of your email accounts and remove any unauthorized
              forwarding rules or filters.
            </li>
            <li className="field-hint">
              Prioritize recovering your primary email, banking, and identity
              provider accounts first.
            </li>
            <li className="field-hint">
              Use a unique password stored in a password manager and enable
              strong MFA wherever available.
            </li>
            <li className="field-hint">
              Watch for phishing, fake update prompts, and common attacker
              tactics to avoid future breaches.
            </li>
          </ul>
        </div>

        <div className="summary-item">
          <h3 className="card-title">Trusted recovery resources</h3>
          <ul className="summary-list">
            {IRP_LINKS.map((link) => (
              <li key={link.href}>
                <a
                  href={link.href}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn--ghost"
                >
                  {link.label}
                  <ExternalLink size={14} aria-hidden="true" />
                </a>
              </li>
            ))}
          </ul>
        </div>

        <form className="form" onSubmit={(e) => void handleSubmit(e)}>
          <label className="checkbox-row" htmlFor={`${baseId}-affirm-items`}>
            <input
              id={`${baseId}-affirm-items`}
              type="checkbox"
              className="checkbox-input"
              checked={affirmItems}
              onChange={(e) => setAffirmItems(e.target.checked)}
            />
            <span>
              I affirm that this is my account and I have taken the appropriate
              steps to recover it via this portal.
            </span>
          </label>

          <label className="checkbox-row" htmlFor={`${baseId}-affirm-sessions`}>
            <input
              id={`${baseId}-affirm-sessions`}
              type="checkbox"
              className="checkbox-input"
              checked={affirmSessions}
              onChange={(e) => setAffirmSessions(e.target.checked)}
            />
            <span>
              Yes, I have taken the appropriate steps to regain control over my
              account and affirm that recovery mode can be removed at this time.
            </span>
          </label>

          <button
            type="submit"
            className="btn btn--primary"
            disabled={submitting || !affirmItems || !affirmSessions}
          >
            {submitting
              ? "Completing recovery..."
              : "Complete recovery & exit Recovery Mode"}
          </button>
        </form>
      </div>
    </section>
  );
}
