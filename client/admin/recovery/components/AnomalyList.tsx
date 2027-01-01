import { useEffect, useId, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  ShieldAlert,
} from "lucide-react";

import { reportIOC } from "../api";
import type {
  IOCMetadata,
  IOCKind,
  RemediationIOCResponse,
  SessionAnomaly,
} from "../contracts";

export interface IocToggleProps {
  idPrefix: string;
  kind: IOCKind;
  value: string;
  label?: string;
  tooltipText?: string;
  metadata?: IOCMetadata;
  observedAt?: string;
  disabled?: boolean;
  onReported?: (response: RemediationIOCResponse) => void;
}

const DEFAULT_IOC_TOOLTIP =
  "Checking this box records this item as a suspicious indicator for security investigation. It only stores an opaque reference for your recovery record.";

export function IocToggle({
  idPrefix,
  kind,
  value,
  label = "This wasn't me",
  tooltipText = DEFAULT_IOC_TOOLTIP,
  metadata,
  observedAt,
  disabled = false,
  onReported,
}: IocToggleProps) {
  const reactId = useId();
  const checkboxId = `${idPrefix}-${reactId}-ioc`;
  const tipId = `${idPrefix}-${reactId}-tip`;
  const abortRef = useRef<AbortController | null>(null);

  const [open, setOpen] = useState(false);
  const focusedJustOpenedRef = useRef(false);
  const [checked, setChecked] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [evidenceRef, setEvidenceRef] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  async function handleToggle() {
    if (disabled || submitting || evidenceRef !== null) return;
    setErrorMessage(null);
    setChecked(true);
    setSubmitting(true);

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const res = await reportIOC(
        {
          kind,
          value,
          ...(metadata !== undefined ? { metadata } : {}),
          ...(observedAt !== undefined ? { observed_at: observedAt } : {}),
        },
        { signal: controller.signal },
      );
      if (controller.signal.aborted) return;
      setEvidenceRef(res.evidence_ref);
      onReported?.(res);
    } catch {
      if (controller.signal.aborted) return;
      setChecked(false);
      setErrorMessage("Unable to record report right now. Please try again.");
    } finally {
      if (!controller.signal.aborted) {
        setSubmitting(false);
      }
    }
  }

  return (
    <div className="field">
      <div className="field-label">
        <label className="checkbox-row" htmlFor={checkboxId}>
          <input
            id={checkboxId}
            type="checkbox"
            className="checkbox-input"
            checked={checked}
            disabled={disabled || submitting || evidenceRef !== null}
            onChange={() => void handleToggle()}
          />
          <span>{label}</span>
        </label>

        <span className="tooltip-wrapper">
          <button
            type="button"
            className="tooltip-trigger"
            aria-label="What does This wasn't me mean?"
            aria-expanded={open}
            aria-controls={tipId}
            onClick={() => {
              if (focusedJustOpenedRef.current) {
                focusedJustOpenedRef.current = false;
                setOpen(true);
                return;
              }
              setOpen((prev) => !prev);
            }}
            onFocus={() => {
              if (!open) {
                focusedJustOpenedRef.current = true;
                setOpen(true);
              }
            }}
            onBlur={() => {
              focusedJustOpenedRef.current = false;
              setOpen(false);
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                focusedJustOpenedRef.current = false;
                setOpen(false);
              }
            }}
          >
            <HelpCircle size={16} aria-hidden="true" />
          </button>
          {open ? (
            <span id={tipId} role="tooltip" className="tooltip-content">
              {tooltipText}
            </span>
          ) : null}
        </span>
      </div>

      {evidenceRef !== null ? (
        <p className="field-hint" role="status">
          <CheckCircle2 size={14} aria-hidden="true" /> Reported. Evidence
          reference: <span className="mono">{evidenceRef}</span>
        </p>
      ) : null}

      {errorMessage !== null ? (
        <p className="field-error" role="alert">
          {errorMessage}
        </p>
      ) : null}
    </div>
  );
}

export interface AnomalyListProps {
  anomalies: SessionAnomaly[];
  onIocReported?: (response: RemediationIOCResponse) => void;
}

export function AnomalyList({ anomalies, onIocReported }: AnomalyListProps) {
  if (anomalies.length === 0) {
    return (
      <div className="summary-item">
        <p className="field-hint">
          No suspicious or unusual sessions were recorded in your recovery
          snapshot.
        </p>
      </div>
    );
  }

  return (
    <ul className="anomaly-list">
      {anomalies.map((anomaly) => {
        const sessionValue =
          anomaly.session_id.length > 0 ? anomaly.session_id : anomaly.id;
        return (
          <li key={anomaly.id} className="anomaly-item">
            <div className="field-label">
              <strong>{anomaly.device_name || "Unknown device"}</strong>
              <span className="button-row">
                {anomaly.used_new_credentials ? (
                  <span className="badge badge--danger">
                    <ShieldAlert size={14} aria-hidden="true" /> Used new
                    credentials
                  </span>
                ) : null}
                {anomaly.is_suspicious ? (
                  <span className="badge badge--warning">
                    <AlertTriangle size={14} aria-hidden="true" /> Suspicious
                  </span>
                ) : null}
              </span>
            </div>
            <p className="field-hint mono">{anomaly.user_agent}</p>
            <p className="field-hint">
              IP prefix: <span className="mono">{anomaly.ip_prefix}</span>
            </p>
            <p className="field-hint">
              Created:{" "}
              <span className="mono">{anomaly.session_created_at}</span>
            </p>
            <p className="field-hint">
              Last used: <span className="mono">{anomaly.last_used_at}</span>
            </p>
            {anomaly.revoked_at !== undefined ? (
              <p className="field-hint">
                Revoked: <span className="mono">{anomaly.revoked_at}</span>
              </p>
            ) : null}
            <IocToggle
              idPrefix={`session-${anomaly.id}`}
              kind="session"
              value={sessionValue}
              metadata={{
                ip_prefix: anomaly.ip_prefix,
                timestamp: anomaly.session_created_at,
                session_id: anomaly.session_id,
              }}
              observedAt={anomaly.last_used_at}
              onReported={onIocReported}
            />
          </li>
        );
      })}
    </ul>
  );
}
