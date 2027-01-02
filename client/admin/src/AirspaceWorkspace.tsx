import { useCallback, useEffect, useRef, useState } from "react";

import { ApiContractError, ApiError } from "./api";
import {
  AIRSPACE_STATUS_FILTERS,
  MAX_DELIST_REASON_LENGTH,
  MIN_DELIST_REASON_LENGTH,
  airspaceApi,
  type AirspaceModerationAction,
  type AirspaceServer,
  type AirspaceStatusFilter,
} from "./airspace";
import { formatTimestamp, type TimeMode } from "./time";
import {
  KEY_NOT_USED,
  decodeRequestOptions,
  encodeAssertion,
  keyNotUsed,
} from "./webauthn";

interface AirspaceWorkspaceProps {
  onForbidden: () => void;
  onUnauthorized: () => void;
  timeMode: TimeMode;
}

interface PendingModeration {
  action: AirspaceModerationAction;
  server: AirspaceServer;
}

const STATUS_FILTER_LABELS: Record<AirspaceStatusFilter, string> = {
  all: "All",
  listed: "Listed",
  delisted: "Delisted",
  unlisted: "Unlisted",
  allowlisted: "Allowlisted",
};

const REFUSAL_MESSAGES: Record<string, string> = {
  reason_required: "Enter a reason before confirming this action.",
  reason_too_short: `Reason must be at least ${MIN_DELIST_REASON_LENGTH} characters.`,
  reason_too_long: `Reason must be at most ${MAX_DELIST_REASON_LENGTH} characters.`,
  invalid_reason: "Reason contains disallowed control characters.",
  stepup_required: "Confirm this action with your security key first.",
  stepup_failed: "Security key verification failed. Try again.",
  stepup_unavailable: "No hardware security key is registered for step-up.",
  server_not_found: "That server no longer exists.",
};

function describeAirspaceError(
  cause: unknown,
  onForbidden: () => void,
  onUnauthorized: () => void,
): string | null {
  if (keyNotUsed(cause)) return KEY_NOT_USED;
  if (cause instanceof ApiError && cause.status === 401) {
    onUnauthorized();
    return null;
  }
  if (cause instanceof ApiError && cause.status === 503) {
    return "Airspace directory moderation is temporarily unavailable.";
  }
  if (
    cause instanceof ApiError &&
    cause.code !== null &&
    Object.hasOwn(REFUSAL_MESSAGES, cause.code)
  ) {
    return REFUSAL_MESSAGES[cause.code];
  }
  if (cause instanceof ApiError && cause.status === 403) {
    onForbidden();
    return null;
  }
  if (cause instanceof ApiContractError) {
    return "The server's response was not recognized. This console may be out of date.";
  }
  if (cause instanceof ApiError && cause.status === 429) {
    return "Too many moderation requests. Wait a moment and try again.";
  }
  return "Airspace directory request failed. Try again.";
}

function serverStatusBadge(server: AirspaceServer): {
  className: string;
  label: string;
} {
  if (server.is_delisted) {
    return { className: "airspace-status-delisted", label: "Delisted" };
  }
  if (server.is_listed) {
    return { className: "airspace-status-listed", label: "Listed" };
  }
  return { className: "airspace-status-unlisted", label: "Unlisted" };
}

function serverTimestamp(server: AirspaceServer, timeMode: TimeMode): string {
  const raw =
    server.delisted_at ??
    server.brand_allowlisted_at ??
    server.listed_at ??
    server.updated_at;
  return raw ? formatTimestamp(raw, timeMode) : "Never";
}

function isReasonRequired(action: AirspaceModerationAction): boolean {
  return action === "delist" || action === "allowlist_grant";
}

function validateReasonInput(
  raw: string,
  action: AirspaceModerationAction,
): string | null {
  const trimmed = raw.trim();
  const required = isReasonRequired(action);
  if (required && trimmed.length === 0) {
    return REFUSAL_MESSAGES.reason_required;
  }
  if (required && trimmed.length < MIN_DELIST_REASON_LENGTH) {
    return REFUSAL_MESSAGES.reason_too_short;
  }
  if (trimmed.length > MAX_DELIST_REASON_LENGTH) {
    return REFUSAL_MESSAGES.reason_too_long;
  }
  return null;
}

interface AirspaceServerRowProps {
  server: AirspaceServer;
  timeMode: TimeMode;
  onModerate: (
    action: AirspaceModerationAction,
    server: AirspaceServer,
  ) => void;
}

function AirspaceServerRow({
  server,
  timeMode,
  onModerate,
}: Readonly<AirspaceServerRowProps>) {
  const badge = serverStatusBadge(server);
  const metadata = [server.primary_language, ...server.tags, ...server.keywords]
    .filter(Boolean)
    .join(" · ");
  const reasonDisplay = [
    server.delisted_reason,
    server.brand_allowlist_reason
      ? `Allowlist: ${server.brand_allowlist_reason}`
      : null,
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <tr>
      <th scope="row">
        <div className="airspace-server-name">{server.server_name}</div>
        <code className="airspace-server-id">{server.server_id}</code>
        {server.description ? (
          <p className="airspace-server-desc">{server.description}</p>
        ) : null}
      </th>
      <td>
        <span className={`airspace-status ${badge.className}`}>
          {badge.label}
        </span>
        {server.is_brand_allowlisted ? (
          <span className="airspace-flag airspace-status-allowlisted">
            Brand allowlisted
          </span>
        ) : null}
        {server.effective_nsfw ? (
          <span className="airspace-flag">18+ NSFW</span>
        ) : null}
        {server.is_adults_only ? (
          <span className="airspace-flag">Adults only</span>
        ) : null}
      </td>
      <td>{server.member_count}</td>
      <td className="airspace-meta-cell">{metadata || "None"}</td>
      <td className="table-value">{serverTimestamp(server, timeMode)}</td>
      <td className="airspace-reason-cell">{reasonDisplay || "—"}</td>
      <td>
        <div className="airspace-row-actions">
          {server.is_delisted ? (
            <button
              className="server-action"
              type="button"
              onClick={() => onModerate("reinstate", server)}
            >
              Reinstate
            </button>
          ) : (
            <button
              className="server-action airspace-delist-btn"
              type="button"
              onClick={() => onModerate("delist", server)}
            >
              Delist
            </button>
          )}
          {server.is_brand_allowlisted ? (
            <button
              className="server-action airspace-delist-btn"
              type="button"
              onClick={() => onModerate("allowlist_revoke", server)}
            >
              Revoke allowlist
            </button>
          ) : (
            <button
              className="server-action"
              type="button"
              onClick={() => onModerate("allowlist_grant", server)}
            >
              Allowlist
            </button>
          )}
        </div>
      </td>
    </tr>
  );
}

interface AirspaceModerationDialogProps {
  pending: PendingModeration | null;
  reason: string;
  busy: boolean;
  stepMessage: string;
  errorMessage: string;
  onReasonChange: (value: string) => void;
  onClose: () => void;
  onConfirm: (event: React.FormEvent<HTMLFormElement>) => void;
}

interface ModerationDialogCopy {
  title: string;
  description: string;
  reasonLabel: string;
  confirmLabel: string;
}

function getModerationDialogCopy(
  pending: PendingModeration,
  busy: boolean,
): ModerationDialogCopy {
  const name = pending.server.server_name;
  switch (pending.action) {
    case "delist":
      return {
        title: `Delist ${name}`,
        description:
          "Immediately removes this server from Airspace, revokes its permanent directory invite, and blocks owner re-listing until reinstated.",
        reasonLabel: "TOS / abuse reason (required, 5–500 characters)",
        confirmLabel: busy ? "Confirming with security key" : "Confirm Delist",
      };
    case "reinstate":
      return {
        title: `Reinstate ${name}`,
        description:
          "Clears the reactive TOS delist so the server owner may opt back into Airspace manually.",
        reasonLabel: "Reinstatement note (optional, max 500 characters)",
        confirmLabel: busy
          ? "Confirming with security key"
          : "Confirm Reinstate",
      };
    case "allowlist_grant":
      return {
        title: `Allowlist ${name}`,
        description:
          "Bypasses Tier-3 brand and authority reserved-term checks for Airspace listings, non-structural vanity slugs, and server tags. Slur/profanity and structural vanity slug filters stay enforced.",
        reasonLabel: "Allowlist reason (required, 5–500 characters)",
        confirmLabel: busy
          ? "Confirming with security key"
          : "Confirm Allowlist",
      };
    case "allowlist_revoke":
      return {
        title: `Revoke allowlist for ${name}`,
        description:
          "Removes this server's reserved-term exemption immediately. If its live Airspace listing uses reserved terms, it will be unlisted and its directory invite revoked. Any reserved vanity slug or server tag will also be cleared.",
        reasonLabel: "Revocation note (optional, max 500 characters)",
        confirmLabel: busy ? "Confirming with security key" : "Confirm Revoke",
      };
  }
}

interface AirspaceModerationFormProps {
  pending: PendingModeration;
  reason: string;
  busy: boolean;
  stepMessage: string;
  errorMessage: string;
  onReasonChange: (value: string) => void;
  onClose: () => void;
  onConfirm: (event: React.FormEvent<HTMLFormElement>) => void;
}

function AirspaceModerationForm({
  pending,
  reason,
  busy,
  stepMessage,
  errorMessage,
  onReasonChange,
  onClose,
  onConfirm,
}: Readonly<AirspaceModerationFormProps>) {
  const required = isReasonRequired(pending.action);
  const showPriorDelistReason =
    pending.action === "reinstate" && Boolean(pending.server.delisted_reason);
  const showPriorAllowlistReason =
    pending.action === "allowlist_revoke" &&
    Boolean(pending.server.brand_allowlist_reason);
  const copy = getModerationDialogCopy(pending, busy);
  const trimmedLength = reason.trim().length;

  return (
    <form onSubmit={onConfirm}>
      <div className="dialog-header">
        <div>
          <h2 id="airspace-modal-title">{copy.title}</h2>
          <p>{copy.description}</p>
        </div>
      </div>

      {showPriorDelistReason ? (
        <p className="airspace-existing-reason">
          <strong>Prior delist reason:</strong> {pending.server.delisted_reason}
        </p>
      ) : null}

      {showPriorAllowlistReason ? (
        <p className="airspace-existing-reason">
          <strong>Current allowlist reason:</strong>{" "}
          {pending.server.brand_allowlist_reason}
        </p>
      ) : null}

      <label className="airspace-reason-field">
        <span>{copy.reasonLabel}</span>
        <textarea
          disabled={busy}
          maxLength={MAX_DELIST_REASON_LENGTH}
          required={required}
          rows={3}
          value={reason}
          onChange={(event) => onReasonChange(event.currentTarget.value)}
        />
        <small>
          {trimmedLength}/{MAX_DELIST_REASON_LENGTH} characters
        </small>
      </label>

      {stepMessage ? (
        <output className="resource-notice">{stepMessage}</output>
      ) : null}
      {errorMessage ? (
        <p className="resource-notice resource-error" role="alert">
          {errorMessage}
        </p>
      ) : null}

      <div className="dialog-actions">
        <button disabled={busy} type="button" onClick={onClose}>
          Cancel
        </button>
        <button className="primary-action" disabled={busy} type="submit">
          {copy.confirmLabel}
        </button>
      </div>
    </form>
  );
}

function AirspaceModerationDialog({
  pending,
  reason,
  busy,
  stepMessage,
  errorMessage,
  onReasonChange,
  onClose,
  onConfirm,
}: Readonly<AirspaceModerationDialogProps>) {
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (pending && !dialog.open) {
      dialog.showModal();
    } else if (!pending && dialog.open) {
      dialog.close();
    }
  }, [pending]);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="airspace-modal-title"
      className="settings-dialog airspace-dialog"
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onClose();
      }}
    >
      {pending ? (
        <AirspaceModerationForm
          busy={busy}
          errorMessage={errorMessage}
          pending={pending}
          reason={reason}
          stepMessage={stepMessage}
          onClose={onClose}
          onConfirm={onConfirm}
          onReasonChange={onReasonChange}
        />
      ) : null}
    </dialog>
  );
}

export function AirspaceWorkspace({
  onForbidden,
  onUnauthorized,
  timeMode,
}: Readonly<AirspaceWorkspaceProps>) {
  const [queryInput, setQueryInput] = useState("");
  const [submittedQuery, setSubmittedQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<AirspaceStatusFilter>("all");
  const [servers, setServers] = useState<AirspaceServer[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [auditNotice, setAuditNotice] = useState<string | null>(null);

  const [pending, setPending] = useState<PendingModeration | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [stepMessage, setStepMessage] = useState("");
  const [modalError, setModalError] = useState("");

  const busyRef = useRef(false);
  const abortRef = useRef<AbortController | null>(null);

  const loadServers = useCallback(
    async (q: string, status: AirspaceStatusFilter) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      setLoading(true);
      setLoadError(null);
      try {
        const result = await airspaceApi.listServers(
          { q, status },
          controller.signal,
        );
        if (!controller.signal.aborted) {
          setServers(result.servers);
        }
      } catch (cause) {
        if (controller.signal.aborted) return;
        setLoadError(describeAirspaceError(cause, onForbidden, onUnauthorized));
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    },
    [onForbidden, onUnauthorized],
  );

  useEffect(() => {
    void loadServers(submittedQuery, statusFilter);
    return () => {
      abortRef.current?.abort();
    };
  }, [loadServers, submittedQuery, statusFilter]);

  const handleSearchSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSubmittedQuery(queryInput.trim());
  };

  const openModeration = (
    action: AirspaceModerationAction,
    server: AirspaceServer,
  ) => {
    setPending({ action, server });
    setReason("");
    setStepMessage("");
    setModalError("");
  };

  const closeModeration = () => {
    if (busy) return;
    setPending(null);
    setReason("");
    setStepMessage("");
    setModalError("");
  };

  const handleConfirm = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!pending || busyRef.current) return;

    const validationError = validateReasonInput(reason, pending.action);
    if (validationError) {
      setModalError(validationError);
      return;
    }

    busyRef.current = true;
    setBusy(true);
    setModalError("");
    setAuditNotice(null);
    try {
      setStepMessage(
        "Touch your security key to confirm this moderation action",
      );
      const challenge = await airspaceApi.beginStepUp(
        pending.action,
        pending.server.server_id,
      );
      const assertion = await navigator.credentials.get({
        publicKey: decodeRequestOptions(challenge.publicKey),
      });
      if (!assertion) {
        throw new DOMException("no credential", "NotAllowedError");
      }
      const stepup = {
        handle: challenge.handle,
        assertion: encodeAssertion(assertion as PublicKeyCredential),
      };

      const targetName = pending.server.server_name;
      const targetId = pending.server.server_id;
      if (pending.action === "delist") {
        await airspaceApi.delistServer(targetId, reason.trim(), stepup);
        setAuditNotice(
          `Delisted ${targetName} (${targetId}) and recorded admin_audit_log entry.`,
        );
      } else if (pending.action === "reinstate") {
        await airspaceApi.reinstateServer(targetId, reason.trim(), stepup);
        setAuditNotice(
          `Reinstated ${targetName} (${targetId}) and recorded admin_audit_log entry.`,
        );
      } else if (pending.action === "allowlist_grant") {
        await airspaceApi.grantAllowlist(targetId, reason.trim(), stepup);
        setAuditNotice(
          `Allowlisted ${targetName} (${targetId}) for reserved brand terms and recorded admin_audit_log entry.`,
        );
      } else {
        const result = await airspaceApi.revokeAllowlist(
          targetId,
          reason.trim(),
          stepup,
        );
        const actions = [
          result.unlisted ? "unlisted from Airspace" : null,
          result.vanity_cleared ? "vanity slug cleared" : null,
          result.tag_cleared ? "server tag cleared" : null,
        ].filter(Boolean);
        const summary =
          actions.length > 0
            ? ` (${actions.join(", ")})`
            : " (no cleanup needed)";
        setAuditNotice(
          `Revoked allowlist for ${targetName} (${targetId})${summary} and recorded admin_audit_log entry.`,
        );
      }

      setPending(null);
      setReason("");
      setStepMessage("");
      await loadServers(submittedQuery, statusFilter);
    } catch (cause) {
      setStepMessage("");
      const message = describeAirspaceError(cause, onForbidden, onUnauthorized);
      if (message) setModalError(message);
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };

  return (
    <div className="workspace-content airspace-workspace">
      <output className="shell-notice">
        Airspace is non-curated. Only reactive Terms of Service and abuse
        delisting or reinstatement, plus explicit brand/reserved-term
        allowlisting, are permitted here; every action requires a security-key
        step-up and writes an immutable <code>admin_audit_log</code> entry.
      </output>

      {auditNotice ? (
        <output className="resource-notice airspace-audit-confirmation">
          {auditNotice}
        </output>
      ) : null}

      <section
        aria-labelledby="airspace-moderation-title"
        className="workspace-section"
      >
        <div className="section-heading">
          <div>
            <h2 id="airspace-moderation-title">Airspace directory servers</h2>
            <p>
              Search servers by server ID or name to delist, reinstate, or
              manage reserved-term allowlisting.
            </p>
          </div>
          <button
            className="server-action"
            disabled={loading}
            type="button"
            onClick={() => void loadServers(submittedQuery, statusFilter)}
          >
            {loading ? "Refreshing" : "Refresh"}
          </button>
        </div>

        <form className="airspace-controls" onSubmit={handleSearchSubmit}>
          <label className="airspace-search-field">
            <span>Server name or UUID</span>
            <input
              placeholder="Search server name or UUID"
              type="search"
              value={queryInput}
              onChange={(event) => setQueryInput(event.currentTarget.value)}
            />
          </label>
          <fieldset
            aria-label="Directory status filter"
            className="segmented-control"
          >
            {AIRSPACE_STATUS_FILTERS.map((candidate) => (
              <button
                key={candidate}
                aria-pressed={statusFilter === candidate}
                type="button"
                onClick={() => setStatusFilter(candidate)}
              >
                {STATUS_FILTER_LABELS[candidate]}
              </button>
            ))}
          </fieldset>
          <button className="server-action" type="submit">
            Search
          </button>
        </form>

        {loading && servers === null ? (
          <output className="resource-notice resource-loading">
            Loading Airspace directory servers
          </output>
        ) : null}

        {loadError ? (
          <p className="resource-notice resource-error" role="alert">
            {loadError}
          </p>
        ) : null}

        {servers !== null && servers.length === 0 && !loading ? (
          <p className="empty-state">
            No Airspace servers matched the current filter.
          </p>
        ) : null}

        {servers !== null && servers.length > 0 ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Server</th>
                  <th scope="col">Status</th>
                  <th scope="col">Members</th>
                  <th scope="col">Metadata</th>
                  <th scope="col">Updated</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Moderation</th>
                </tr>
              </thead>
              <tbody>
                {servers.map((server) => (
                  <AirspaceServerRow
                    key={server.server_id}
                    server={server}
                    timeMode={timeMode}
                    onModerate={openModeration}
                  />
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      <AirspaceModerationDialog
        busy={busy}
        errorMessage={modalError}
        pending={pending}
        reason={reason}
        stepMessage={stepMessage}
        onClose={closeModeration}
        onConfirm={(event) => void handleConfirm(event)}
        onReasonChange={setReason}
      />
    </div>
  );
}
