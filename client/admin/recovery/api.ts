import {
  RecoveryContractError,
  parseCompleteRecoveryResponse,
  parseContainmentConfirmResponse,
  parseContainmentDescriptorResponse,
  parseCrucibleReverifyResponse,
  parseCrucibleSendCodeResponse,
  parseCrucibleVerifyResponse,
  parseErrorCode,
  parsePortalLogoutResponse,
  parsePortalStatusResponse,
  parseRemediationIOCResponse,
  parseRemediationStatusResponse,
  parseRemediationSummaryResponse,
} from "./contracts";
import type {
  CompleteRecoveryRequest,
  CompleteRecoveryResponse,
  ContainmentConfirmRequest,
  ContainmentConfirmResponse,
  ContainmentDescriptorRequest,
  ContainmentDescriptorResponse,
  CrucibleReverifyRequest,
  CrucibleReverifyResponse,
  CrucibleSendCodeRequest,
  CrucibleSendCodeResponse,
  CrucibleVerifyRequest,
  CrucibleVerifyResponse,
  PortalLogoutResponse,
  PortalStatusResponse,
  RemediationEmailRequest,
  RemediationIOCRequest,
  RemediationIOCResponse,
  RemediationMFARequest,
  RemediationPasswordRequest,
  RemediationPhoneRequest,
  RemediationStatusResponse,
  RemediationSummaryResponse,
  SSOReauthRequestFields,
} from "./contracts";

export const RECOVERY_PORTAL_API_BASE = "/api/v1/auth/recovery/portal";

export class RecoveryApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string | null = null,
  ) {
    // Deliberately generic so raw server error strings never leak into UI/logs.
    super("Recovery portal request failed");
    this.name = "RecoveryApiError";
  }
}

export interface RecoveryRequestOptions {
  signal?: AbortSignal;
}

interface InternalRequestOptions extends RecoveryRequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
}

function appendSSOFields(
  target: Record<string, string>,
  source: SSOReauthRequestFields,
): void {
  if (source.sso_provider !== undefined) {
    target.sso_provider = source.sso_provider;
  }
  if (source.sso_state !== undefined) {
    target.sso_state = source.sso_state;
  }
  if (source.sso_id_token !== undefined) {
    target.sso_id_token = source.sso_id_token;
  }
  if (source.sso_nonce !== undefined) {
    target.sso_nonce = source.sso_nonce;
  }
  if (source.sso_code_verifier !== undefined) {
    target.sso_code_verifier = source.sso_code_verifier;
  }
}

async function readErrorCode(response: Response): Promise<string | null> {
  try {
    const data: unknown = await response.json();
    return parseErrorCode(data);
  } catch {
    return null;
  }
}

type PortalSessionInvalidHandler = () => void;

let onPortalSessionInvalid: PortalSessionInvalidHandler | null = null;

/**
 * Registers a callback invoked when any portal request fails with
 * `401 portal_session_invalid`, allowing the app shell to wipe sensitive
 * in-memory state immediately. Ordinary incorrect-factor 401s do not trigger it.
 */
export function setOnPortalSessionInvalid(
  handler: PortalSessionInvalidHandler | null,
): void {
  onPortalSessionInvalid = handler;
}

async function recoveryRequest<T>(
  path: string,
  parser: (value: unknown) => T,
  options: InternalRequestOptions = {},
): Promise<T> {
  const headers = new Headers();
  headers.set("Content-Type", "application/json");
  const method =
    options.method ?? (options.body === undefined ? "GET" : "POST");
  const body =
    options.body === undefined ? undefined : JSON.stringify(options.body);

  let response: Response;
  try {
    response = await fetch(`${RECOVERY_PORTAL_API_BASE}${path}`, {
      method,
      credentials: "same-origin",
      headers,
      body,
      signal: options.signal,
    });
  } catch {
    throw new RecoveryApiError(0, "network_error");
  }

  if (!response.ok) {
    const code = await readErrorCode(response);
    if (
      response.status === 401 &&
      code === "portal_session_invalid" &&
      path !== "/status"
    ) {
      onPortalSessionInvalid?.();
    }
    throw new RecoveryApiError(response.status, code);
  }

  let data: unknown;
  try {
    data = await response.json();
  } catch {
    throw new RecoveryApiError(response.status, "invalid_response");
  }

  try {
    return parser(data);
  } catch (err) {
    if (err instanceof RecoveryContractError) {
      throw new RecoveryApiError(response.status, "invalid_response");
    }
    throw err;
  }
}

export function fetchContainmentDescriptor(
  req: ContainmentDescriptorRequest,
  options?: RecoveryRequestOptions,
): Promise<ContainmentDescriptorResponse> {
  return recoveryRequest(
    "/containment/descriptor",
    parseContainmentDescriptorResponse,
    {
      method: "POST",
      body: { email: req.email },
      signal: options?.signal,
    },
  );
}

export function confirmContainment(
  req: ContainmentConfirmRequest,
  options?: RecoveryRequestOptions,
): Promise<ContainmentConfirmResponse> {
  const payload: Record<string, string> = {
    email: req.email,
    old_password: req.old_password,
    mfa_method: req.mfa_method,
    mfa_code: req.mfa_code,
  };
  appendSSOFields(payload, req);
  if (req.reason !== undefined) {
    payload.reason = req.reason;
  }
  return recoveryRequest(
    "/containment/confirm",
    parseContainmentConfirmResponse,
    {
      method: "POST",
      body: payload,
      signal: options?.signal,
    },
  );
}

export function fetchPortalStatus(
  options?: RecoveryRequestOptions,
): Promise<PortalStatusResponse> {
  return recoveryRequest("/status", parsePortalStatusResponse, {
    method: "GET",
    signal: options?.signal,
  });
}

export function reverifyCrucible(
  req: CrucibleReverifyRequest,
  options?: RecoveryRequestOptions,
): Promise<CrucibleReverifyResponse> {
  const payload: Record<string, string> = {
    old_password: req.old_password,
    mfa_method: req.mfa_method,
    mfa_code: req.mfa_code,
  };
  appendSSOFields(payload, req);
  return recoveryRequest("/crucible/reverify", parseCrucibleReverifyResponse, {
    method: "POST",
    body: payload,
    signal: options?.signal,
  });
}

export function sendCrucibleCode(
  req: CrucibleSendCodeRequest,
  options?: RecoveryRequestOptions,
): Promise<CrucibleSendCodeResponse> {
  return recoveryRequest("/crucible/send-code", parseCrucibleSendCodeResponse, {
    method: "POST",
    body: { channel: req.channel },
    signal: options?.signal,
  });
}

export function verifyCrucibleFactor(
  req: CrucibleVerifyRequest,
  options?: RecoveryRequestOptions,
): Promise<CrucibleVerifyResponse> {
  const payload: Record<string, string> = {
    channel: req.channel,
  };
  if (req.code !== undefined) {
    payload.code = req.code;
  }
  if (req.old_password !== undefined) {
    payload.old_password = req.old_password;
  }
  appendSSOFields(payload, req);
  return recoveryRequest("/crucible/verify", parseCrucibleVerifyResponse, {
    method: "POST",
    body: payload,
    signal: options?.signal,
  });
}

export function fetchRemediationSummary(
  options?: RecoveryRequestOptions,
): Promise<RemediationSummaryResponse> {
  return recoveryRequest(
    "/remediation/summary",
    parseRemediationSummaryResponse,
    {
      method: "GET",
      signal: options?.signal,
    },
  );
}

export function remediateEmail(
  req: RemediationEmailRequest,
  options?: RecoveryRequestOptions,
): Promise<RemediationStatusResponse> {
  return recoveryRequest("/remediation/email", parseRemediationStatusResponse, {
    method: "POST",
    body: {
      restore_primary: req.restore_primary,
      restore_backup: req.restore_backup,
    },
    signal: options?.signal,
  });
}

export function remediatePhone(
  req: RemediationPhoneRequest,
  options?: RecoveryRequestOptions,
): Promise<RemediationStatusResponse> {
  return recoveryRequest("/remediation/phone", parseRemediationStatusResponse, {
    method: "POST",
    body: { restore: req.restore },
    signal: options?.signal,
  });
}

export function remediatePassword(
  req: RemediationPasswordRequest,
  options?: RecoveryRequestOptions,
): Promise<RemediationStatusResponse> {
  const payload: {
    new_password: string;
    reset_e2ee: boolean;
    wrapped_private_key?: string;
    key_derivation_salt?: string;
    key_derivation_alg?: string;
    public_key?: string;
  } = {
    new_password: req.new_password,
    reset_e2ee: req.reset_e2ee,
  };
  if (req.wrapped_private_key !== undefined) {
    payload.wrapped_private_key = req.wrapped_private_key;
  }
  if (req.key_derivation_salt !== undefined) {
    payload.key_derivation_salt = req.key_derivation_salt;
  }
  if (req.key_derivation_alg !== undefined) {
    payload.key_derivation_alg = req.key_derivation_alg;
  }
  if (req.public_key !== undefined) {
    payload.public_key = req.public_key;
  }
  return recoveryRequest(
    "/remediation/password",
    parseRemediationStatusResponse,
    {
      method: "POST",
      body: payload,
      signal: options?.signal,
    },
  );
}

export function remediateMFA(
  req: RemediationMFARequest,
  options?: RecoveryRequestOptions,
): Promise<RemediationStatusResponse> {
  const payload: {
    action: RemediationMFARequest["action"];
    method: string;
    factor_id?: string;
    code?: string;
  } = {
    action: req.action,
    method: req.method,
  };
  if (req.factor_id !== undefined) {
    payload.factor_id = req.factor_id;
  }
  if (req.code !== undefined) {
    payload.code = req.code;
  }
  return recoveryRequest("/remediation/mfa", parseRemediationStatusResponse, {
    method: "POST",
    body: payload,
    signal: options?.signal,
  });
}

export function reportIOC(
  req: RemediationIOCRequest,
  options?: RecoveryRequestOptions,
): Promise<RemediationIOCResponse> {
  const payload: {
    kind: RemediationIOCRequest["kind"];
    value: string;
    metadata?: {
      ip_prefix?: string;
      factor_type?: string;
      timestamp?: string;
      session_id?: string;
    };
    observed_at?: string;
  } = {
    kind: req.kind,
    value: req.value,
  };
  if (req.metadata !== undefined) {
    const metadata: NonNullable<typeof payload.metadata> = {};
    if (req.metadata.ip_prefix !== undefined) {
      metadata.ip_prefix = req.metadata.ip_prefix;
    }
    if (req.metadata.factor_type !== undefined) {
      metadata.factor_type = req.metadata.factor_type;
    }
    if (req.metadata.timestamp !== undefined) {
      metadata.timestamp = req.metadata.timestamp;
    }
    if (req.metadata.session_id !== undefined) {
      metadata.session_id = req.metadata.session_id;
    }
    payload.metadata = metadata;
  }
  if (req.observed_at !== undefined) {
    payload.observed_at = req.observed_at;
  }
  return recoveryRequest("/remediation/ioc", parseRemediationIOCResponse, {
    method: "POST",
    body: payload,
    signal: options?.signal,
  });
}

export function completeRecovery(
  req: CompleteRecoveryRequest,
  options?: RecoveryRequestOptions,
): Promise<CompleteRecoveryResponse> {
  return recoveryRequest("/complete", parseCompleteRecoveryResponse, {
    method: "POST",
    body: {
      affirm_reviewed_items: req.affirm_reviewed_items,
      affirm_sessions_reviewed: req.affirm_sessions_reviewed,
    },
    signal: options?.signal,
  });
}

export function logoutRecoveryPortal(
  options?: RecoveryRequestOptions,
): Promise<PortalLogoutResponse> {
  return recoveryRequest("/logout", parsePortalLogoutResponse, {
    method: "POST",
    signal: options?.signal,
  });
}
