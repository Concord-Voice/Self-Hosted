export class RecoveryContractError extends Error {
  constructor(message = "Recovery response did not match the contract") {
    super(message);
    this.name = "RecoveryContractError";
  }
}

export const RECOVERY_STATES = [
  "none",
  "recovery_eligible",
  "in_recovery",
  "post_recovery",
] as const;

export type RecoveryState = (typeof RECOVERY_STATES)[number];

export const CRUCIBLE_STAGES = [
  "pending_channels",
  "channels_verified",
  "completed",
] as const;

export type CrucibleStage = (typeof CRUCIBLE_STAGES)[number];

export const CRUCIBLE_CHANNELS = [
  "primary_email",
  "backup_email",
  "phone",
  "totp",
  "webauthn",
  "backup_code",
  "old_password",
] as const;

export type CrucibleChannel = (typeof CRUCIBLE_CHANNELS)[number];

export const DELIVERABLE_CRUCIBLE_CHANNELS = [
  "primary_email",
  "backup_email",
  "phone",
] as const;

export type DeliverableCrucibleChannel =
  (typeof DELIVERABLE_CRUCIBLE_CHANNELS)[number];

export const IOC_KINDS = [
  "email_change",
  "backup_email",
  "phone",
  "mfa_factor",
  "session",
  "sso_identity",
] as const;

export type IOCKind = (typeof IOC_KINDS)[number];

export const MFA_REMEDIATION_ACTIONS = ["add", "update", "remove"] as const;

export type MFARemediationAction = (typeof MFA_REMEDIATION_ACTIONS)[number];

export const MAX_SHORT_STRING_LEN = 256;
export const MAX_LONG_STRING_LEN = 4096;
export const MAX_TOKEN_STRING_LEN = 512;
export const MAX_ARRAY_CHANNELS = 16;
export const MAX_ARRAY_EMAILS = 32;
export const MAX_ARRAY_MFA_METHODS = 32;
export const MAX_ARRAY_ANOMALIES = 50;

// ---- Shared SSO re-auth request fields ----

export interface SSOReauthRequestFields {
  sso_provider?: string;
  sso_state?: string;
  sso_id_token?: string;
  sso_nonce?: string;
  sso_code_verifier?: string;
}

// ---- Request types (1:1 with backend Go JSON tags) ----

export interface ContainmentDescriptorRequest {
  email: string;
}

export interface ContainmentConfirmRequest extends SSOReauthRequestFields {
  email: string;
  old_password: string;
  mfa_method: string;
  mfa_code: string;
  reason?: string;
}

export interface CrucibleReverifyRequest extends SSOReauthRequestFields {
  old_password: string;
  mfa_method: string;
  mfa_code: string;
}

export interface CrucibleSendCodeRequest {
  channel: DeliverableCrucibleChannel;
}

export interface CrucibleVerifyRequest extends SSOReauthRequestFields {
  channel: CrucibleChannel;
  code?: string;
  old_password?: string;
}

export interface RemediationEmailRequest {
  restore_primary: boolean;
  restore_backup: boolean;
}

export interface RemediationPhoneRequest {
  restore: boolean;
}

export interface RemediationPasswordRequest {
  new_password: string;
  wrapped_private_key?: string;
  key_derivation_salt?: string;
  key_derivation_alg?: string;
  public_key?: string;
  reset_e2ee: boolean;
}

export interface RemediationMFARequest {
  action: MFARemediationAction;
  method: string;
  factor_id?: string;
  code?: string;
}

export interface IOCMetadata {
  ip_prefix?: string;
  factor_type?: string;
  timestamp?: string;
  session_id?: string;
}

export interface RemediationIOCRequest {
  kind: IOCKind;
  value: string;
  metadata?: IOCMetadata;
  observed_at?: string;
}

export interface CompleteRecoveryRequest {
  affirm_reviewed_items: boolean;
  affirm_sessions_reviewed: boolean;
}

// ---- Response types (1:1 with backend Go JSON tags) ----

export interface ContainmentDescriptorResponse {
  descriptor: string;
}

export interface ContainmentConfirmResponse {
  state: RecoveryState;
  crucible_stage: CrucibleStage;
  required_channels: CrucibleChannel[];
  portal_session_expires_at: string;
  portal_session_token?: string;
  device_token?: string;
}

export interface PortalStatusResponse {
  state: RecoveryState;
  crucible_stage: CrucibleStage;
  required_channels: CrucibleChannel[];
  verified_channels: CrucibleChannel[];
  crucible_verified: boolean;
  password_remediated: boolean;
  portal_session_expires_at: string;
  post_recovery_until?: string;
}

export interface CrucibleReverifyResponse {
  reverified: boolean;
}

export interface CrucibleSendCodeResponse {
  status: "sent";
  channel: DeliverableCrucibleChannel;
  expires_at: string;
}

export interface CrucibleVerifyResponse {
  verified: boolean;
  channel: CrucibleChannel;
  crucible_passed: boolean;
}

export interface SessionAnomaly {
  id: string;
  snapshot_id: string;
  user_id: string;
  session_id: string;
  family_id: string;
  device_name: string;
  user_agent: string;
  ip_prefix: string;
  session_created_at: string;
  last_used_at: string;
  revoked_at?: string;
  used_new_credentials: boolean;
  is_suspicious: boolean;
}

export interface RemediationSummaryResponse {
  snapshot_id: string;
  original_primary_email: string;
  changed_primary_emails: string[];
  original_backup_emails: string[];
  has_original_phone: boolean;
  post_change_mfa_methods: string[];
  has_old_wrapped_key: boolean;
  old_key_salt?: string;
  old_key_alg?: string;
  old_public_key?: string;
  anomalies: SessionAnomaly[];
}

export interface RemediationStatusResponse {
  status: "updated";
}

export interface RemediationIOCResponse {
  evidence_ref: string;
  kind: IOCKind;
  expires_at: string;
}

export interface CompleteRecoveryResponse {
  state: "post_recovery";
  post_recovery_until: string;
}

export interface PortalLogoutResponse {
  status: "logged_out";
}

export interface RecoveryErrorBody {
  error_code: string;
  error: string;
}

// ---- Low-level closed validator helpers ----

const RECOVERY_STATE_SET: ReadonlySet<string> = new Set(RECOVERY_STATES);
const CRUCIBLE_STAGE_SET: ReadonlySet<string> = new Set(CRUCIBLE_STAGES);
const CRUCIBLE_CHANNEL_SET: ReadonlySet<string> = new Set(CRUCIBLE_CHANNELS);
const DELIVERABLE_CHANNEL_SET: ReadonlySet<string> = new Set(
  DELIVERABLE_CRUCIBLE_CHANNELS,
);
const IOC_KIND_SET: ReadonlySet<string> = new Set(IOC_KINDS);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

function assertObjectWithKeys(
  value: unknown,
  allowedKeys: ReadonlySet<string>,
  requiredKeys: readonly string[],
  label: string,
): Record<string, unknown> {
  if (!isPlainObject(value)) {
    throw new RecoveryContractError(`${label} must be a plain object`);
  }
  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      throw new RecoveryContractError(`${label} contains unexpected field`);
    }
  }
  for (const key of requiredKeys) {
    if (!(key in value)) {
      throw new RecoveryContractError(`${label} is missing required field`);
    }
  }
  return value;
}

function assertString(
  value: unknown,
  maxLen: number,
  label: string,
  allowEmpty = true,
): string {
  if (typeof value !== "string") {
    throw new RecoveryContractError(`${label} must be a string`);
  }
  if (!allowEmpty && value.length === 0) {
    throw new RecoveryContractError(`${label} must not be empty`);
  }
  if (value.length > maxLen) {
    throw new RecoveryContractError(`${label} exceeds max length`);
  }
  return value;
}

function assertOptionalString(
  value: unknown,
  maxLen: number,
  label: string,
): string | undefined {
  if (value === undefined) return undefined;
  return assertString(value, maxLen, label, true);
}

function assertBoolean(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") {
    throw new RecoveryContractError(`${label} must be a boolean`);
  }
  return value;
}

function assertTimestamp(value: unknown, label: string): string {
  const s = assertString(value, 64, label, false);
  if (Number.isNaN(Date.parse(s))) {
    throw new RecoveryContractError(`${label} must be a valid timestamp`);
  }
  return s;
}

function assertOptionalTimestamp(
  value: unknown,
  label: string,
): string | undefined {
  if (value === undefined) return undefined;
  return assertTimestamp(value, label);
}

function assertEnum<T extends string>(
  value: unknown,
  allowed: ReadonlySet<string>,
  label: string,
): T {
  const s = assertString(value, 64, label, false);
  if (!allowed.has(s)) {
    throw new RecoveryContractError(`${label} has invalid value`);
  }
  return s as T;
}

function assertStringArray(
  value: unknown,
  maxItems: number,
  maxItemLen: number,
  label: string,
): string[] {
  if (!Array.isArray(value)) {
    throw new RecoveryContractError(`${label} must be an array`);
  }
  if (value.length > maxItems) {
    throw new RecoveryContractError(`${label} exceeds max length`);
  }
  return value.map((item) => assertString(item, maxItemLen, label, true));
}

function assertChannelArray(
  value: unknown,
  maxItems: number,
  label: string,
): CrucibleChannel[] {
  if (!Array.isArray(value)) {
    throw new RecoveryContractError(`${label} must be an array`);
  }
  if (value.length > maxItems) {
    throw new RecoveryContractError(`${label} exceeds max length`);
  }
  return value.map((item) =>
    assertEnum<CrucibleChannel>(item, CRUCIBLE_CHANNEL_SET, label),
  );
}

// ---- Closed response parsers ----

const DESCRIPTOR_ALLOWED = new Set(["descriptor"]);

export function parseContainmentDescriptorResponse(
  value: unknown,
): ContainmentDescriptorResponse {
  const obj = assertObjectWithKeys(
    value,
    DESCRIPTOR_ALLOWED,
    ["descriptor"],
    "ContainmentDescriptorResponse",
  );
  return {
    descriptor: assertString(
      obj.descriptor,
      MAX_LONG_STRING_LEN,
      "descriptor",
      false,
    ),
  };
}

const CONFIRM_ALLOWED = new Set([
  "state",
  "crucible_stage",
  "required_channels",
  "portal_session_expires_at",
  "portal_session_token",
  "device_token",
]);

export function parseContainmentConfirmResponse(
  value: unknown,
): ContainmentConfirmResponse {
  const obj = assertObjectWithKeys(
    value,
    CONFIRM_ALLOWED,
    [
      "state",
      "crucible_stage",
      "required_channels",
      "portal_session_expires_at",
    ],
    "ContainmentConfirmResponse",
  );
  const out: ContainmentConfirmResponse = {
    state: assertEnum<RecoveryState>(obj.state, RECOVERY_STATE_SET, "state"),
    crucible_stage: assertEnum<CrucibleStage>(
      obj.crucible_stage,
      CRUCIBLE_STAGE_SET,
      "crucible_stage",
    ),
    required_channels: assertChannelArray(
      obj.required_channels,
      MAX_ARRAY_CHANNELS,
      "required_channels",
    ),
    portal_session_expires_at: assertTimestamp(
      obj.portal_session_expires_at,
      "portal_session_expires_at",
    ),
  };
  const portalToken = assertOptionalString(
    obj.portal_session_token,
    MAX_TOKEN_STRING_LEN,
    "portal_session_token",
  );
  if (portalToken !== undefined) {
    out.portal_session_token = portalToken;
  }
  const deviceToken = assertOptionalString(
    obj.device_token,
    MAX_TOKEN_STRING_LEN,
    "device_token",
  );
  if (deviceToken !== undefined) {
    out.device_token = deviceToken;
  }
  return out;
}

const STATUS_ALLOWED = new Set([
  "state",
  "crucible_stage",
  "required_channels",
  "verified_channels",
  "crucible_verified",
  "password_remediated",
  "portal_session_expires_at",
  "post_recovery_until",
]);

export function parsePortalStatusResponse(
  value: unknown,
): PortalStatusResponse {
  const obj = assertObjectWithKeys(
    value,
    STATUS_ALLOWED,
    [
      "state",
      "crucible_stage",
      "required_channels",
      "verified_channels",
      "crucible_verified",
      "password_remediated",
      "portal_session_expires_at",
    ],
    "PortalStatusResponse",
  );
  const out: PortalStatusResponse = {
    state: assertEnum<RecoveryState>(obj.state, RECOVERY_STATE_SET, "state"),
    crucible_stage: assertEnum<CrucibleStage>(
      obj.crucible_stage,
      CRUCIBLE_STAGE_SET,
      "crucible_stage",
    ),
    required_channels: assertChannelArray(
      obj.required_channels,
      MAX_ARRAY_CHANNELS,
      "required_channels",
    ),
    verified_channels: assertChannelArray(
      obj.verified_channels,
      MAX_ARRAY_CHANNELS,
      "verified_channels",
    ),
    crucible_verified: assertBoolean(
      obj.crucible_verified,
      "crucible_verified",
    ),
    password_remediated: assertBoolean(
      obj.password_remediated,
      "password_remediated",
    ),
    portal_session_expires_at: assertTimestamp(
      obj.portal_session_expires_at,
      "portal_session_expires_at",
    ),
  };
  const until = assertOptionalTimestamp(
    obj.post_recovery_until,
    "post_recovery_until",
  );
  if (until !== undefined) {
    out.post_recovery_until = until;
  }
  return out;
}

const REVERIFY_ALLOWED = new Set(["reverified"]);

export function parseCrucibleReverifyResponse(
  value: unknown,
): CrucibleReverifyResponse {
  const obj = assertObjectWithKeys(
    value,
    REVERIFY_ALLOWED,
    ["reverified"],
    "CrucibleReverifyResponse",
  );
  return {
    reverified: assertBoolean(obj.reverified, "reverified"),
  };
}

const SEND_CODE_ALLOWED = new Set(["status", "channel", "expires_at"]);

export function parseCrucibleSendCodeResponse(
  value: unknown,
): CrucibleSendCodeResponse {
  const obj = assertObjectWithKeys(
    value,
    SEND_CODE_ALLOWED,
    ["status", "channel", "expires_at"],
    "CrucibleSendCodeResponse",
  );
  const status = assertString(obj.status, 32, "status", false);
  if (status !== "sent") {
    throw new RecoveryContractError("status must be 'sent'");
  }
  return {
    status: "sent",
    channel: assertEnum<DeliverableCrucibleChannel>(
      obj.channel,
      DELIVERABLE_CHANNEL_SET,
      "channel",
    ),
    expires_at: assertTimestamp(obj.expires_at, "expires_at"),
  };
}

const VERIFY_ALLOWED = new Set(["verified", "channel", "crucible_passed"]);

export function parseCrucibleVerifyResponse(
  value: unknown,
): CrucibleVerifyResponse {
  const obj = assertObjectWithKeys(
    value,
    VERIFY_ALLOWED,
    ["verified", "channel", "crucible_passed"],
    "CrucibleVerifyResponse",
  );
  return {
    verified: assertBoolean(obj.verified, "verified"),
    channel: assertEnum<CrucibleChannel>(
      obj.channel,
      CRUCIBLE_CHANNEL_SET,
      "channel",
    ),
    crucible_passed: assertBoolean(obj.crucible_passed, "crucible_passed"),
  };
}

const SESSION_ANOMALY_ALLOWED = new Set([
  "id",
  "snapshot_id",
  "user_id",
  "session_id",
  "family_id",
  "device_name",
  "user_agent",
  "ip_prefix",
  "session_created_at",
  "last_used_at",
  "revoked_at",
  "used_new_credentials",
  "is_suspicious",
]);

function parseSessionAnomaly(value: unknown): SessionAnomaly {
  const obj = assertObjectWithKeys(
    value,
    SESSION_ANOMALY_ALLOWED,
    [
      "id",
      "snapshot_id",
      "user_id",
      "session_id",
      "family_id",
      "device_name",
      "user_agent",
      "ip_prefix",
      "session_created_at",
      "last_used_at",
      "used_new_credentials",
      "is_suspicious",
    ],
    "SessionAnomaly",
  );
  const out: SessionAnomaly = {
    id: assertString(obj.id, MAX_SHORT_STRING_LEN, "id", false),
    snapshot_id: assertString(
      obj.snapshot_id,
      MAX_SHORT_STRING_LEN,
      "snapshot_id",
      false,
    ),
    user_id: assertString(obj.user_id, MAX_SHORT_STRING_LEN, "user_id", false),
    session_id: assertString(
      obj.session_id,
      MAX_SHORT_STRING_LEN,
      "session_id",
      true,
    ),
    family_id: assertString(
      obj.family_id,
      MAX_SHORT_STRING_LEN,
      "family_id",
      true,
    ),
    device_name: assertString(
      obj.device_name,
      MAX_SHORT_STRING_LEN,
      "device_name",
      true,
    ),
    user_agent: assertString(
      obj.user_agent,
      MAX_SHORT_STRING_LEN * 2,
      "user_agent",
      true,
    ),
    ip_prefix: assertString(obj.ip_prefix, 64, "ip_prefix", true),
    session_created_at: assertTimestamp(
      obj.session_created_at,
      "session_created_at",
    ),
    last_used_at: assertTimestamp(obj.last_used_at, "last_used_at"),
    used_new_credentials: assertBoolean(
      obj.used_new_credentials,
      "used_new_credentials",
    ),
    is_suspicious: assertBoolean(obj.is_suspicious, "is_suspicious"),
  };
  const revokedAt = assertOptionalTimestamp(obj.revoked_at, "revoked_at");
  if (revokedAt !== undefined) {
    out.revoked_at = revokedAt;
  }
  return out;
}

const SUMMARY_ALLOWED = new Set([
  "snapshot_id",
  "original_primary_email",
  "changed_primary_emails",
  "original_backup_emails",
  "has_original_phone",
  "post_change_mfa_methods",
  "has_old_wrapped_key",
  "old_key_salt",
  "old_key_alg",
  "old_public_key",
  "anomalies",
]);

export function parseRemediationSummaryResponse(
  value: unknown,
): RemediationSummaryResponse {
  const obj = assertObjectWithKeys(
    value,
    SUMMARY_ALLOWED,
    [
      "snapshot_id",
      "original_primary_email",
      "changed_primary_emails",
      "original_backup_emails",
      "has_original_phone",
      "post_change_mfa_methods",
      "has_old_wrapped_key",
      "anomalies",
    ],
    "RemediationSummaryResponse",
  );
  if (!Array.isArray(obj.anomalies)) {
    throw new RecoveryContractError("anomalies must be an array");
  }
  if (obj.anomalies.length > MAX_ARRAY_ANOMALIES) {
    throw new RecoveryContractError("anomalies exceeds max length");
  }
  const out: RemediationSummaryResponse = {
    snapshot_id: assertString(
      obj.snapshot_id,
      MAX_SHORT_STRING_LEN,
      "snapshot_id",
      false,
    ),
    original_primary_email: assertString(
      obj.original_primary_email,
      MAX_SHORT_STRING_LEN,
      "original_primary_email",
      true,
    ),
    changed_primary_emails: assertStringArray(
      obj.changed_primary_emails,
      MAX_ARRAY_EMAILS,
      MAX_SHORT_STRING_LEN,
      "changed_primary_emails",
    ),
    original_backup_emails: assertStringArray(
      obj.original_backup_emails,
      MAX_ARRAY_EMAILS,
      MAX_SHORT_STRING_LEN,
      "original_backup_emails",
    ),
    has_original_phone: assertBoolean(
      obj.has_original_phone,
      "has_original_phone",
    ),
    post_change_mfa_methods: assertStringArray(
      obj.post_change_mfa_methods,
      MAX_ARRAY_MFA_METHODS,
      64,
      "post_change_mfa_methods",
    ),
    has_old_wrapped_key: assertBoolean(
      obj.has_old_wrapped_key,
      "has_old_wrapped_key",
    ),
    anomalies: obj.anomalies.map(parseSessionAnomaly),
  };
  const oldKeySalt = assertOptionalString(
    obj.old_key_salt,
    MAX_LONG_STRING_LEN,
    "old_key_salt",
  );
  if (oldKeySalt !== undefined) {
    out.old_key_salt = oldKeySalt;
  }
  const oldKeyAlg = assertOptionalString(
    obj.old_key_alg,
    MAX_SHORT_STRING_LEN,
    "old_key_alg",
  );
  if (oldKeyAlg !== undefined) {
    out.old_key_alg = oldKeyAlg;
  }
  const oldPublicKey = assertOptionalString(
    obj.old_public_key,
    MAX_LONG_STRING_LEN,
    "old_public_key",
  );
  if (oldPublicKey !== undefined) {
    out.old_public_key = oldPublicKey;
  }
  return out;
}

const UPDATED_STATUS_ALLOWED = new Set(["status"]);

export function parseRemediationStatusResponse(
  value: unknown,
): RemediationStatusResponse {
  const obj = assertObjectWithKeys(
    value,
    UPDATED_STATUS_ALLOWED,
    ["status"],
    "RemediationStatusResponse",
  );
  const status = assertString(obj.status, 32, "status", false);
  if (status !== "updated") {
    throw new RecoveryContractError("status must be 'updated'");
  }
  return { status: "updated" };
}

const IOC_RESPONSE_ALLOWED = new Set(["evidence_ref", "kind", "expires_at"]);

export function parseRemediationIOCResponse(
  value: unknown,
): RemediationIOCResponse {
  const obj = assertObjectWithKeys(
    value,
    IOC_RESPONSE_ALLOWED,
    ["evidence_ref", "kind", "expires_at"],
    "RemediationIOCResponse",
  );
  return {
    evidence_ref: assertString(
      obj.evidence_ref,
      MAX_SHORT_STRING_LEN,
      "evidence_ref",
      false,
    ),
    kind: assertEnum<IOCKind>(obj.kind, IOC_KIND_SET, "kind"),
    expires_at: assertTimestamp(obj.expires_at, "expires_at"),
  };
}

const COMPLETE_ALLOWED = new Set(["state", "post_recovery_until"]);

export function parseCompleteRecoveryResponse(
  value: unknown,
): CompleteRecoveryResponse {
  const obj = assertObjectWithKeys(
    value,
    COMPLETE_ALLOWED,
    ["state", "post_recovery_until"],
    "CompleteRecoveryResponse",
  );
  const state = assertString(obj.state, 32, "state", false);
  if (state !== "post_recovery") {
    throw new RecoveryContractError("state must be 'post_recovery'");
  }
  return {
    state: "post_recovery",
    post_recovery_until: assertTimestamp(
      obj.post_recovery_until,
      "post_recovery_until",
    ),
  };
}

const LOGOUT_ALLOWED = new Set(["status"]);

export function parsePortalLogoutResponse(
  value: unknown,
): PortalLogoutResponse {
  const obj = assertObjectWithKeys(
    value,
    LOGOUT_ALLOWED,
    ["status"],
    "PortalLogoutResponse",
  );
  const status = assertString(obj.status, 32, "status", false);
  if (status !== "logged_out") {
    throw new RecoveryContractError("status must be 'logged_out'");
  }
  return { status: "logged_out" };
}

const SAFE_ERROR_CODE_RE = /^[a-z0-9_]{1,64}$/;

export function parseErrorCode(value: unknown): string | null {
  if (!isPlainObject(value)) return null;
  const code = value.error_code;
  if (typeof code !== "string" || !SAFE_ERROR_CODE_RE.test(code)) {
    return null;
  }
  return code;
}
