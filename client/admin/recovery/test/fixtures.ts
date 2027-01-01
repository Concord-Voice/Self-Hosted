import type {
  CompleteRecoveryResponse,
  ContainmentConfirmResponse,
  ContainmentDescriptorResponse,
  CrucibleReverifyResponse,
  CrucibleSendCodeResponse,
  CrucibleVerifyResponse,
  PortalLogoutResponse,
  PortalStatusResponse,
  RemediationIOCResponse,
  RemediationStatusResponse,
  RemediationSummaryResponse,
  SessionAnomaly,
} from "../contracts";

export const SAMPLE_TIMESTAMP = "2027-01-01T12:00:00Z";
export const SAMPLE_EXPIRES_AT = "2027-01-01T13:00:00Z";
export const SAMPLE_COOLDOWN_UNTIL = "2027-01-04T12:00:00Z";

export const fixtureDescriptorResponse: ContainmentDescriptorResponse = {
  descriptor: "v1:argon2id:m=65536,t=3,p=4:c2FtcGxlLXNhbHQ",
};

export const fixtureConfirmResponse: ContainmentConfirmResponse = {
  state: "in_recovery",
  crucible_stage: "pending_channels",
  required_channels: ["primary_email", "backup_email"],
  portal_session_expires_at: SAMPLE_EXPIRES_AT,
};

export const fixturePortalStatusPending: PortalStatusResponse = {
  state: "in_recovery",
  crucible_stage: "pending_channels",
  required_channels: ["primary_email", "backup_email"],
  verified_channels: ["primary_email"],
  crucible_verified: false,
  password_remediated: false,
  portal_session_expires_at: SAMPLE_EXPIRES_AT,
};

export const fixturePortalStatusVerified: PortalStatusResponse = {
  state: "in_recovery",
  crucible_stage: "channels_verified",
  required_channels: ["primary_email", "backup_email"],
  verified_channels: ["primary_email", "backup_email", "old_password", "totp"],
  crucible_verified: true,
  password_remediated: true,
  portal_session_expires_at: SAMPLE_EXPIRES_AT,
};

export const fixtureReverifyResponse: CrucibleReverifyResponse = {
  reverified: true,
};

export const fixtureSendCodeResponse: CrucibleSendCodeResponse = {
  status: "sent",
  channel: "primary_email",
  expires_at: SAMPLE_EXPIRES_AT,
};

export const fixtureVerifyResponsePending: CrucibleVerifyResponse = {
  verified: true,
  channel: "primary_email",
  crucible_passed: false,
};

export const fixtureVerifyResponsePassed: CrucibleVerifyResponse = {
  verified: true,
  channel: "backup_email",
  crucible_passed: true,
};

export const fixtureSessionAnomaly: SessionAnomaly = {
  id: "anom-001",
  snapshot_id: "snap-001",
  user_id: "user-001",
  session_id: "sess-001",
  family_id: "fam-001",
  device_name: "Firefox on Linux",
  user_agent: "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/135.0",
  ip_prefix: "198.51.100.0/24",
  session_created_at: SAMPLE_TIMESTAMP,
  last_used_at: SAMPLE_TIMESTAMP,
  used_new_credentials: true,
  is_suspicious: true,
};

export const fixtureRemediationSummary: RemediationSummaryResponse = {
  snapshot_id: "snap-001",
  original_primary_email: "alice@example.org",
  changed_primary_emails: ["attacker@example.net"],
  original_backup_emails: ["backup@example.org"],
  has_original_phone: true,
  post_change_mfa_methods: ["totp"],
  has_old_wrapped_key: true,
  old_key_salt: "c2FsdC1ieXRlcw==",
  old_key_alg: "argon2id",
  old_public_key: "cHVibGljLWtleS1ieXRlcw==",
  anomalies: [fixtureSessionAnomaly],
};

export const fixtureUpdatedStatus: RemediationStatusResponse = {
  status: "updated",
};

export const fixtureIOCResponse: RemediationIOCResponse = {
  evidence_ref: "11111111-2222-4333-8444-555555555555",
  kind: "email_change",
  expires_at: "2027-04-01T12:00:00Z",
};

export const fixtureCompleteResponse: CompleteRecoveryResponse = {
  state: "post_recovery",
  post_recovery_until: SAMPLE_COOLDOWN_UNTIL,
};

export const fixtureLogoutResponse: PortalLogoutResponse = {
  status: "logged_out",
};
