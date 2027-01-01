import { describe, expect, it } from "vitest";

import {
  MAX_ARRAY_ANOMALIES,
  MAX_ARRAY_CHANNELS,
  MAX_ARRAY_EMAILS,
  MAX_LONG_STRING_LEN,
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
import {
  SAMPLE_COOLDOWN_UNTIL,
  SAMPLE_EXPIRES_AT,
  SAMPLE_TIMESTAMP,
  fixtureCompleteResponse,
  fixtureConfirmResponse,
  fixtureDescriptorResponse,
  fixtureIOCResponse,
  fixtureLogoutResponse,
  fixturePortalStatusPending,
  fixturePortalStatusVerified,
  fixtureRemediationSummary,
  fixtureReverifyResponse,
  fixtureSendCodeResponse,
  fixtureSessionAnomaly,
  fixtureUpdatedStatus,
  fixtureVerifyResponsePassed,
} from "./test/fixtures";

describe("recovery contracts", () => {
  describe("parseContainmentDescriptorResponse", () => {
    it("accepts a valid descriptor response", () => {
      expect(
        parseContainmentDescriptorResponse(fixtureDescriptorResponse),
      ).toEqual(fixtureDescriptorResponse);
    });

    it("rejects extra keys, empty descriptor, oversized descriptor, and non-objects", () => {
      expect(() => parseContainmentDescriptorResponse(null)).toThrow(
        RecoveryContractError,
      );
      expect(() =>
        parseContainmentDescriptorResponse({ descriptor: "ok", extra: 1 }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseContainmentDescriptorResponse({ descriptor: "" }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseContainmentDescriptorResponse({
          descriptor: "x".repeat(MAX_LONG_STRING_LEN + 1),
        }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parseContainmentConfirmResponse", () => {
    it("accepts valid browser and native confirm responses", () => {
      expect(parseContainmentConfirmResponse(fixtureConfirmResponse)).toEqual(
        fixtureConfirmResponse,
      );
      const native = {
        ...fixtureConfirmResponse,
        portal_session_token: "tok-portal",
        device_token: "tok-device",
      };
      expect(parseContainmentConfirmResponse(native)).toEqual(native);
    });

    it("rejects unknown keys, invalid state/stage/channel, bad timestamp, and oversized channel list", () => {
      expect(() =>
        parseContainmentConfirmResponse({
          ...fixtureConfirmResponse,
          unexpected: true,
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseContainmentConfirmResponse({
          ...fixtureConfirmResponse,
          state: "unknown_state",
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseContainmentConfirmResponse({
          ...fixtureConfirmResponse,
          crucible_stage: "bogus",
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseContainmentConfirmResponse({
          ...fixtureConfirmResponse,
          required_channels: ["sms"],
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseContainmentConfirmResponse({
          ...fixtureConfirmResponse,
          required_channels: Array.from(
            { length: MAX_ARRAY_CHANNELS + 1 },
            () => "primary_email",
          ),
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseContainmentConfirmResponse({
          ...fixtureConfirmResponse,
          portal_session_expires_at: "not-a-date",
        }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parsePortalStatusResponse", () => {
    it("accepts pending, verified, and post_recovery status payloads", () => {
      expect(parsePortalStatusResponse(fixturePortalStatusPending)).toEqual(
        fixturePortalStatusPending,
      );
      expect(parsePortalStatusResponse(fixturePortalStatusVerified)).toEqual(
        fixturePortalStatusVerified,
      );
      const withCooldown = {
        ...fixturePortalStatusVerified,
        post_recovery_until: SAMPLE_COOLDOWN_UNTIL,
      };
      expect(parsePortalStatusResponse(withCooldown)).toEqual(withCooldown);
    });

    it("rejects missing booleans or invalid post_recovery_until", () => {
      const missing: Record<string, unknown> = {
        ...fixturePortalStatusPending,
      };
      delete missing.crucible_verified;
      expect(() => parsePortalStatusResponse(missing)).toThrow(
        RecoveryContractError,
      );
      expect(() =>
        parsePortalStatusResponse({
          ...fixturePortalStatusPending,
          post_recovery_until: "bad-ts",
        }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parseCrucibleReverifyResponse", () => {
    it("accepts boolean reverified", () => {
      expect(parseCrucibleReverifyResponse(fixtureReverifyResponse)).toEqual(
        fixtureReverifyResponse,
      );
    });

    it("rejects non-boolean or extra fields", () => {
      expect(() =>
        parseCrucibleReverifyResponse({ reverified: "yes" }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseCrucibleReverifyResponse({ reverified: true, extra: true }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parseCrucibleSendCodeResponse", () => {
    it("accepts deliverable channels with status sent", () => {
      expect(parseCrucibleSendCodeResponse(fixtureSendCodeResponse)).toEqual(
        fixtureSendCodeResponse,
      );
    });

    it("rejects non-deliverable channels and wrong status", () => {
      expect(() =>
        parseCrucibleSendCodeResponse({
          ...fixtureSendCodeResponse,
          channel: "totp",
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseCrucibleSendCodeResponse({
          ...fixtureSendCodeResponse,
          status: "queued",
        }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parseCrucibleVerifyResponse", () => {
    it("accepts valid verify responses", () => {
      expect(parseCrucibleVerifyResponse(fixtureVerifyResponsePassed)).toEqual(
        fixtureVerifyResponsePassed,
      );
    });

    it("rejects invalid channel or non-boolean flags", () => {
      expect(() =>
        parseCrucibleVerifyResponse({
          ...fixtureVerifyResponsePassed,
          channel: "invalid_channel",
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseCrucibleVerifyResponse({
          ...fixtureVerifyResponsePassed,
          crucible_passed: 1,
        }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parseRemediationSummaryResponse", () => {
    it("accepts full summary with optional key metadata and revoked anomaly", () => {
      expect(
        parseRemediationSummaryResponse(fixtureRemediationSummary),
      ).toEqual(fixtureRemediationSummary);
      const minimal = {
        snapshot_id: "snap-min",
        original_primary_email: "alice@example.org",
        changed_primary_emails: [],
        original_backup_emails: [],
        has_original_phone: false,
        post_change_mfa_methods: [],
        has_old_wrapped_key: false,
        anomalies: [
          {
            ...fixtureSessionAnomaly,
            revoked_at: SAMPLE_EXPIRES_AT,
          },
        ],
      };
      expect(parseRemediationSummaryResponse(minimal)).toEqual(minimal);
    });

    it("rejects extra fields, non-array anomalies, and oversized arrays", () => {
      expect(() =>
        parseRemediationSummaryResponse({
          ...fixtureRemediationSummary,
          extra: "nope",
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseRemediationSummaryResponse({
          ...fixtureRemediationSummary,
          changed_primary_emails: Array.from(
            { length: MAX_ARRAY_EMAILS + 1 },
            (_, i) => `u${i}@example.org`,
          ),
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseRemediationSummaryResponse({
          ...fixtureRemediationSummary,
          anomalies: "bad",
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseRemediationSummaryResponse({
          ...fixtureRemediationSummary,
          anomalies: Array.from(
            { length: MAX_ARRAY_ANOMALIES + 1 },
            (_, i) => ({
              ...fixtureSessionAnomaly,
              id: `anom-${i}`,
            }),
          ),
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseRemediationSummaryResponse({
          ...fixtureRemediationSummary,
          anomalies: [
            { ...fixtureSessionAnomaly, device_fingerprint_hmac: "leak" },
          ],
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseRemediationSummaryResponse({
          ...fixtureRemediationSummary,
          anomalies: [{ ...fixtureSessionAnomaly, last_used_at: "not-a-time" }],
        }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parseRemediationStatusResponse", () => {
    it("accepts status updated", () => {
      expect(parseRemediationStatusResponse(fixtureUpdatedStatus)).toEqual(
        fixtureUpdatedStatus,
      );
    });

    it("rejects any other status or extra field", () => {
      expect(() => parseRemediationStatusResponse({ status: "ok" })).toThrow(
        RecoveryContractError,
      );
      expect(() =>
        parseRemediationStatusResponse({ status: "updated", extra: 1 }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parseRemediationIOCResponse", () => {
    it("accepts valid IOC response", () => {
      expect(parseRemediationIOCResponse(fixtureIOCResponse)).toEqual(
        fixtureIOCResponse,
      );
    });

    it("rejects unknown IOC kind or empty evidence_ref", () => {
      expect(() =>
        parseRemediationIOCResponse({
          ...fixtureIOCResponse,
          kind: "unknown_kind",
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseRemediationIOCResponse({
          ...fixtureIOCResponse,
          evidence_ref: "",
        }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parseCompleteRecoveryResponse", () => {
    it("accepts post_recovery state with timestamp", () => {
      expect(parseCompleteRecoveryResponse(fixtureCompleteResponse)).toEqual(
        fixtureCompleteResponse,
      );
    });

    it("rejects wrong state or invalid timestamp", () => {
      expect(() =>
        parseCompleteRecoveryResponse({
          state: "in_recovery",
          post_recovery_until: SAMPLE_TIMESTAMP,
        }),
      ).toThrow(RecoveryContractError);
      expect(() =>
        parseCompleteRecoveryResponse({
          state: "post_recovery",
          post_recovery_until: "nope",
        }),
      ).toThrow(RecoveryContractError);
    });
  });

  describe("parsePortalLogoutResponse", () => {
    it("accepts status logged_out", () => {
      expect(parsePortalLogoutResponse(fixtureLogoutResponse)).toEqual(
        fixtureLogoutResponse,
      );
    });

    it("rejects other status values", () => {
      expect(() => parsePortalLogoutResponse({ status: "signed_out" })).toThrow(
        RecoveryContractError,
      );
    });
  });

  describe("parseErrorCode", () => {
    it("returns safe snake_case error_code only", () => {
      expect(
        parseErrorCode({ error_code: "crucible_required", error: "raw" }),
      ).toBe("crucible_required");
      expect(parseErrorCode({ error_code: "Contains spaces!" })).toBeNull();
      expect(parseErrorCode({ error_code: "UPPER" })).toBeNull();
      expect(parseErrorCode({ error: "only message" })).toBeNull();
      expect(parseErrorCode(null)).toBeNull();
      expect(parseErrorCode([])).toBeNull();
    });
  });
});
