import { afterEach, describe, expect, it, vi } from "vitest";

import {
  RECOVERY_PORTAL_API_BASE,
  RecoveryApiError,
  completeRecovery,
  confirmContainment,
  fetchContainmentDescriptor,
  fetchPortalStatus,
  fetchRemediationSummary,
  logoutRecoveryPortal,
  remediateEmail,
  remediateMFA,
  remediatePassword,
  remediatePhone,
  reportIOC,
  reverifyCrucible,
  sendCrucibleCode,
  verifyCrucibleFactor,
} from "./api";
import {
  fixtureCompleteResponse,
  fixtureConfirmResponse,
  fixtureDescriptorResponse,
  fixtureIOCResponse,
  fixtureLogoutResponse,
  fixturePortalStatusPending,
  fixtureRemediationSummary,
  fixtureReverifyResponse,
  fixtureSendCodeResponse,
  fixtureUpdatedStatus,
  fixtureVerifyResponsePassed,
} from "./test/fixtures";

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("recovery api client", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("calls all 14 endpoints with same-origin credentials and exact JSON keys", async () => {
    const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
    const responses: Response[] = [
      mockJsonResponse(fixtureDescriptorResponse),
      mockJsonResponse(fixtureConfirmResponse),
      mockJsonResponse(fixturePortalStatusPending),
      mockJsonResponse(fixtureReverifyResponse),
      mockJsonResponse(fixtureSendCodeResponse),
      mockJsonResponse(fixtureVerifyResponsePassed),
      mockJsonResponse(fixtureRemediationSummary),
      mockJsonResponse(fixtureUpdatedStatus),
      mockJsonResponse(fixtureUpdatedStatus),
      mockJsonResponse(fixtureUpdatedStatus),
      mockJsonResponse(fixtureUpdatedStatus),
      mockJsonResponse(fixtureIOCResponse, 201),
      mockJsonResponse(fixtureCompleteResponse),
      mockJsonResponse(fixtureLogoutResponse),
    ];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      calls.push({ url: String(input), init });
      const next = responses.shift();
      return Promise.resolve(next ?? mockJsonResponse({}, 500));
    });

    const controller = new AbortController();
    const signal = controller.signal;

    expect(
      await fetchContainmentDescriptor(
        { email: "alice@example.org" },
        { signal },
      ),
    ).toEqual(fixtureDescriptorResponse);

    expect(
      await confirmContainment({
        email: "alice@example.org",
        old_password: "old-password",
        mfa_method: "totp",
        mfa_code: "123456",
        sso_provider: "oidc",
        sso_state: "state-1",
        sso_id_token: "id-tok",
        sso_nonce: "nonce-1",
        sso_code_verifier: "verifier-1",
        reason: "unauthorized_change",
      }),
    ).toEqual(fixtureConfirmResponse);

    expect(await fetchPortalStatus({ signal })).toEqual(
      fixturePortalStatusPending,
    );

    expect(
      await reverifyCrucible({
        old_password: "old-password",
        mfa_method: "totp",
        mfa_code: "654321",
      }),
    ).toEqual(fixtureReverifyResponse);

    expect(await sendCrucibleCode({ channel: "primary_email" })).toEqual(
      fixtureSendCodeResponse,
    );

    expect(
      await verifyCrucibleFactor({
        channel: "backup_email",
        code: "112233",
        old_password: "old-password",
      }),
    ).toEqual(fixtureVerifyResponsePassed);

    expect(await fetchRemediationSummary()).toEqual(fixtureRemediationSummary);

    expect(
      await remediateEmail({ restore_primary: true, restore_backup: false }),
    ).toEqual(fixtureUpdatedStatus);

    expect(await remediatePhone({ restore: true })).toEqual(
      fixtureUpdatedStatus,
    );

    expect(
      await remediatePassword({
        new_password: "NewStrongPassword!234",
        wrapped_private_key: "d3JhcA==",
        key_derivation_salt: "c2FsdA==",
        key_derivation_alg: "argon2id",
        public_key: "cHVi",
        reset_e2ee: false,
      }),
    ).toEqual(fixtureUpdatedStatus);

    expect(
      await remediateMFA({
        action: "remove",
        method: "totp",
        factor_id: "fac-1",
        code: "999999",
      }),
    ).toEqual(fixtureUpdatedStatus);

    expect(
      await reportIOC({
        kind: "email_change",
        value: "attacker@example.net",
        metadata: {
          ip_prefix: "198.51.100.0/24",
          factor_type: "totp",
          timestamp: "2027-01-01T12:00:00Z",
          session_id: "sess-1",
        },
        observed_at: "2027-01-01T12:00:00Z",
      }),
    ).toEqual(fixtureIOCResponse);

    expect(
      await completeRecovery({
        affirm_reviewed_items: true,
        affirm_sessions_reviewed: true,
      }),
    ).toEqual(fixtureCompleteResponse);

    expect(await logoutRecoveryPortal()).toEqual(fixtureLogoutResponse);

    expect(calls).toHaveLength(14);
    const expectedPaths = [
      "/containment/descriptor",
      "/containment/confirm",
      "/status",
      "/crucible/reverify",
      "/crucible/send-code",
      "/crucible/verify",
      "/remediation/summary",
      "/remediation/email",
      "/remediation/phone",
      "/remediation/password",
      "/remediation/mfa",
      "/remediation/ioc",
      "/complete",
      "/logout",
    ];
    for (const [idx, call] of calls.entries()) {
      expect(call.url).toBe(`${RECOVERY_PORTAL_API_BASE}${expectedPaths[idx]}`);
      expect(call.init?.credentials).toBe("same-origin");
      const headers = new Headers(call.init?.headers);
      expect(headers.get("Content-Type")).toBe("application/json");
    }

    // Explicitly verify confirmContainment omits username (DisallowUnknownFields).
    const confirmBody = JSON.parse(String(calls[1]?.init?.body)) as Record<
      string,
      unknown
    >;
    expect("username" in confirmBody).toBe(false);
    expect(Object.keys(confirmBody).sort()).toEqual([
      "email",
      "mfa_code",
      "mfa_method",
      "old_password",
      "reason",
      "sso_code_verifier",
      "sso_id_token",
      "sso_nonce",
      "sso_provider",
      "sso_state",
    ]);
    expect(calls[0]?.init?.signal).toBe(signal);
    expect(calls[2]?.init?.method).toBe("GET");
    expect(calls[2]?.init?.body).toBeUndefined();
    expect(calls[13]?.init?.method).toBe("POST");
    expect(calls[13]?.init?.body).toBeUndefined();
  });

  it("classifies HTTP errors with safe code without leaking raw server error string", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      mockJsonResponse(
        {
          error_code: "recovery_containment_failed",
          error: "SENSITIVE_INTERNAL_DETAIL_DO_NOT_LEAK",
        },
        401,
      ),
    );

    let caught: unknown;
    try {
      await confirmContainment({
        email: "alice@example.org",
        old_password: "wrong",
        mfa_method: "totp",
        mfa_code: "000000",
      });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(RecoveryApiError);
    const apiErr = caught as RecoveryApiError;
    expect(apiErr.status).toBe(401);
    expect(apiErr.code).toBe("recovery_containment_failed");
    expect(apiErr.message).toBe("Recovery portal request failed");
    expect(apiErr.message).not.toContain("SENSITIVE_INTERNAL_DETAIL");
  });

  it("returns null error code when error response is non-JSON or unsafe code", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("Internal Server Error", { status: 500 }),
    );
    await expect(fetchPortalStatus()).rejects.toMatchObject({
      name: "RecoveryApiError",
      status: 500,
      code: null,
    });
  });

  it("maps network failures to status 0 and code network_error", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(
      new TypeError("offline"),
    );
    await expect(fetchPortalStatus()).rejects.toMatchObject({
      name: "RecoveryApiError",
      status: 0,
      code: "network_error",
    });
  });

  it("maps malformed JSON and contract mismatches to invalid_response", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("not-json", { status: 200 }))
      .mockResolvedValueOnce(
        mockJsonResponse({ descriptor: "ok", unexpected: true }, 200),
      );

    await expect(fetchPortalStatus()).rejects.toMatchObject({
      name: "RecoveryApiError",
      status: 200,
      code: "invalid_response",
    });
    await expect(
      fetchContainmentDescriptor({ email: "alice@example.org" }),
    ).rejects.toMatchObject({
      name: "RecoveryApiError",
      status: 200,
      code: "invalid_response",
    });
  });
});
