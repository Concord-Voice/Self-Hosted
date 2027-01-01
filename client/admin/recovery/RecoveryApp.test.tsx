import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";

import { RECOVERY_PORTAL_API_BASE } from "./api";
import { RecoveryApp } from "./RecoveryApp";
import {
  SAMPLE_COOLDOWN_UNTIL,
  SAMPLE_EXPIRES_AT,
  fixtureCompleteResponse,
  fixtureConfirmResponse,
  fixtureIOCResponse,
  fixtureLogoutResponse,
  fixturePortalStatusPending,
  fixturePortalStatusVerified,
  fixtureRemediationSummary,
  fixtureSendCodeResponse,
  fixtureUpdatedStatus,
} from "./test/fixtures";

const server = setupServer();

beforeAll(() => {
  server.listen({ onUnhandledFrame: "error" });
});

afterEach(() => {
  server.resetHandlers();
});

afterAll(() => {
  server.close();
});

function portalUrl(path: string): string {
  return `${RECOVERY_PORTAL_API_BASE}${path}`;
}

describe("RecoveryApp", () => {
  it("completes the full happy path from boot 401 through Step 7", async () => {
    const user = userEvent.setup();
    const verifyChannels = new Set<string>();

    server.use(
      http.get(portalUrl("/status"), () =>
        HttpResponse.json(
          { error_code: "portal_session_invalid", error: "invalid" },
          { status: 401 },
        ),
      ),
      http.post(portalUrl("/containment/confirm"), () =>
        HttpResponse.json(fixtureConfirmResponse),
      ),
      http.post(portalUrl("/crucible/send-code"), async ({ request }) => {
        const body = (await request.clone().json()) as { channel: string };
        return HttpResponse.json({
          ...fixtureSendCodeResponse,
          channel: body.channel,
        });
      }),
      http.post(portalUrl("/crucible/verify"), async ({ request }) => {
        const body = (await request.clone().json()) as { channel: string };
        verifyChannels.add(body.channel);
        const cruciblePassed = verifyChannels.size >= 4;
        return HttpResponse.json({
          verified: true,
          channel: body.channel,
          crucible_passed: cruciblePassed,
        });
      }),
      http.get(portalUrl("/remediation/summary"), () =>
        HttpResponse.json(fixtureRemediationSummary),
      ),
      http.post(portalUrl("/remediation/email"), () =>
        HttpResponse.json(fixtureUpdatedStatus),
      ),
      http.post(portalUrl("/remediation/phone"), () =>
        HttpResponse.json(fixtureUpdatedStatus),
      ),
      http.post(portalUrl("/remediation/password"), () =>
        HttpResponse.json(fixtureUpdatedStatus),
      ),
      http.post(portalUrl("/remediation/ioc"), () =>
        HttpResponse.json(fixtureIOCResponse, { status: 201 }),
      ),
      http.post(portalUrl("/complete"), () =>
        HttpResponse.json(fixtureCompleteResponse),
      ),
    );

    render(<RecoveryApp />);

    // Step 1a: warning
    const warningHeading = await screen.findByRole("heading", {
      name: /security warning & containment/i,
    });
    expect(screen.getByRole("main")).toBeInTheDocument();
    const progressNav = screen.getByRole("navigation", {
      name: /recovery progress/i,
    });
    expect(progressNav).toBeInTheDocument();
    expect(
      progressNav.querySelector('[aria-current="step"]'),
    ).toHaveTextContent(/warning & containment/i);
    await waitFor(() => {
      expect(document.activeElement).toBe(warningHeading);
    });

    await user.click(screen.getByRole("button", { name: /^continue$/i }));

    // Step 1b: containment confirm
    const authHeading = await screen.findByRole("heading", {
      name: /lock account & verify previous credentials/i,
    });
    await waitFor(() => {
      expect(document.activeElement).toBe(authHeading);
    });
    await user.type(
      screen.getByLabelText(/previous primary email/i),
      "alice@example.org",
    );
    await user.type(
      screen.getByLabelText(/previous password/i),
      "OldPassword!123",
    );
    await user.type(screen.getByLabelText(/mfa code/i), "123456");
    await user.click(
      screen.getByRole("button", { name: /lock account & continue/i }),
    );

    // Step 4a: crucible channels + old password + MFA
    const crucibleHeading = await screen.findByRole("heading", {
      name: /verify your identity/i,
    });
    await waitFor(() => {
      expect(document.activeElement).toBe(crucibleHeading);
    });
    expect(
      progressNav.querySelector('[aria-current="step"]'),
    ).toHaveTextContent(/verify identity/i);

    const sendButtons = screen.getAllByRole("button", { name: /send code/i });
    await user.click(sendButtons[0]);
    await user.type(
      screen.getByLabelText(/6-digit primary email code/i),
      "111111",
    );
    await user.click(
      screen.getByRole("button", { name: /verify primary email/i }),
    );

    await user.type(
      screen.getByLabelText(/6-digit backup email code/i),
      "222222",
    );
    await user.click(
      screen.getByRole("button", { name: /verify backup email/i }),
    );

    await user.type(
      screen.getByLabelText(/enter your previous password/i),
      "OldPassword!123",
    );
    await user.click(
      screen.getByRole("button", { name: /verify previous password/i }),
    );

    await user.type(screen.getByLabelText(/pre-change mfa code/i), "654321");
    await user.click(
      screen.getByRole("button", { name: /verify pre-change mfa/i }),
    );

    // Step 4b: remediation
    const remediationHeading = await screen.findByRole("heading", {
      name: /review & remediate account changes/i,
    });
    await waitFor(() => {
      expect(document.activeElement).toBe(remediationHeading);
    });
    expect(
      progressNav.querySelector('[aria-current="step"]'),
    ).toHaveTextContent(/review & remediate/i);

    const restoreEmailsButton = await screen.findByRole("button", {
      name: /restore original emails/i,
    });
    await user.click(restoreEmailsButton);
    await screen.findByText(/original email settings restored/i);

    await user.click(
      screen.getByRole("button", { name: /restore original phone/i }),
    );
    await screen.findByText(/original phone number restored/i);

    // Flag suspicious email IOC
    const iocCheckboxes = screen.getAllByRole("checkbox", {
      name: /this wasn't me/i,
    });
    await user.click(iocCheckboxes[0]);
    await screen.findByText(/reported\. evidence reference:/i);

    // Update password
    await user.type(
      screen.getByLabelText(/^new password$/i),
      "NewStrongPass!2027",
    );
    await user.type(
      screen.getByLabelText(/confirm new password/i),
      "NewStrongPass!2027",
    );
    await user.click(
      screen.getByRole("button", { name: /update sign-in password/i }),
    );
    await screen.findByText(/sign-in password updated/i);

    await user.click(
      screen.getByRole("button", { name: /continue to final review/i }),
    );

    // Step 6: affirm both checkboxes
    const affirmHeading = await screen.findByRole("heading", {
      name: /confirm recovery & security checklist/i,
    });
    await waitFor(() => {
      expect(document.activeElement).toBe(affirmHeading);
    });
    expect(screen.getByText(/flagged 1 suspicious item/i)).toBeInTheDocument();

    const checkboxes = screen.getAllByRole("checkbox");
    expect(checkboxes).toHaveLength(2);
    await user.click(checkboxes[0]);
    await user.click(checkboxes[1]);

    await user.click(
      screen.getByRole("button", {
        name: /complete recovery & exit recovery mode/i,
      }),
    );

    // Step 7: complete with post_recovery_until notice
    const completeHeading = await screen.findByRole("heading", {
      name: /recovery complete/i,
    });
    await waitFor(() => {
      expect(document.activeElement).toBe(completeHeading);
    });
    expect(screen.getByText(/72-hour post-recovery lock/i)).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /exit recovery/i }),
    ).not.toBeInTheDocument();
  });

  it("hydrates directly into crucible step on boot 200 when unverified", async () => {
    server.use(
      http.get(portalUrl("/status"), () =>
        HttpResponse.json(fixturePortalStatusPending),
      ),
    );

    render(<RecoveryApp />);

    expect(
      await screen.findByRole("heading", { name: /verify your identity/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /exit recovery/i }),
    ).toBeInTheDocument();
  });

  it("hydrates directly into remediation step on boot 200 when crucible verified", async () => {
    server.use(
      http.get(portalUrl("/status"), () =>
        HttpResponse.json(fixturePortalStatusVerified),
      ),
      http.get(portalUrl("/remediation/summary"), () =>
        HttpResponse.json(fixtureRemediationSummary),
      ),
    );

    render(<RecoveryApp />);

    expect(
      await screen.findByRole("heading", {
        name: /review & remediate account changes/i,
      }),
    ).toBeInTheDocument();
    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: /continue to final review/i }),
      ).toBeEnabled();
    });
  });

  it("hydrates directly into complete step on boot 200 when post_recovery", async () => {
    server.use(
      http.get(portalUrl("/status"), () =>
        HttpResponse.json({
          state: "post_recovery",
          crucible_stage: "completed",
          required_channels: ["primary_email"],
          verified_channels: ["primary_email", "old_password", "totp"],
          crucible_verified: true,
          password_remediated: true,
          portal_session_expires_at: SAMPLE_EXPIRES_AT,
          post_recovery_until: SAMPLE_COOLDOWN_UNTIL,
        }),
      ),
    );

    render(<RecoveryApp />);

    expect(
      await screen.findByRole("heading", { name: /recovery complete/i }),
    ).toBeInTheDocument();
    expect(screen.getByText(/72-hour post-recovery lock/i)).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /exit recovery/i }),
    ).not.toBeInTheDocument();
  });

  it("shows retryable error banner on boot 5xx error and recovers on retry", async () => {
    const user = userEvent.setup();
    let attempt = 0;

    server.use(
      http.get(portalUrl("/status"), () => {
        attempt += 1;
        if (attempt === 1) {
          return HttpResponse.json(
            { error_code: "internal_error", error: "boom" },
            { status: 500 },
          );
        }
        return HttpResponse.json(
          { error_code: "portal_session_invalid", error: "invalid" },
          { status: 401 },
        );
      }),
    );

    render(<RecoveryApp />);

    const errorHeading = await screen.findByRole("heading", {
      name: /unable to check recovery status/i,
    });
    await waitFor(() => {
      expect(document.activeElement).toBe(errorHeading);
    });
    expect(screen.getByRole("alert")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /try again/i }));

    expect(
      await screen.findByRole("heading", {
        name: /security warning & containment/i,
      }),
    ).toBeInTheDocument();
  });

  it("allows starting over from boot error banner", async () => {
    const user = userEvent.setup();

    server.use(
      http.get(portalUrl("/status"), () =>
        HttpResponse.json(
          { error_code: "internal_error", error: "boom" },
          { status: 500 },
        ),
      ),
    );

    render(<RecoveryApp />);

    await screen.findByRole("heading", {
      name: /unable to check recovery status/i,
    });
    await user.click(screen.getByRole("button", { name: /start over/i }));

    expect(
      await screen.findByRole("heading", {
        name: /security warning & containment/i,
      }),
    ).toBeInTheDocument();
  });

  it("exits from Step 1a without calling logout when no session exists", async () => {
    const user = userEvent.setup();
    let logoutCalled = false;

    server.use(
      http.get(portalUrl("/status"), () =>
        HttpResponse.json(
          { error_code: "portal_session_invalid", error: "invalid" },
          { status: 401 },
        ),
      ),
      http.post(portalUrl("/logout"), () => {
        logoutCalled = true;
        return HttpResponse.json(fixtureLogoutResponse);
      }),
    );

    render(<RecoveryApp />);

    await screen.findByRole("heading", {
      name: /security warning & containment/i,
    });
    await user.click(screen.getByRole("button", { name: /^exit$/i }));

    const exitedHeading = await screen.findByRole("heading", {
      name: /exited recovery portal/i,
    });
    await waitFor(() => {
      expect(document.activeElement).toBe(exitedHeading);
    });
    expect(logoutCalled).toBe(false);
    expect(
      screen.queryByRole("navigation", { name: /recovery progress/i }),
    ).not.toBeInTheDocument();
  });

  it("exits from Step 4a, calls POST /logout, and wipes sensitive state", async () => {
    const user = userEvent.setup();
    let logoutCalled = false;

    server.use(
      http.get(portalUrl("/status"), () =>
        HttpResponse.json(fixturePortalStatusPending),
      ),
      http.post(portalUrl("/logout"), () => {
        logoutCalled = true;
        return HttpResponse.json(fixtureLogoutResponse);
      }),
    );

    render(<RecoveryApp />);

    await screen.findByRole("heading", { name: /verify your identity/i });
    await user.click(screen.getByRole("button", { name: /exit recovery/i }));

    const exitedHeading = await screen.findByRole("heading", {
      name: /exited recovery portal/i,
    });
    await waitFor(() => {
      expect(document.activeElement).toBe(exitedHeading);
    });
    await waitFor(() => {
      expect(logoutCalled).toBe(true);
    });
    expect(
      screen.queryByRole("button", { name: /exit recovery/i }),
    ).not.toBeInTheDocument();
  });

  it("clears sensitive state safely on window pagehide event", async () => {
    server.use(
      http.get(portalUrl("/status"), () =>
        HttpResponse.json(fixturePortalStatusPending),
      ),
    );

    render(<RecoveryApp />);

    await screen.findByRole("heading", { name: /verify your identity/i });
    expect(
      screen.getByRole("button", { name: /exit recovery/i }),
    ).toBeInTheDocument();

    expect(() => {
      window.dispatchEvent(new Event("pagehide"));
    }).not.toThrow();

    await waitFor(() => {
      expect(
        screen.queryByRole("button", { name: /exit recovery/i }),
      ).not.toBeInTheDocument();
    });
  });
});
