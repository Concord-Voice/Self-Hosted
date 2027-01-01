import "@testing-library/jest-dom/vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import * as api from "../api";
import {
  fixtureRemediationSummary,
  fixtureUpdatedStatus,
} from "../test/fixtures";
import { RemediationStep } from "./RemediationStep";

describe("RemediationStep", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("loads summary, displays E2EE and MFA 503 notices, and gates Continue on password remediation", async () => {
    vi.spyOn(api, "fetchRemediationSummary").mockResolvedValueOnce(
      fixtureRemediationSummary,
    );

    render(
      <RemediationStep
        passwordRemediated={false}
        onPasswordRemediated={vi.fn()}
        onContinue={vi.fn()}
      />,
    );

    expect(await screen.findByText("alice@example.org")).toBeInTheDocument();
    expect(screen.getByText("attacker@example.net")).toBeInTheDocument();
    expect(screen.getByText("Changed")).toBeInTheDocument();
    expect(screen.getByText("Added after change")).toBeInTheDocument();
    expect(
      screen.getByText(/updates your sign-in password only/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/MFA factor editing is temporarily unavailable/i),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Continue to final review" }),
    ).toBeDisabled();
  });

  it("submits password-only remediation with reset_e2ee: false", async () => {
    const user = userEvent.setup();
    const pwdSpy = vi
      .spyOn(api, "remediatePassword")
      .mockResolvedValueOnce(fixtureUpdatedStatus);
    const onPasswordRemediated = vi.fn();

    render(
      <RemediationStep
        summary={fixtureRemediationSummary}
        passwordRemediated={false}
        onPasswordRemediated={onPasswordRemediated}
        onContinue={vi.fn()}
      />,
    );

    await user.type(
      screen.getByLabelText("New password"),
      "StrongPass!2027#Safe",
    );
    expect(screen.getByText(/Strength: Strong/i)).toBeInTheDocument();

    await user.type(
      screen.getByLabelText("Confirm new password"),
      "StrongPass!2027#Safe",
    );
    await user.click(
      screen.getByRole("button", { name: "Update sign-in password" }),
    );

    await waitFor(() => {
      expect(pwdSpy).toHaveBeenCalledWith(
        { new_password: "StrongPass!2027#Safe", reset_e2ee: false },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
      expect(onPasswordRemediated).toHaveBeenCalledTimes(1);
    });
  });

  it("restores emails and phone via API calls", async () => {
    const user = userEvent.setup();
    const emailSpy = vi
      .spyOn(api, "remediateEmail")
      .mockResolvedValueOnce(fixtureUpdatedStatus);
    const phoneSpy = vi
      .spyOn(api, "remediatePhone")
      .mockResolvedValueOnce(fixtureUpdatedStatus);

    render(
      <RemediationStep
        summary={fixtureRemediationSummary}
        passwordRemediated={true}
        onPasswordRemediated={vi.fn()}
        onContinue={vi.fn()}
      />,
    );

    await user.click(
      screen.getByRole("button", { name: "Restore original emails" }),
    );
    await user.click(
      screen.getByRole("button", { name: "Restore original phone" }),
    );

    await waitFor(() => {
      expect(emailSpy).toHaveBeenCalledWith(
        { restore_primary: true, restore_backup: true },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
      expect(phoneSpy).toHaveBeenCalledWith(
        { restore: true },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
    });
    expect(
      screen.getByRole("button", { name: "Continue to final review" }),
    ).toBeEnabled();
  });

  it("shows error banner and allows retry if summary load fails", async () => {
    const user = userEvent.setup();
    vi.spyOn(api, "fetchRemediationSummary")
      .mockRejectedValueOnce(new Error("boom"))
      .mockResolvedValueOnce(fixtureRemediationSummary);

    render(
      <RemediationStep
        passwordRemediated={false}
        onPasswordRemediated={vi.fn()}
        onContinue={vi.fn()}
      />,
    );

    expect(
      await screen.findByText(/Unable to load your recovery summary/i),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("alice@example.org")).toBeInTheDocument();
  });
});
