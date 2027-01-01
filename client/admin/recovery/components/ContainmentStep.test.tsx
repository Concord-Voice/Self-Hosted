import "@testing-library/jest-dom/vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RecoveryApiError } from "../api";
import * as api from "../api";
import { fixtureConfirmResponse } from "../test/fixtures";
import { ContainmentStep } from "./ContainmentStep";

describe("ContainmentStep", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders warning mode with malware, info-stealer, and Recovery Mode details and focuses heading", async () => {
    const user = userEvent.setup();
    const onContinue = vi.fn();
    const onExit = vi.fn();

    render(
      <ContainmentStep
        mode="warning"
        onContinue={onContinue}
        onBack={vi.fn()}
        onExit={onExit}
        onConfirmed={vi.fn()}
      />,
    );

    const heading = screen.getByRole("heading", {
      name: /Security Warning & Containment/i,
    });
    expect(heading).toHaveFocus();
    expect(screen.getByText(/cellular data/i)).toBeInTheDocument();
    expect(screen.getByText(/forwarding rules/i)).toBeInTheDocument();
    expect(screen.getByText(/in_recovery/i)).toBeInTheDocument();
    expect(screen.getByText(/72-hour/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(onContinue).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole("button", { name: "Exit" }));
    expect(onExit).toHaveBeenCalledTimes(1);
  });

  it("submits auth form without username and calls onConfirmed on success", async () => {
    const user = userEvent.setup();
    const confirmSpy = vi
      .spyOn(api, "confirmContainment")
      .mockResolvedValueOnce(fixtureConfirmResponse);
    const onConfirmed = vi.fn();

    render(
      <ContainmentStep
        mode="auth"
        onContinue={vi.fn()}
        onBack={vi.fn()}
        onExit={vi.fn()}
        onConfirmed={onConfirmed}
      />,
    );

    expect(screen.queryByLabelText(/username/i)).not.toBeInTheDocument();
    expect(
      screen.getByText(/Google\/Apple SSO browser re-verification/i),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Previous password")).toHaveAttribute(
      "autocomplete",
      "off",
    );
    expect(screen.getByLabelText("MFA code")).toHaveAttribute(
      "autocomplete",
      "off",
    );

    await user.type(
      screen.getByLabelText("Previous primary email"),
      "alice@example.org",
    );
    await user.type(
      screen.getByLabelText("Previous password"),
      "old-secret-pass",
    );
    await user.type(screen.getByLabelText("MFA code"), "123456");
    await user.type(
      screen.getByLabelText("Reason (optional)"),
      "Suspicious login",
    );
    await user.click(
      screen.getByRole("button", { name: /Lock account & continue/i }),
    );

    await waitFor(() => {
      expect(onConfirmed).toHaveBeenCalledWith(fixtureConfirmResponse);
    });
    expect(confirmSpy).toHaveBeenCalledWith(
      {
        email: "alice@example.org",
        old_password: "old-secret-pass",
        mfa_method: "totp",
        mfa_code: "123456",
        reason: "Suspicious login",
      },
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
  });

  it("shows one uniform generic error on 401 and factual message on 409 no channel", async () => {
    const user = userEvent.setup();
    vi.spyOn(api, "confirmContainment")
      .mockRejectedValueOnce(
        new RecoveryApiError(401, "recovery_containment_failed"),
      )
      .mockRejectedValueOnce(
        new RecoveryApiError(409, "recovery_unavailable_no_channel"),
      );

    render(
      <ContainmentStep
        mode="auth"
        onContinue={vi.fn()}
        onBack={vi.fn()}
        onExit={vi.fn()}
        onConfirmed={vi.fn()}
      />,
    );

    await user.type(
      screen.getByLabelText("Previous primary email"),
      "alice@example.org",
    );
    await user.type(
      screen.getByLabelText("Previous password"),
      "wrong-password",
    );
    await user.type(screen.getByLabelText("MFA code"), "000000");
    await user.click(
      screen.getByRole("button", { name: /Lock account & continue/i }),
    );

    expect(
      await screen.findByText(
        "We could not verify those recovery details. Check your information and try again.",
      ),
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: /Lock account & continue/i }),
    );

    expect(
      await screen.findByText(/no verified recovery channel exists/i),
    ).toBeInTheDocument();
  });
});
