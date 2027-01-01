import "@testing-library/jest-dom/vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RecoveryApiError } from "../api";
import * as api from "../api";
import {
  fixtureReverifyResponse,
  fixtureSendCodeResponse,
  fixtureVerifyResponsePassed,
} from "../test/fixtures";
import { CrucibleStep } from "./CrucibleStep";

describe("CrucibleStep", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("shows primary-only note when only primary_email is required", () => {
    render(
      <CrucibleStep
        requiredChannels={["primary_email"]}
        verifiedChannels={[]}
        onChannelVerified={vi.fn()}
        onPassed={vi.fn()}
      />,
    );

    expect(screen.getByText(/Primary email only/i)).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: /Verify Your Identity/i }),
    ).toHaveFocus();
  });

  it("handles send code cooldown, verification, and server-driven crucible_passed", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    vi.spyOn(api, "sendCrucibleCode").mockResolvedValueOnce(
      fixtureSendCodeResponse,
    );
    vi.spyOn(api, "verifyCrucibleFactor").mockResolvedValueOnce(
      fixtureVerifyResponsePassed,
    );
    const onChannelVerified = vi.fn();
    const onPassed = vi.fn();

    render(
      <CrucibleStep
        requiredChannels={["primary_email"]}
        verifiedChannels={[]}
        onChannelVerified={onChannelVerified}
        onPassed={onPassed}
      />,
    );

    await user.click(screen.getByRole("button", { name: "Send code" }));
    expect(await screen.findByText(/Resend in 60s/i)).toBeInTheDocument();

    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(screen.getByText(/Resend in 58s/i)).toBeInTheDocument();

    await user.type(
      screen.getByLabelText(/6-digit primary email code/i),
      "123456",
    );
    await user.click(
      screen.getByRole("button", { name: /Verify primary email/i }),
    );

    await waitFor(() => {
      expect(onChannelVerified).toHaveBeenCalledWith("backup_email", true);
      expect(onPassed).toHaveBeenCalledTimes(1);
    });
  });

  it("shows honest 503 notice when phone SMS delivery is unavailable", async () => {
    const user = userEvent.setup();
    vi.spyOn(api, "sendCrucibleCode").mockRejectedValueOnce(
      new RecoveryApiError(503, "service_unavailable"),
    );

    render(
      <CrucibleStep
        requiredChannels={["phone"]}
        verifiedChannels={[]}
        onChannelVerified={vi.fn()}
        onPassed={vi.fn()}
      />,
    );

    await user.click(screen.getByRole("button", { name: "Send code" }));
    expect(
      await screen.findByText(/SMS delivery temporarily unavailable/i),
    ).toBeInTheDocument();
  });

  it("opens inline device re-verification panel on 403 device_reverify_required", async () => {
    const user = userEvent.setup();
    vi.spyOn(api, "sendCrucibleCode").mockRejectedValueOnce(
      new RecoveryApiError(403, "device_reverify_required"),
    );
    const reverifySpy = vi
      .spyOn(api, "reverifyCrucible")
      .mockResolvedValueOnce(fixtureReverifyResponse);

    render(
      <CrucibleStep
        requiredChannels={["primary_email"]}
        verifiedChannels={[]}
        onChannelVerified={vi.fn()}
        onPassed={vi.fn()}
      />,
    );

    await user.click(screen.getByRole("button", { name: "Send code" }));
    expect(
      await screen.findByText(/Device re-verification required/i),
    ).toBeInTheDocument();

    const passwordInputs = screen.getAllByLabelText(/Previous password/i);
    await user.type(passwordInputs[0], "old-pass");
    const mfaInputs = screen.getAllByLabelText(/MFA code/i);
    await user.type(mfaInputs[0], "654321");
    await user.click(screen.getByRole("button", { name: "Re-verify device" }));

    await waitFor(() => {
      expect(reverifySpy).toHaveBeenCalledWith(
        {
          old_password: "old-pass",
          mfa_method: "totp",
          mfa_code: "654321",
        },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
      expect(
        screen.getByText(/Device re-verified. You may continue/i),
      ).toBeInTheDocument();
    });
  });

  it("shows generic errors for 401 and 429", async () => {
    const user = userEvent.setup();
    vi.spyOn(api, "verifyCrucibleFactor")
      .mockRejectedValueOnce(
        new RecoveryApiError(401, "crucible_verification_failed"),
      )
      .mockRejectedValueOnce(
        new RecoveryApiError(429, "challenge_rate_limited"),
      );

    render(
      <CrucibleStep
        requiredChannels={["primary_email"]}
        verifiedChannels={[]}
        onChannelVerified={vi.fn()}
        onPassed={vi.fn()}
      />,
    );

    await user.type(
      screen.getByLabelText(/Enter your previous password/i),
      "bad",
    );
    await user.click(
      screen.getByRole("button", { name: /Verify previous password/i }),
    );
    expect(
      await screen.findByText(
        "Verification failed. Check your input and try again.",
      ),
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: /Verify previous password/i }),
    );
    expect(
      await screen.findByText(/Too many verification attempts/i),
    ).toBeInTheDocument();
  });
});
