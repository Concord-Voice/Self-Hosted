import "@testing-library/jest-dom/vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import * as api from "../api";
import {
  SAMPLE_COOLDOWN_UNTIL,
  fixtureCompleteResponse,
} from "../test/fixtures";
import { CompleteStep } from "./CompleteStep";

describe("CompleteStep", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders affirm mode with safe external links and requires both verbatim affirmations", async () => {
    const user = userEvent.setup();
    const completeSpy = vi
      .spyOn(api, "completeRecovery")
      .mockResolvedValueOnce(fixtureCompleteResponse);
    const onCompleted = vi.fn();

    render(
      <CompleteStep
        mode="affirm"
        actionsSummary={["Sign-in password updated."]}
        onCompleted={onCompleted}
      />,
    );

    expect(
      screen.getByRole("heading", {
        name: /Confirm Recovery & Security Checklist/i,
      }),
    ).toHaveFocus();
    expect(screen.getByText("Sign-in password updated.")).toBeInTheDocument();

    const links = screen.getAllByRole("link");
    expect(links.length).toBe(7);
    for (const link of links) {
      expect(link).toHaveAttribute("target", "_blank");
      expect(link).toHaveAttribute("rel", "noopener noreferrer");
    }

    const submit = screen.getByRole("button", {
      name: /Complete recovery & exit Recovery Mode/i,
    });
    expect(submit).toBeDisabled();

    await user.click(
      screen.getByLabelText(
        "I affirm that this is my account and I have taken the appropriate steps to recover it via this portal.",
      ),
    );
    expect(submit).toBeDisabled();

    await user.click(
      screen.getByLabelText(
        "Yes, I have taken the appropriate steps to regain control over my account and affirm that recovery mode can be removed at this time.",
      ),
    );
    expect(submit).toBeEnabled();

    await user.click(submit);

    await waitFor(() => {
      expect(completeSpy).toHaveBeenCalledWith(
        {
          affirm_reviewed_items: true,
          affirm_sessions_reviewed: true,
        },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
      expect(onCompleted).toHaveBeenCalledWith(fixtureCompleteResponse);
    });
  });

  it("renders complete mode with 72-hour post_recovery lock warning", () => {
    render(
      <CompleteStep
        mode="complete"
        postRecoveryUntil={SAMPLE_COOLDOWN_UNTIL}
        onCompleted={vi.fn()}
      />,
    );

    expect(
      screen.getByRole("heading", { name: /Recovery Complete/i }),
    ).toHaveFocus();
    expect(screen.getByText(/72-hour Post-Recovery lock/i)).toBeInTheDocument();
    expect(
      screen.getByText(/Close this browser tab and sign in fresh/i),
    ).toBeInTheDocument();
  });
});
