import "@testing-library/jest-dom/vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import * as api from "../api";
import { fixtureIOCResponse, fixtureSessionAnomaly } from "../test/fixtures";
import { AnomalyList, IocToggle } from "./AnomalyList";

describe("AnomalyList and IocToggle", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders empty state when no anomalies exist", () => {
    render(<AnomalyList anomalies={[]} />);
    expect(
      screen.getByText(/No suspicious or unusual sessions/i),
    ).toBeInTheDocument();
  });

  it("renders anomaly badges, details, and submits session IOC report", async () => {
    const user = userEvent.setup();
    const reportSpy = vi
      .spyOn(api, "reportIOC")
      .mockResolvedValueOnce({ ...fixtureIOCResponse, kind: "session" });
    const onReported = vi.fn();

    render(
      <AnomalyList
        anomalies={[fixtureSessionAnomaly]}
        onIocReported={onReported}
      />,
    );

    expect(screen.getByText("Firefox on Linux")).toBeInTheDocument();
    expect(screen.getByText("Used new credentials")).toBeInTheDocument();
    expect(screen.getByText("Suspicious")).toBeInTheDocument();
    expect(screen.getByText("198.51.100.0/24")).toBeInTheDocument();

    await user.click(screen.getByLabelText("This wasn't me"));

    await waitFor(() => {
      expect(reportSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          kind: "session",
          value: "sess-001",
        }),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
      expect(
        screen.getByText(fixtureIOCResponse.evidence_ref),
      ).toBeInTheDocument();
      expect(onReported).toHaveBeenCalledTimes(1);
    });
  });

  it("opens and closes tooltip via click and Escape", async () => {
    const user = userEvent.setup();
    render(
      <IocToggle
        idPrefix="test"
        kind="email_change"
        value="attacker@example.net"
      />,
    );

    const trigger = screen.getByRole("button", {
      name: /What does This wasn't me mean\?/i,
    });
    expect(trigger).toHaveAttribute("aria-expanded", "false");

    await user.click(trigger);
    expect(trigger).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("tooltip")).toBeInTheDocument();

    await user.keyboard("{Escape}");
    expect(trigger).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  });
});
