import "@testing-library/jest-dom/vitest";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { StepIndicator } from "./StepIndicator";

describe("StepIndicator", () => {
  it("renders accessible progress navigation with all 4 steps and marks current step", () => {
    render(<StepIndicator currentStep={2} />);

    const nav = screen.getByRole("navigation", { name: "Recovery progress" });
    expect(nav).toBeInTheDocument();

    expect(screen.getByText("Warning & Containment")).toBeInTheDocument();
    expect(screen.getByText("Verify Identity")).toBeInTheDocument();
    expect(screen.getByText("Review & Remediate")).toBeInTheDocument();
    expect(screen.getByText("Confirm & Finish")).toBeInTheDocument();

    const items = screen.getAllByRole("listitem");
    expect(items).toHaveLength(4);
    expect(items[0]).not.toHaveAttribute("aria-current");
    expect(items[1]).toHaveAttribute("aria-current", "step");
    expect(items[2]).not.toHaveAttribute("aria-current");
    expect(items[3]).not.toHaveAttribute("aria-current");
  });

  it("marks prior steps as completed with screen-reader text", () => {
    render(<StepIndicator currentStep={3} />);

    const completedLabels = screen.getAllByText("(completed)");
    expect(completedLabels).toHaveLength(2);
  });

  it("hides decorative icons from assistive technology", () => {
    const { container } = render(<StepIndicator currentStep={1} />);
    const icons = container.querySelectorAll("svg");
    expect(icons.length).toBeGreaterThanOrEqual(4);
    for (const icon of icons) {
      expect(icon).toHaveAttribute("aria-hidden", "true");
    }
  });
});
