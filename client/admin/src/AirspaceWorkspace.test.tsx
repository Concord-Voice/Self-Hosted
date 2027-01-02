import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AirspaceWorkspace } from "./AirspaceWorkspace";
import { ApiContractError, ApiError } from "./api";
import { airspaceApi, type AirspaceServer } from "./airspace";
import { KEY_NOT_USED } from "./webauthn";

const SERVER_A: AirspaceServer = {
  server_id: "11111111-1111-4111-8111-111111111111",
  server_name: "Alpha Squadron <script>alert(1)</script>",
  member_count: 120,
  is_listed: true,
  is_delisted: false,
  effective_nsfw: true,
  is_adults_only: true,
  primary_language: "en",
  tags: ["Gaming", "Community"],
  keywords: ["flight"],
  description: "Open community",
  listed_at: "2026-12-18T10:00:00Z",
  delisted_at: null,
  delisted_reason: null,
  updated_at: "2026-12-18T10:00:00Z",
  is_brand_allowlisted: false,
  brand_allowlist_reason: null,
  brand_allowlisted_at: null,
};

const SERVER_B: AirspaceServer = {
  server_id: "22222222-2222-4222-8222-222222222222",
  server_name: "Blocked Hangar",
  member_count: 14,
  is_listed: false,
  is_delisted: true,
  effective_nsfw: false,
  is_adults_only: false,
  primary_language: "en",
  tags: ["Education"],
  keywords: [],
  description: "",
  listed_at: null,
  delisted_at: "2026-12-18T11:00:00Z",
  delisted_reason: "TOS violation: unsolicited spam",
  updated_at: "2026-12-18T11:00:00Z",
  is_brand_allowlisted: true,
  brand_allowlist_reason: "Official Concord server",
  brand_allowlisted_at: "2026-12-18T11:05:00Z",
};

function mockWebAuthnAssertion() {
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      get: vi.fn().mockResolvedValue({
        id: "cred-1",
        rawId: new Uint8Array([1, 2, 3]).buffer,
        response: {
          authenticatorData: new Uint8Array([4, 5]).buffer,
          clientDataJSON: new Uint8Array([6, 7]).buffer,
          signature: new Uint8Array([8, 9]).buffer,
          userHandle: null,
        },
        type: "public-key",
        getClientExtensionResults: () => ({}),
      }),
    },
  });
}

function submitModalForm(buttonLabel: string) {
  const button = screen.getByRole("button", { name: buttonLabel });
  const form = button.closest("form");
  expect(form).not.toBeNull();
  if (form) fireEvent.submit(form);
}

describe("AirspaceWorkspace", () => {
  beforeEach(() => {
    HTMLDialogElement.prototype.showModal = vi.fn(function showModal(
      this: HTMLDialogElement,
    ) {
      this.open = true;
      this.setAttribute("open", "");
    });
    HTMLDialogElement.prototype.close = vi.fn(function close(
      this: HTMLDialogElement,
    ) {
      this.open = false;
      this.removeAttribute("open");
    });
    mockWebAuthnAssertion();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders listed, delisted, and allowlisted servers as plain text with zero curation controls", async () => {
    vi.spyOn(airspaceApi, "listServers").mockResolvedValue({
      servers: [SERVER_A, SERVER_B],
    });

    render(
      <AirspaceWorkspace
        timeMode="utc"
        onForbidden={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );

    expect(
      await screen.findByText("Alpha Squadron <script>alert(1)</script>"),
    ).toBeInTheDocument();
    expect(screen.getByText("18+ NSFW")).toBeInTheDocument();
    expect(screen.getByText("Adults only")).toBeInTheDocument();
    expect(screen.getByText("Brand allowlisted")).toBeInTheDocument();
    expect(
      screen.getByText(/TOS violation: unsolicited spam/),
    ).toBeInTheDocument();

    expect(screen.queryByRole("button", { name: /feature/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /promote/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /approve/i })).toBeNull();
  });

  it("renders empty state when no servers match", async () => {
    vi.spyOn(airspaceApi, "listServers").mockResolvedValue({ servers: [] });

    render(
      <AirspaceWorkspace
        timeMode="utc"
        onForbidden={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );

    expect(
      await screen.findByText(
        "No Airspace servers matched the current filter.",
      ),
    ).toBeInTheDocument();
  });

  it("searches by query and filters by status including Allowlisted", async () => {
    const user = userEvent.setup();
    const listSpy = vi
      .spyOn(airspaceApi, "listServers")
      .mockResolvedValue({ servers: [SERVER_A] });

    render(
      <AirspaceWorkspace
        timeMode="utc"
        onForbidden={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await screen.findByText(SERVER_A.server_name);

    await user.type(
      screen.getByPlaceholderText("Search server name or UUID"),
      "Alpha",
    );
    await user.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => {
      expect(listSpy).toHaveBeenLastCalledWith(
        { q: "Alpha", status: "all" },
        expect.any(AbortSignal),
      );
    });

    await user.click(screen.getByRole("button", { name: "Allowlisted" }));
    await waitFor(() => {
      expect(listSpy).toHaveBeenLastCalledWith(
        { q: "Alpha", status: "allowlisted" },
        expect.any(AbortSignal),
      );
    });
  });

  it("validates delist reason and completes step-up delisting with audit notice", async () => {
    const user = userEvent.setup();
    vi.spyOn(airspaceApi, "listServers").mockResolvedValue({
      servers: [SERVER_A],
    });
    vi.spyOn(airspaceApi, "beginStepUp").mockResolvedValue({
      handle: "stepup-handle",
      publicKey: {
        publicKey: {
          challenge: "AQID",
          allowCredentials: [],
        },
      },
    });
    const delistSpy = vi.spyOn(airspaceApi, "delistServer").mockResolvedValue({
      server_id: SERVER_A.server_id,
      is_listed: false,
      delisted_at: "2026-12-18T12:00:00Z",
      delisted_reason: "Repeated TOS abuse",
    });

    render(
      <AirspaceWorkspace
        timeMode="utc"
        onForbidden={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await screen.findByText(SERVER_A.server_name);

    await user.click(screen.getByRole("button", { name: "Delist" }));
    const textarea = screen.getByRole("textbox");
    submitModalForm("Confirm Delist");
    expect(
      await screen.findByText("Enter a reason before confirming this action."),
    ).toBeInTheDocument();

    await user.type(textarea, "bad");
    submitModalForm("Confirm Delist");

    expect(
      await screen.findByText("Reason must be at least 5 characters."),
    ).toBeInTheDocument();
    expect(delistSpy).not.toHaveBeenCalled();

    await user.clear(textarea);
    await user.type(textarea, "Repeated TOS abuse");
    submitModalForm("Confirm Delist");

    await waitFor(() => {
      expect(delistSpy).toHaveBeenCalledWith(
        SERVER_A.server_id,
        "Repeated TOS abuse",
        expect.objectContaining({ handle: "stepup-handle" }),
      );
    });
    expect(
      await screen.findByText(/recorded admin_audit_log entry/i),
    ).toBeInTheDocument();
  });

  it("grants allowlist after security-key step-up", async () => {
    const user = userEvent.setup();
    vi.spyOn(airspaceApi, "listServers").mockResolvedValue({
      servers: [SERVER_A],
    });
    vi.spyOn(airspaceApi, "beginStepUp").mockResolvedValue({
      handle: "grant-handle",
      publicKey: { publicKey: { challenge: "AQID", allowCredentials: [] } },
    });
    const grantSpy = vi.spyOn(airspaceApi, "grantAllowlist").mockResolvedValue({
      server_id: SERVER_A.server_id,
      is_brand_allowlisted: true,
      brand_allowlist_reason: "Official Concord server",
      brand_allowlisted_at: "2026-12-18T12:00:00Z",
    });

    render(
      <AirspaceWorkspace
        timeMode="utc"
        onForbidden={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await screen.findByText(SERVER_A.server_name);

    await user.click(screen.getByRole("button", { name: "Allowlist" }));
    await user.type(screen.getByRole("textbox"), "Official Concord server");
    submitModalForm("Confirm Allowlist");

    await waitFor(() => {
      expect(grantSpy).toHaveBeenCalledWith(
        SERVER_A.server_id,
        "Official Concord server",
        expect.objectContaining({ handle: "grant-handle" }),
      );
    });
    expect(
      await screen.findByText(/Allowlisted Alpha Squadron/i),
    ).toBeInTheDocument();
  });

  it("revokes allowlist and summarizes hard-revoke cleanup", async () => {
    const user = userEvent.setup();
    vi.spyOn(airspaceApi, "listServers").mockResolvedValue({
      servers: [SERVER_B],
    });
    vi.spyOn(airspaceApi, "beginStepUp").mockResolvedValue({
      handle: "revoke-handle",
      publicKey: { publicKey: { challenge: "AQID", allowCredentials: [] } },
    });
    const revokeSpy = vi
      .spyOn(airspaceApi, "revokeAllowlist")
      .mockResolvedValue({
        server_id: SERVER_B.server_id,
        revoked: true,
        unlisted: true,
        vanity_cleared: true,
        tag_cleared: true,
      });

    render(
      <AirspaceWorkspace
        timeMode="utc"
        onForbidden={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await screen.findByText(SERVER_B.server_name);

    await user.click(screen.getByRole("button", { name: "Revoke allowlist" }));
    expect(screen.getByText(/Current allowlist reason:/i)).toBeInTheDocument();
    submitModalForm("Confirm Revoke");

    await waitFor(() => {
      expect(revokeSpy).toHaveBeenCalledWith(
        SERVER_B.server_id,
        "",
        expect.objectContaining({ handle: "revoke-handle" }),
      );
    });
    expect(
      await screen.findByText(
        /unlisted from Airspace, vanity slug cleared, server tag cleared/i,
      ),
    ).toBeInTheDocument();
  });

  it("reinstates a delisted server after security-key step-up", async () => {
    const user = userEvent.setup();
    vi.spyOn(airspaceApi, "listServers").mockResolvedValue({
      servers: [SERVER_B],
    });
    vi.spyOn(airspaceApi, "beginStepUp").mockResolvedValue({
      handle: "reinstate-handle",
      publicKey: {
        publicKey: {
          challenge: "AQID",
          allowCredentials: [],
        },
      },
    });
    const reinstateSpy = vi
      .spyOn(airspaceApi, "reinstateServer")
      .mockResolvedValue({
        server_id: SERVER_B.server_id,
        reinstated: true,
      });

    render(
      <AirspaceWorkspace
        timeMode="utc"
        onForbidden={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await screen.findByText(SERVER_B.server_name);

    await user.click(screen.getByRole("button", { name: "Reinstate" }));
    expect(screen.getAllByText(/TOS violation: unsolicited spam/)).toHaveLength(
      2,
    );
    submitModalForm("Confirm Reinstate");

    await waitFor(() => {
      expect(reinstateSpy).toHaveBeenCalledWith(
        SERVER_B.server_id,
        "",
        expect.objectContaining({ handle: "reinstate-handle" }),
      );
    });
    expect(
      await screen.findByText(/Reinstated Blocked Hangar/i),
    ).toBeInTheDocument();
  });

  it("handles WebAuthn cancellation, step-up refusal, and modal cancel", async () => {
    const user = userEvent.setup();
    vi.spyOn(airspaceApi, "listServers").mockResolvedValue({
      servers: [SERVER_A],
    });
    vi.spyOn(airspaceApi, "beginStepUp")
      .mockResolvedValueOnce({
        handle: "h1",
        publicKey: { publicKey: { challenge: "AQID", allowCredentials: [] } },
      })
      .mockRejectedValueOnce(new ApiError(403, null, "stepup_failed"));

    Object.defineProperty(navigator, "credentials", {
      configurable: true,
      value: {
        get: vi
          .fn()
          .mockRejectedValueOnce(
            new DOMException("cancelled", "NotAllowedError"),
          ),
      },
    });

    render(
      <AirspaceWorkspace
        timeMode="utc"
        onForbidden={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    await screen.findByText(SERVER_A.server_name);

    await user.click(screen.getByRole("button", { name: "Delist" }));
    await user.type(screen.getByRole("textbox"), "Valid abuse reason");
    submitModalForm("Confirm Delist");

    expect(await screen.findByText(KEY_NOT_USED)).toBeInTheDocument();

    submitModalForm("Confirm Delist");
    expect(
      await screen.findByText("Security key verification failed. Try again."),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("button", { name: "Confirm Delist" })).toBeNull();
  });

  it("delegates 401/403 session errors and displays 429, 503, and contract errors", async () => {
    const user = userEvent.setup();
    const onUnauthorized = vi.fn();
    const onForbidden = vi.fn();
    vi.spyOn(airspaceApi, "listServers")
      .mockRejectedValueOnce(new ApiError(401, null))
      .mockRejectedValueOnce(new ApiError(403, null))
      .mockRejectedValueOnce(new ApiError(429, 30))
      .mockRejectedValueOnce(new ApiContractError())
      .mockRejectedValueOnce(new ApiError(503, null, "stepup_unavailable"));

    render(
      <AirspaceWorkspace
        timeMode="utc"
        onForbidden={onForbidden}
        onUnauthorized={onUnauthorized}
      />,
    );
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalled());

    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(onForbidden).toHaveBeenCalled());

    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(
      await screen.findByText(
        "Too many moderation requests. Wait a moment and try again.",
      ),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(
      await screen.findByText(
        "The server's response was not recognized. This console may be out of date.",
      ),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(
      await screen.findByText(
        "Airspace directory moderation is temporarily unavailable.",
      ),
    ).toBeInTheDocument();
  });
});
