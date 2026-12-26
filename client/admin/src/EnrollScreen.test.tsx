import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { EnrollScreen } from "./EnrollScreen";
import { server } from "./test/server";

const base = "http://localhost";

describe("EnrollScreen", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    window.sessionStorage.clear();
    history.replaceState(null, "", "/admin/enroll");
  });

  it("collects memory-only credentials on clean /admin/enroll and completes enrollment", async () => {
    vi.spyOn(navigator.credentials, "create").mockResolvedValue(
      attestationCredential(),
    );
    server.use(
      http.post(`${base}/admin/api/v1/enroll/begin`, async ({ request }) => {
        expect(await request.json()).toEqual({
          username: "operator",
          password: "correct horse", // pragma: allowlist secret
          token: "enroll-secret",
        });
        return HttpResponse.json({
          handle: "enroll-handle",
          publicKey: { publicKey: creationOptions() },
        });
      }),
      http.post(`${base}/admin/api/v1/enroll/finish`, async ({ request }) => {
        expect(await request.json()).toMatchObject({
          handle: "enroll-handle",
          credential_name: "YubiKey primary",
          attestation: { id: "credential" },
        });
        return HttpResponse.json({ status: "enrolled" });
      }),
    );
    const onContinue = vi.fn();

    render(<EnrollScreen onContinue={onContinue} />);

    expect(location.pathname).toBe("/admin/enroll");
    expect(location.search).toBe("");

    const usernameInput = screen.getByLabelText("Username");
    const tokenInput = screen.getByLabelText("Enrollment token");
    const passwordInput = screen.getByLabelText("Password");
    const credentialInput = screen.getByLabelText("Credential name");
    const submitButton = screen.getByRole("button", {
      name: "Enroll security key",
    });

    expect(usernameInput).toHaveAttribute("autocomplete", "off");
    expect(tokenInput).toHaveAttribute("type", "password");
    expect(tokenInput).toHaveAttribute("autocomplete", "off");
    expect(passwordInput).toHaveAttribute("type", "password");
    expect(submitButton).toBeDisabled();

    await userEvent.type(usernameInput, "operator");
    expect(submitButton).toBeDisabled();
    await userEvent.type(tokenInput, "  enroll-secret  ");
    expect(submitButton).toBeDisabled();
    await userEvent.type(passwordInput, "correct horse");
    expect(submitButton).toBeDisabled();
    await userEvent.type(credentialInput, "YubiKey primary");
    expect(submitButton).toBeEnabled();

    await userEvent.click(submitButton);

    expect(await screen.findByText("Security key enrolled")).toBeVisible();
    expect(screen.getByText(/continue to the Admin Portal/i)).toBeVisible();
    await userEvent.click(
      screen.getByRole("button", { name: "Continue to Admin Portal" }),
    );
    expect(onContinue).toHaveBeenCalledTimes(1);
  });

  it("ignores legacy query parameters on /admin/enroll", () => {
    history.replaceState(
      null,
      "",
      "/admin/enroll?username=leaked&token=leaked-secret",
    );
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    render(<EnrollScreen onContinue={vi.fn()} />);

    expect(screen.getByLabelText("Username")).toHaveValue("");
    expect(screen.getByLabelText("Enrollment token")).toHaveValue("");
    expect(
      screen.getByRole("button", { name: "Enroll security key" }),
    ).toBeDisabled();
    expect(document.body).not.toHaveTextContent("leaked-secret");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it.each([
    ["begin", "/admin/api/v1/enroll/begin"],
    ["finish", "/admin/api/v1/enroll/finish"],
  ])(
    "shows generic %s failures, clears credentials, and does not leak token or password",
    async (_name, failedPath) => {
      vi.spyOn(navigator.credentials, "create").mockResolvedValue(
        attestationCredential(),
      );
      server.use(
        http.post(`${base}/admin/api/v1/enroll/begin`, () =>
          failedPath.endsWith("/begin")
            ? HttpResponse.json(
                { error: "password token attestation leaked body" },
                { status: 401 },
              )
            : HttpResponse.json({
                handle: "enroll-handle",
                publicKey: { publicKey: creationOptions() },
              }),
        ),
        http.post(`${base}/admin/api/v1/enroll/finish`, () =>
          HttpResponse.json(
            { error: "password token attestation leaked body" },
            { status: 401 },
          ),
        ),
      );

      render(<EnrollScreen onContinue={vi.fn()} />);
      await userEvent.type(screen.getByLabelText("Username"), "operator");
      await userEvent.type(
        screen.getByLabelText("Enrollment token"),
        "enroll-secret",
      );
      await userEvent.type(screen.getByLabelText("Password"), "correct horse");
      await userEvent.type(
        screen.getByLabelText("Credential name"),
        "YubiKey primary",
      );
      await userEvent.click(
        screen.getByRole("button", { name: "Enroll security key" }),
      );

      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent(
        "Enrollment failed. Check the invitation and try again.",
      );
      // findByRole gates on the alert EXISTING; focus is applied by a separate
      // post-render effect, so it needs its own wait. The negative assertions
      // below stay bare — waitFor resolves at the first poll where its
      // condition holds, so a late leak would slip past.
      // See [internal]rules/tests.md § Async assertions.
      await waitFor(() => expect(screen.getByRole("alert")).toHaveFocus());
      expect(screen.getByLabelText("Username")).toHaveValue("");
      expect(screen.getByLabelText("Enrollment token")).toHaveValue("");
      expect(screen.getByLabelText("Password")).toHaveValue("");
      expect(alert).not.toHaveTextContent(
        /correct horse|enroll-secret|token|attestation/i,
      );
      expect(`${localStorage.length}${sessionStorage.length}`).toBe("00");
    },
  );

  // #3005 companion to the AuthScreen case. This catch had no error binding at
  // all, so every failure read "Check the invitation" — including one where the
  // invitation was fine and the response shape was not.
  // The finish leg has its own catch. The key already succeeded here, so
  // "Check the invitation" and "Security-key challenge could not be used" are
  // both wrong — only the response shape is (#3005).
  it("reports an unrecognized enroll-finish response after the key succeeded", async () => {
    vi.spyOn(navigator.credentials, "create").mockResolvedValue(
      attestationCredential(),
    );
    server.use(
      http.post(`${base}/admin/api/v1/enroll/begin`, () =>
        HttpResponse.json({
          handle: "enroll-handle",
          publicKey: { publicKey: creationOptions() },
        }),
      ),
      http.post(`${base}/admin/api/v1/enroll/finish`, () =>
        HttpResponse.json({ status: "not-the-status-we-asked-for" }),
      ),
    );

    render(<EnrollScreen onContinue={vi.fn()} />);
    await userEvent.type(screen.getByLabelText("Username"), "operator");
    await userEvent.type(
      screen.getByLabelText("Enrollment token"),
      "enroll-secret",
    );
    await userEvent.type(screen.getByLabelText("Password"), "correct horse");
    await userEvent.type(
      screen.getByLabelText("Credential name"),
      "YubiKey primary",
    );
    await userEvent.click(
      screen.getByRole("button", { name: "Enroll security key" }),
    );

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "The server's response was not recognized. This console may be out of date.",
    );
    await waitFor(() => expect(screen.getByRole("alert")).toHaveFocus());
    expect(screen.getByLabelText("Username")).toHaveValue("");
    expect(screen.getByLabelText("Enrollment token")).toHaveValue("");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(alert).not.toHaveTextContent(/invitation|security.key/i);
    expect(alert).not.toHaveTextContent(/correct horse|enroll-secret/i);
    expect(`${localStorage.length}${sessionStorage.length}`).toBe("00");
  });

  it("reports an unrecognized response shape as neither an invitation nor a key fault", async () => {
    server.use(
      http.post(`${base}/admin/api/v1/enroll/begin`, () =>
        HttpResponse.json({ handle: "enroll-handle", unexpected: "field" }),
      ),
    );
    render(<EnrollScreen onContinue={vi.fn()} />);
    await userEvent.type(screen.getByLabelText("Username"), "operator");
    await userEvent.type(
      screen.getByLabelText("Enrollment token"),
      "enroll-secret",
    );
    await userEvent.type(screen.getByLabelText("Password"), "correct horse");
    await userEvent.type(
      screen.getByLabelText("Credential name"),
      "YubiKey primary",
    );
    await userEvent.click(
      screen.getByRole("button", { name: "Enroll security key" }),
    );

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "The server's response was not recognized. This console may be out of date.",
    );
    await waitFor(() => expect(screen.getByRole("alert")).toHaveFocus());
    expect(screen.getByLabelText("Username")).toHaveValue("");
    expect(screen.getByLabelText("Enrollment token")).toHaveValue("");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(alert).not.toHaveTextContent(/invitation|security.key/i);
    expect(alert).not.toHaveTextContent(/correct horse|enroll-secret/i);
    expect(`${localStorage.length}${sessionStorage.length}`).toBe("00");
  });

  it("clears credentials after enrollBegin and allows Try again after NotAllowedError and null credentials", async () => {
    let beginCalls = 0;
    const create = vi
      .spyOn(navigator.credentials, "create")
      .mockRejectedValueOnce(
        new DOMException("The operation was aborted.", "NotAllowedError"),
      );
    server.use(
      http.post(`${base}/admin/api/v1/enroll/begin`, () => {
        beginCalls += 1;
        return HttpResponse.json({
          handle: "enroll-handle",
          publicKey: { publicKey: creationOptions() },
        });
      }),
      http.post(`${base}/admin/api/v1/enroll/finish`, async ({ request }) => {
        expect(await request.json()).toMatchObject({
          handle: "enroll-handle",
          credential_name: "YubiKey primary",
          attestation: { id: "credential" },
        });
        return HttpResponse.json({ status: "enrolled" });
      }),
    );

    render(<EnrollScreen onContinue={vi.fn()} />);
    await userEvent.type(screen.getByLabelText("Username"), "operator");
    await userEvent.type(
      screen.getByLabelText("Enrollment token"),
      "enroll-secret",
    );
    await userEvent.type(screen.getByLabelText("Password"), "correct horse");
    await userEvent.type(
      screen.getByLabelText("Credential name"),
      "YubiKey primary",
    );
    await userEvent.click(
      screen.getByRole("button", { name: "Enroll security key" }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Your security key was not used in time, or the request was canceled. Start again and tap your key within the time limit.",
    );
    await waitFor(() => expect(screen.getByRole("alert")).toHaveFocus());
    expect(screen.getByLabelText("Username")).toHaveValue("");
    expect(screen.getByLabelText("Enrollment token")).toHaveValue("");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByLabelText("Credential name")).toHaveValue(
      "YubiKey primary",
    );

    create.mockResolvedValueOnce(null);
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Security key did not return a credential.",
      ),
    );
    await waitFor(() => expect(screen.getByRole("alert")).toHaveFocus());

    create.mockResolvedValueOnce(attestationCredential());
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Security key enrolled")).toBeVisible();
    expect(beginCalls).toBe(1);
  });
});

function creationOptions() {
  return {
    challenge: "AQID",
    rp: { id: "localhost", name: "Concord Voice" },
    user: { id: "BAUG", name: "operator", displayName: "operator" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    attestation: "direct",
  };
}

function attestationCredential(): PublicKeyCredential {
  return {
    id: "credential",
    rawId: new Uint8Array([1, 2, 3]).buffer,
    type: "public-key",
    response: {
      attestationObject: new Uint8Array([4]).buffer,
      clientDataJSON: new Uint8Array([5]).buffer,
    },
    getClientExtensionResults: () => ({}),
  } as unknown as PublicKeyCredential;
}
