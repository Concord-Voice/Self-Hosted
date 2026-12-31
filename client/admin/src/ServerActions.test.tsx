import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";

import { ApiError } from "./api";
import {
  ServerRequestError,
  parseServerBackups,
  parseServerJob,
  parseServerJobs,
  serverWriteApi,
} from "./server";
import { ServerActions } from "./ServerActions";
import { server } from "./test/server";

const base = "http://localhost/admin/api/v1/server";
const id = "0123456789abcdef0123456789abcdef"; // pragma: allowlist secret
const archive = "concord-backup-20261105T010203Z.tar.gz";
const started = "2026-11-07T06:00:00Z";

const job = (state: string, extra: Record<string, unknown> = {}) => ({
  id,
  action: "backup",
  state,
  started,
  ...extra,
});

function lists(jobs: unknown[] = [], backups: unknown[] = []) {
  server.use(
    http.get(`${base}/jobs`, () => HttpResponse.json({ jobs })),
    http.get(`${base}/backups`, () => HttpResponse.json({ backups })),
    http.post(`${base}/stepup`, () => HttpResponse.json(stepUpOptions)),
  );
  vi.spyOn(navigator.credentials, "get").mockResolvedValue(
    assertionCredential(),
  );
}

function renderActions() {
  const onSessionError = vi.fn(() => "session error");
  render(<ServerActions onSessionError={onSessionError} pollMs={10} />);
  return { onSessionError };
}

function assertionCredential(): PublicKeyCredential {
  return {
    id: "credential",
    rawId: new Uint8Array([1, 2, 3]).buffer,
    type: "public-key",
    response: {
      authenticatorData: new Uint8Array([4]).buffer,
      clientDataJSON: new Uint8Array([5]).buffer,
      signature: new Uint8Array([6]).buffer,
      userHandle: null,
    },
    getClientExtensionResults: () => ({}),
  } as unknown as PublicKeyCredential;
}

const stepUpOptions = {
  handle: "h".repeat(64),
  publicKey: {
    publicKey: {
      challenge: "AQID",
      rpId: "localhost",
      allowCredentials: [{ type: "public-key", id: "BAUG" }],
      userVerification: "required",
    },
  },
};

describe("ServerActions", () => {
  it("binds a backup proof before starting and follows the job", async () => {
    lists();
    const bodies: unknown[] = [];
    const stepUpBodies: unknown[] = [];
    let polls = 0;
    server.use(
      http.post(`${base}/stepup`, async ({ request }) => {
        stepUpBodies.push(await request.json());
        return HttpResponse.json(stepUpOptions);
      }),
      http.post(`${base}/actions/backup`, async ({ request }) => {
        bodies.push(await request.json());
        return HttpResponse.json(job("running"), { status: 202 });
      }),
      http.get(`${base}/jobs/${id}`, () => {
        polls += 1;
        return HttpResponse.json(
          polls < 2
            ? job("running", { output: "dumping\n" })
            : job("succeeded", {
                output: "done\n",
                archive,
                finished: started,
              }),
        );
      }),
    );
    const get = vi
      .spyOn(navigator.credentials, "get")
      .mockResolvedValue(assertionCredential());
    renderActions();
    await userEvent
      .setup()
      .click(await screen.findByRole("button", { name: "Back up now" }));
    expect(
      await screen.findByText(
        `Back up: succeeded, wrote ${archive}`,
        {},
        { timeout: 4000 },
      ),
    ).toBeVisible();
    expect(screen.getByRole("textbox", { name: "Back up output" })).toHaveValue(
      "done\n",
    );
    expect(stepUpBodies).toEqual([{ action: "backup" }]);
    expect(bodies).toEqual([
      {
        stepup: {
          handle: stepUpOptions.handle,
          assertion: expect.any(Object),
        },
      },
    ]);
    expect(get).toHaveBeenCalledOnce();
  });

  it("locks the buttons while its own job runs and rides out a rate limit", async () => {
    lists();
    let polls = 0;
    server.use(
      http.post(`${base}/actions/backup`, () =>
        HttpResponse.json(job("running"), { status: 202 }),
      ),
      http.get(`${base}/jobs/${id}`, () => {
        polls += 1;
        if (polls === 1) return HttpResponse.json(job("running"));
        if (polls === 2)
          return HttpResponse.json({ error: "rate_limited" }, { status: 429 });
        return HttpResponse.json(job("succeeded", { finished: started }));
      }),
    );
    const { onSessionError } = renderActions();
    await userEvent
      .setup()
      .click(await screen.findByRole("button", { name: "Back up now" }));
    expect(await screen.findByText("Back up: running")).toBeVisible();
    expect(screen.getByRole("button", { name: "Start" })).toBeDisabled();
    expect(await screen.findByText("Back up: succeeded")).toBeVisible();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Start" })).toBeEnabled(),
    );
    expect(onSessionError).not.toHaveBeenCalled();
  });

  it("unlocks when the agent forgets the job it was following", async () => {
    lists();
    let polls = 0;
    server.use(
      http.post(`${base}/actions/backup`, () =>
        HttpResponse.json(job("running"), { status: 202 }),
      ),
      http.get(`${base}/jobs/${id}`, () => {
        polls += 1;
        return polls === 1
          ? HttpResponse.json(job("running"))
          : HttpResponse.json({ error: "unknown_job" }, { status: 404 });
      }),
    );
    renderActions();
    await userEvent
      .setup()
      .click(await screen.findByRole("button", { name: "Back up now" }));
    expect(
      await screen.findByText("The host agent no longer knows that action."),
    ).toBeVisible();
    expect(screen.getByRole("button", { name: "Start" })).toBeEnabled();
  });

  it("still loads jobs when the backups folder is untrusted", async () => {
    server.use(
      http.get(`${base}/jobs`, () =>
        HttpResponse.json({ jobs: [job("running")] }),
      ),
      http.get(`${base}/backups`, () =>
        HttpResponse.json({ error: "untrusted_backups" }, { status: 409 }),
      ),
      http.get(`${base}/jobs/${id}`, () => HttpResponse.json(job("running"))),
    );
    renderActions();
    expect(
      await screen.findByText(/backups folder is not owned by root/),
    ).toBeVisible();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Start" })).toBeDisabled(),
    );
  });

  it("notices a job another admin starts later", async () => {
    let calls = 0;
    server.use(
      http.get(`${base}/jobs`, () => {
        calls += 1;
        return HttpResponse.json({ jobs: calls > 1 ? [job("running")] : [] });
      }),
      http.get(`${base}/backups`, () => HttpResponse.json({ backups: [] })),
      http.get(`${base}/jobs/${id}`, () => HttpResponse.json(job("running"))),
    );
    renderActions();
    const start = await screen.findByRole("button", { name: "Start" });
    expect(start).toBeEnabled();
    await waitFor(() => expect(start).toBeDisabled());
  });

  it("turns read-only when a write finds an appliance", async () => {
    lists();
    server.use(
      http.post(`${base}/stepup`, () => HttpResponse.json(stepUpOptions)),
      http.post(`${base}/actions/start`, () =>
        HttpResponse.json(
          { error: "appliance_managed", appliance: "truenas" },
          { status: 409 },
        ),
      ),
    );
    vi.spyOn(navigator.credentials, "get").mockResolvedValue(
      assertionCredential(),
    );
    renderActions();
    await userEvent
      .setup()
      .click(await screen.findByRole("button", { name: "Start" }));
    expect(
      await screen.findByText(/TrueNAS runs this server's containers/),
    ).toBeVisible();
  });

  it("asks for the security key before a restore and sends the assertion", async () => {
    lists([], [{ name: archive, size: 3 << 20, modified: started }]);
    let stepUpBody: unknown;
    let actionBody: Record<string, unknown> = {};
    server.use(
      http.post(`${base}/stepup`, async ({ request }) => {
        stepUpBody = await request.json();
        return HttpResponse.json(stepUpOptions);
      }),
      http.post(`${base}/actions/restore`, async ({ request }) => {
        actionBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(job("running", { action: "restore" }), {
          status: 202,
        });
      }),
      http.get(`${base}/jobs/${id}`, () =>
        HttpResponse.json(job("failed", { action: "restore", output: "no\n" })),
      ),
    );
    vi.spyOn(navigator.credentials, "get").mockResolvedValue(
      assertionCredential(),
    );
    renderActions();
    const restore = await screen.findByRole("button", { name: "Restore" });
    await waitFor(() => expect(restore).toBeEnabled());
    await userEvent.setup().click(restore);
    expect(
      await screen.findByText("The action failed. Its output is below."),
    ).toBeVisible();
    expect(stepUpBody).toEqual({ action: "restore", archive });
    expect(actionBody.archive).toBe(archive);
    expect((actionBody.stepup as { handle: string }).handle).toBe(
      stepUpOptions.handle,
    );
  });

  it("restores an encrypted backup with its archive key", async () => {
    const sealed = "concord-backup-20261106T010203Z.tar.gz.sealed";
    const key = "ab".repeat(32);
    const plain = { name: archive, size: 1, modified: started };
    lists([]);
    let stepUpBody: unknown;
    let actionBody: Record<string, unknown> = {};
    server.use(
      http.get(`${base}/backups`, () =>
        HttpResponse.json({
          backups: [plain],
          sealed: [
            {
              name: sealed,
              size: 1,
              modified: started,
              expires: "2026-12-06T01:02:03Z",
              key_id: "0a".repeat(32),
              wrapped_key: "QUJD",
            },
          ],
        }),
      ),
      http.post(`${base}/stepup`, async ({ request }) => {
        stepUpBody = await request.json();
        return HttpResponse.json(stepUpOptions);
      }),
      http.post(`${base}/actions/restore`, async ({ request }) => {
        actionBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(job("running", { action: "restore" }), {
          status: 202,
        });
      }),
      http.get(`${base}/jobs/${id}`, () =>
        HttpResponse.json(
          job("succeeded", { action: "restore", finished: started }),
        ),
      ),
    );
    renderActions();
    const user = userEvent.setup();
    const input = await screen.findByLabelText("Archive key");
    const restore = screen.getByRole("button", { name: "Restore" });
    expect(
      screen.getByRole("option", { name: /encrypted, deleted by/ }),
    ).toHaveValue(sealed);
    expect(
      (
        screen.getByLabelText(
          "Command for the machine with the private backup key",
        ) as HTMLTextAreaElement
      ).value,
    ).toMatch(
      /^echo 'QUJD' \| openssl base64 -d -A \| openssl pkeyutl -decrypt -inkey concord-backup-0a0a0a0a\.pem /,
    );
    expect(restore).toBeDisabled();
    await user.type(input, "short");
    expect(restore).toBeDisabled();
    await user.clear(input);
    await user.type(input, key);
    await user.click(restore);
    await waitFor(() => expect(actionBody.archive_key).toBe(key));
    expect(stepUpBody).toEqual({ action: "restore", archive: sealed });
    await waitFor(() => expect(input).toHaveValue(""));

    // An unencrypted backup asks for no key.
    await user.selectOptions(
      screen.getByRole("combobox", { name: "Restore from backup" }),
      archive,
    );
    expect(screen.queryByLabelText("Archive key")).toBeNull();
  });

  it("drops a typed key when a refresh changes the chosen backup", async () => {
    const sealed = (hour: string) => ({
      name: `concord-backup-20261106T${hour}0203Z.tar.gz.sealed`,
      size: 1,
      modified: started,
      expires: "2026-12-06T01:02:03Z",
      key_id: "0a".repeat(32),
      wrapped_key: "QUJD",
    });
    let list = [sealed("01")];
    lists([]);
    server.use(
      http.get(`${base}/backups`, () =>
        HttpResponse.json({ backups: [], sealed: list }),
      ),
    );
    renderActions();
    const user = userEvent.setup();
    const input = await screen.findByLabelText("Archive key");
    await user.type(input, "ab".repeat(32));
    expect(input).toHaveValue("ab".repeat(32));
    list = [sealed("02")];
    await waitFor(() => expect(input).toHaveValue(""));
  });

  it("explains a refused step-up without ending the session", async () => {
    lists();
    server.use(
      http.post(`${base}/stepup`, () => HttpResponse.json(stepUpOptions)),
      http.post(`${base}/actions/stop`, () =>
        HttpResponse.json({ error: "stepup_failed" }, { status: 403 }),
      ),
    );
    vi.spyOn(navigator.credentials, "get").mockResolvedValue(
      assertionCredential(),
    );
    const { onSessionError } = renderActions();
    await userEvent
      .setup()
      .click(await screen.findByRole("button", { name: "Stop" }));
    expect(
      await screen.findByText("The security key check failed. Try again."),
    ).toBeVisible();
    expect(onSessionError).not.toHaveBeenCalled();
  });

  it.each([
    ["start", "Start"],
    ["stop", "Stop"],
    ["restart", "Restart"],
  ])("asks for the security key before %s", async (action, label) => {
    lists();
    let stepUpBody: unknown;
    let actionBody: Record<string, unknown> | undefined;
    server.use(
      http.post(`${base}/stepup`, async ({ request }) => {
        stepUpBody = await request.json();
        return HttpResponse.json(stepUpOptions);
      }),
      http.post(`${base}/actions/${action}`, async ({ request }) => {
        actionBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(job("running", { action }), { status: 202 });
      }),
      http.get(`${base}/jobs/${id}`, () =>
        HttpResponse.json(job("failed", { action, output: "no\n" })),
      ),
    );
    const get = vi
      .spyOn(navigator.credentials, "get")
      .mockResolvedValue(assertionCredential());
    renderActions();
    await userEvent
      .setup()
      .click(await screen.findByRole("button", { name: label }));
    await waitFor(() => expect(actionBody).toBeDefined());
    expect(stepUpBody).toEqual({ action });
    expect(get).toHaveBeenCalledOnce();
    expect((actionBody?.stepup as { handle: string }).handle).toBe(
      stepUpOptions.handle,
    );
  });

  it.each([
    [409, "appliance_managed", "An appliance runs this server"],
    [409, "unknown_archive", "no longer in the backups folder"],
    [409, "untrusted_backups", "not owned by root"],
    [400, "invalid_authorization", "did not accept this authorization request"],
    [
      429,
      "authorization_busy",
      "Too many security key requests are still open on the host. A request you did not finish, such as a cancelled key prompt, expires after 2 minutes. Wait, then try again.",
    ],
    [503, "stepup_unavailable", "could not start a security key check"],
    [400, "invalid_tag", "Enter a release tag such as v0.3.1."],
    [400, "invalid_archive", "Choose a backup from the list."],
    [400, "invalid_request", "its action or arguments were not valid"],
    [500, "internal_error", "failed before it reached the host agent"],
    [502, "agent_error", "an answer the server could not use"],
  ])(
    "shows begin refusal %s %s without a key failure",
    async (status, code, text) => {
      lists();
      server.use(
        http.post(`${base}/stepup`, () =>
          HttpResponse.json({ error: code }, { status }),
        ),
      );
      renderActions();
      await userEvent
        .setup()
        .click(await screen.findByRole("button", { name: "Stop" }));
      expect(await screen.findByText(new RegExp(text))).toBeVisible();
      expect(
        screen.queryByText("The security key check failed. Try again."),
      ).toBeNull();
    },
  );

  it.each([
    [403, "authorization_denied", "concord-agent authorizer import"],
    [
      403,
      "authorization_denied",
      "key added since the last import must be exported and imported again",
    ],
    [503, "authorizer_unavailable", "cannot load its trusted authorizers"],
    [403, "peer_forbidden", "agent socket permissions"],
    [
      429,
      "authorization_busy",
      "cancelled key prompt, expires after 2 minutes",
    ],
    [400, "invalid_authorization", "did not accept this authorization request"],
    [429, "backup_rate_limited", "one attempt per hour"],
    [409, "update_downgrade_refused", "older than the one this server runs"],
    [
      409,
      "running_version_unknown",
      "cannot read which release this server runs",
    ],
    [503, "job_unavailable", "could not start the action, so nothing ran"],
    [503, "alerts_not_configured", "no out-of-band alert set up"],
    [503, "alerts_not_configured", "configure the agent alert"],
    [404, "unknown_action", "does not know this action"],
    [400, "unexpected_argument", "an argument this action does not take"],
    [400, "invalid_body", "could not read the request"],
    [503, "agent_unavailable", "may still run, so check the jobs list"],
    [409, "write_in_progress", "Another action is still running"],
    [409, "security_log_boundary_missing", "security log folder is missing"],
    [409, "unknown_job", "no longer knows that action"],
    [409, "appliance_managed", "this console only reads"],
    [503, "writes_disabled", "Host writes are switched off"],
    [500, "internal_error", "so nothing ran. Try again."],
    [
      502,
      "agent_error",
      "may still run, so check the jobs list, then try again",
    ],
    [502, "agent_error", "check the host agent's journal"],
  ])("explains agent refusal %s %s", async (status, code, guidance) => {
    lists();
    server.use(
      http.post(`${base}/actions/backup`, () =>
        HttpResponse.json({ error: code }, { status }),
      ),
    );
    const { onSessionError } = renderActions();

    await userEvent
      .setup()
      .click(await screen.findByRole("button", { name: "Back up now" }));

    expect(await screen.findByText(new RegExp(guidance))).toBeVisible();
    expect(onSessionError).not.toHaveBeenCalled();
  });

  // Only the table's own keys are refusals. Before the own-key lookup these
  // names read Object.prototype members and crashed or garbled the notice.
  it.each(["constructor", "__proto__", "toString", "hasOwnProperty"])(
    "treats the inherited name %s as an unknown code",
    async (code) => {
      lists();
      server.use(
        http.post(`${base}/actions/backup`, () =>
          HttpResponse.json({ error: code }, { status: 409 }),
        ),
      );
      const { onSessionError } = renderActions();

      await userEvent
        .setup()
        .click(await screen.findByRole("button", { name: "Back up now" }));

      expect(await screen.findByText("session error")).toBeVisible();
      expect(onSessionError).toHaveBeenCalledWith(
        expect.objectContaining({ code, status: 409 }),
      );
    },
  );

  it("keeps a refusal code on ApiError alone", async () => {
    server.use(
      http.post(`${base}/stepup`, () =>
        HttpResponse.json({ error: "write_in_progress" }, { status: 409 }),
      ),
    );
    const error: unknown = await serverWriteApi
      .stepUp("stop", {})
      .catch((cause: unknown) => cause);

    expect(error).toBeInstanceOf(ServerRequestError);
    // Read through the base class, the way any ApiError consumer reads it.
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).code).toBe("write_in_progress");
    expect((error as ApiError).status).toBe(409);
  });

  it("reports a canceled or timed-out security key", async () => {
    lists();
    server.use(
      http.post(`${base}/stepup`, () => HttpResponse.json(stepUpOptions)),
    );
    vi.spyOn(navigator.credentials, "get").mockRejectedValue(
      new DOMException("no", "NotAllowedError"),
    );
    renderActions();
    await userEvent
      .setup()
      .click(await screen.findByRole("button", { name: "Restart" }));
    expect(
      await screen.findByText(
        "Your security key was not used in time, or the request was canceled. Start again and tap your key within the time limit.",
      ),
    ).toBeVisible();
  });

  it("passes other errors to the session handler", async () => {
    lists();
    server.use(
      http.post(`${base}/stepup`, () => HttpResponse.json(stepUpOptions)),
      http.post(`${base}/actions/start`, () =>
        HttpResponse.json({}, { status: 401 }),
      ),
    );
    vi.spyOn(navigator.credentials, "get").mockResolvedValue(
      assertionCredential(),
    );
    const { onSessionError } = renderActions();
    await userEvent
      .setup()
      .click(await screen.findByRole("button", { name: "Start" }));
    await waitFor(() => expect(onSessionError).toHaveBeenCalled());
    expect(await screen.findByText("session error")).toBeVisible();
  });

  it("only enables update for a release tag", async () => {
    lists();
    renderActions();
    const user = userEvent.setup();
    const update = await screen.findByRole("button", { name: "Update" });
    expect(update).toBeDisabled();
    await user.type(
      screen.getByRole("textbox", { name: "Update to release tag" }),
      "main",
    );
    expect(update).toBeDisabled();
    await user.clear(
      screen.getByRole("textbox", { name: "Update to release tag" }),
    );
    await user.type(
      screen.getByRole("textbox", { name: "Update to release tag" }),
      "v0.3.1",
    );
    expect(update).toBeEnabled();
  });

  it("binds the selected release tag before updating", async () => {
    lists();
    let stepUpBody: unknown;
    let actionBody: Record<string, unknown> = {};
    server.use(
      http.post(`${base}/stepup`, async ({ request }) => {
        stepUpBody = await request.json();
        return HttpResponse.json(stepUpOptions);
      }),
      http.post(`${base}/actions/update`, async ({ request }) => {
        actionBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(job("running", { action: "update" }), {
          status: 202,
        });
      }),
      http.get(`${base}/jobs/${id}`, () =>
        HttpResponse.json(
          job("succeeded", { action: "update", finished: started }),
        ),
      ),
    );
    renderActions();
    const user = userEvent.setup();
    await user.type(
      await screen.findByRole("textbox", { name: "Update to release tag" }),
      "v0.3.1",
    );
    await user.click(screen.getByRole("button", { name: "Update" }));
    await screen.findByText("Update: succeeded");
    expect(stepUpBody).toEqual({ action: "update", tag: "v0.3.1" });
    expect(actionBody.tag).toBe("v0.3.1");
    expect((actionBody.stepup as { handle: string }).handle).toBe(
      stepUpOptions.handle,
    );
  });

  it.each([
    ["update_requires_checkout", "Tag updates require a Git checkout"],
    ["update_requires_signers", "trusted release keys configured"],
    ["update_requires_backup_key", "this server has no backup key"],
    [
      "update_check_failed",
      "could not verify whether this installation can update",
    ],
  ])(
    "explains update prerequisite refusal %s before requesting a security key",
    async (code, guidance) => {
      lists();
      let actionCalls = 0;
      const get = vi
        .spyOn(navigator.credentials, "get")
        .mockResolvedValue(assertionCredential());
      server.use(
        http.post(`${base}/stepup`, () =>
          HttpResponse.json({ error: code }, { status: 409 }),
        ),
        http.post(`${base}/actions/update`, () => {
          actionCalls += 1;
          return HttpResponse.json(job("running", { action: "update" }), {
            status: 202,
          });
        }),
      );
      const { onSessionError } = renderActions();
      const user = userEvent.setup();
      await user.type(
        await screen.findByRole("textbox", { name: "Update to release tag" }),
        "v0.3.1",
      );
      await user.click(screen.getByRole("button", { name: "Update" }));

      expect(await screen.findByText(new RegExp(guidance, "i"))).toBeVisible();
      expect(get).not.toHaveBeenCalled();
      expect(actionCalls).toBe(0);
      expect(onSessionError).not.toHaveBeenCalled();
    },
  );

  it("keeps an unknown update prerequisite refusal on the existing fallback", async () => {
    lists();
    const get = vi
      .spyOn(navigator.credentials, "get")
      .mockResolvedValue(assertionCredential());
    server.use(
      http.post(`${base}/stepup`, () =>
        HttpResponse.json({ error: "update_not_ready_yet" }, { status: 409 }),
      ),
    );
    const { onSessionError } = renderActions();
    const user = userEvent.setup();
    await user.type(
      await screen.findByRole("textbox", { name: "Update to release tag" }),
      "v0.3.1",
    );
    await user.click(screen.getByRole("button", { name: "Update" }));

    expect(await screen.findByText("session error")).toBeVisible();
    expect(get).not.toHaveBeenCalled();
    expect(onSessionError).toHaveBeenCalledWith(
      expect.objectContaining({ code: "update_not_ready_yet", status: 409 }),
    );
  });

  it("explains a final update prerequisite refusal after authorization", async () => {
    lists();
    let actionBody: Record<string, unknown> | undefined;
    const get = vi
      .spyOn(navigator.credentials, "get")
      .mockResolvedValue(assertionCredential());
    server.use(
      http.post(`${base}/stepup`, () => HttpResponse.json(stepUpOptions)),
      http.post(`${base}/actions/update`, async ({ request }) => {
        actionBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(
          { error: "update_requires_signers" },
          { status: 409 },
        );
      }),
    );
    renderActions();
    const user = userEvent.setup();
    await user.type(
      await screen.findByRole("textbox", { name: "Update to release tag" }),
      "v0.3.1",
    );
    await user.click(screen.getByRole("button", { name: "Update" }));

    expect(
      await screen.findByText(/trusted release keys configured/i),
    ).toBeVisible();
    expect(get).toHaveBeenCalledOnce();
    expect(actionBody).toEqual({
      tag: "v0.3.1",
      stepup: { handle: stepUpOptions.handle, assertion: expect.any(Object) },
    });
  });

  it("does not report an update started until the action returns a job", async () => {
    lists();
    let release: ((value: Response) => void) | undefined;
    const pending = new Promise<Response>((resolve) => {
      release = resolve;
    });
    server.use(
      http.post(`${base}/stepup`, () => HttpResponse.json(stepUpOptions)),
      http.post(`${base}/actions/update`, () => pending),
      http.get(`${base}/jobs/${id}`, () =>
        HttpResponse.json(
          job("succeeded", { action: "update", finished: started }),
        ),
      ),
    );
    renderActions();
    const user = userEvent.setup();
    await user.type(
      await screen.findByRole("textbox", { name: "Update to release tag" }),
      "v0.3.1",
    );
    await user.click(screen.getByRole("button", { name: "Update" }));
    await waitFor(() =>
      expect(navigator.credentials.get).toHaveBeenCalledOnce(),
    );
    expect(screen.queryByText("Update started")).toBeNull();

    release?.(
      HttpResponse.json(job("running", { action: "update" }), { status: 202 }),
    );
    expect(await screen.findByText("Update: succeeded")).toBeVisible();
  });

  it("locks the buttons while a job runs elsewhere", async () => {
    lists([job("running")]);
    server.use(
      http.get(`${base}/jobs/${id}`, () => HttpResponse.json(job("running"))),
    );
    renderActions();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Start" })).toBeDisabled(),
    );
    expect(await screen.findByText("Back up: running")).toBeVisible();
  });

  it("is read-only on an appliance", async () => {
    server.use(
      http.get(`${base}/jobs`, () =>
        HttpResponse.json(
          { error: "appliance_managed", appliance: "truenas" },
          { status: 409 },
        ),
      ),
      http.get(`${base}/backups`, () =>
        HttpResponse.json(
          { error: "appliance_managed", appliance: "truenas" },
          { status: 409 },
        ),
      ),
    );
    renderActions();
    expect(
      await screen.findByText(/TrueNAS runs this server's containers/),
    ).toBeVisible();
    expect(screen.queryByRole("button", { name: "Start" })).toBeNull();
  });
});

describe("server write parsers", () => {
  it("accepts the agent's shapes", () => {
    expect(
      parseServerJob(job("succeeded", { archive, finished: started })).archive,
    ).toBe(archive);
    expect(parseServerJobs({ jobs: [job("running")] })).toHaveLength(1);
    expect(
      parseServerBackups({
        backups: [{ name: archive, size: 1, modified: started }],
      }),
    ).toHaveLength(1);
  });

  it.each([
    job("running", { id: "x" }),
    job("running", { action: "rm" }),
    job("paused"),
    job("running", { started: "soon" }),
    job("running", { archive: "../etc" }),
    job("running", { output: 1 }),
    null,
  ])("rejects a bad job %#", (value) => {
    expect(() => parseServerJob(value)).toThrow();
  });

  it("rejects bad backups", () => {
    expect(() =>
      parseServerBackups({
        backups: [{ name: "x", size: 1, modified: started }],
      }),
    ).toThrow();
    for (const size of [1.5, -1]) {
      expect(() =>
        parseServerBackups({
          backups: [{ name: archive, size, modified: started }],
        }),
      ).toThrow();
    }
    const sealed = {
      name: `${archive}.sealed`,
      size: 1,
      modified: started,
      expires: started,
      key_id: "0a".repeat(32),
      wrapped_key: "QUJD",
    };
    expect(parseServerBackups({ backups: [], sealed: [sealed] })).toHaveLength(
      1,
    );
    for (const bad of [
      { ...sealed, name: archive },
      { ...sealed, expires: undefined },
      { ...sealed, wrapped_key: "A'; id #" },
      { ...sealed, key_id: "A'; id #" },
    ]) {
      expect(() =>
        parseServerBackups({ backups: [], sealed: [bad] }),
      ).toThrow();
    }
    expect(() =>
      parseServerJob(job("succeeded", { sealed_archive: archive })),
    ).toThrow();
    expect(() => parseServerBackups({})).toThrow();
    expect(() => parseServerJobs({})).toThrow();
  });
});
