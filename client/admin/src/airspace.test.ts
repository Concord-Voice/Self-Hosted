import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { ApiContractError, ApiError } from "./api";
import {
  MAX_AIRSPACE_SERVERS,
  airspaceApi,
  parseAirspaceAllowlistGrantResult,
  parseAirspaceAllowlistRevokeResult,
  parseAirspaceDelistResult,
  parseAirspaceList,
  parseAirspaceReinstateResult,
  parseAirspaceStepUpChallenge,
} from "./airspace";
import { server } from "./test/server";

const VALID_SERVER_ID = "11111111-1111-4111-8111-111111111111";

function validServer(overrides: Record<string, unknown> = {}) {
  return {
    server_id: VALID_SERVER_ID,
    server_name: "Flight Deck",
    member_count: 42,
    is_listed: true,
    is_delisted: false,
    effective_nsfw: false,
    is_adults_only: false,
    primary_language: "en",
    tags: ["Gaming", "Community"],
    keywords: ["flight sim"],
    description: "Public community server",
    listed_at: "2026-12-18T12:00:00Z",
    delisted_at: null,
    delisted_reason: null,
    updated_at: "2026-12-18T12:00:00Z",
    is_brand_allowlisted: false,
    brand_allowlist_reason: null,
    brand_allowlisted_at: null,
    ...overrides,
  };
}

describe("airspace contracts and api", () => {
  it("parses valid directory server list", () => {
    const parsed = parseAirspaceList({ servers: [validServer()] });
    expect(parsed.servers).toHaveLength(1);
    expect(parsed.servers[0].server_name).toBe("Flight Deck");
    expect(parsed.servers[0].is_brand_allowlisted).toBe(false);
  });

  it("rejects malformed or oversized directory server payloads", () => {
    expect(() => parseAirspaceList(null)).toThrow(ApiContractError);
    expect(() => parseAirspaceList({ servers: [], extra: true })).toThrow(
      ApiContractError,
    );
    expect(() =>
      parseAirspaceList({
        servers: Array.from({ length: MAX_AIRSPACE_SERVERS + 1 }, () =>
          validServer(),
        ),
      }),
    ).toThrow(ApiContractError);
    expect(() =>
      parseAirspaceList({
        servers: [validServer({ server_id: "not-a-uuid" })],
      }),
    ).toThrow(ApiContractError);
    expect(() =>
      parseAirspaceList({
        servers: [validServer({ is_listed: true, is_delisted: true })],
      }),
    ).toThrow(ApiContractError);
    expect(() =>
      parseAirspaceList({
        servers: [validServer({ listed_at: "2026-12-18 12:00:00" })],
      }),
    ).toThrow(ApiContractError);
    expect(() =>
      parseAirspaceList({
        servers: [validServer({ tags: ["a", "b", "c", "d", "e", "f"] })],
      }),
    ).toThrow(ApiContractError);
    expect(() =>
      parseAirspaceList({
        servers: [validServer({ is_brand_allowlisted: "yes" })],
      }),
    ).toThrow(ApiContractError);
  });

  it("parses stepup, delist, reinstate, and allowlist payloads", () => {
    expect(
      parseAirspaceStepUpChallenge({
        handle: "abc",
        publicKey: { challenge: "xyz" },
      }),
    ).toEqual({ handle: "abc", publicKey: { challenge: "xyz" } });

    expect(() =>
      parseAirspaceStepUpChallenge({ handle: "", publicKey: {} }),
    ).toThrow(ApiContractError);

    expect(
      parseAirspaceDelistResult({
        server_id: VALID_SERVER_ID,
        is_listed: false,
        delisted_at: "2026-12-18T13:00:00Z",
        delisted_reason: "TOS violation",
      }),
    ).toMatchObject({ is_listed: false, delisted_reason: "TOS violation" });

    expect(() =>
      parseAirspaceDelistResult({
        server_id: VALID_SERVER_ID,
        is_listed: true,
        delisted_at: "2026-12-18T13:00:00Z",
        delisted_reason: "TOS violation",
      }),
    ).toThrow(ApiContractError);

    expect(
      parseAirspaceReinstateResult({
        server_id: VALID_SERVER_ID,
        reinstated: true,
      }),
    ).toEqual({ server_id: VALID_SERVER_ID, reinstated: true });

    expect(
      parseAirspaceAllowlistGrantResult({
        server_id: VALID_SERVER_ID,
        is_brand_allowlisted: true,
        brand_allowlist_reason: "Official Concord server",
        brand_allowlisted_at: "2026-12-18T14:00:00Z",
      }),
    ).toMatchObject({
      is_brand_allowlisted: true,
      brand_allowlist_reason: "Official Concord server",
    });

    expect(
      parseAirspaceAllowlistRevokeResult({
        server_id: VALID_SERVER_ID,
        revoked: true,
        unlisted: true,
        vanity_cleared: true,
        tag_cleared: false,
      }),
    ).toEqual({
      server_id: VALID_SERVER_ID,
      revoked: true,
      unlisted: true,
      vanity_cleared: true,
      tag_cleared: false,
    });
  });

  it("sends expected query parameters and request bodies", async () => {
    const seen: { method: string; url: string; body: unknown }[] = [];
    server.use(
      http.get("/admin/api/v1/directory/servers", ({ request }) => {
        seen.push({ method: request.method, url: request.url, body: null });
        return HttpResponse.json({ servers: [validServer()] });
      }),
      http.post("/admin/api/v1/directory/stepup", async ({ request }) => {
        seen.push({
          method: request.method,
          url: request.url,
          body: await request.json(),
        });
        return HttpResponse.json({
          handle: "h1",
          publicKey: { challenge: "c1" },
        });
      }),
      http.post(
        `/admin/api/v1/directory/servers/${VALID_SERVER_ID}/delist`,
        async ({ request }) => {
          seen.push({
            method: request.method,
            url: request.url,
            body: await request.json(),
          });
          return HttpResponse.json({
            server_id: VALID_SERVER_ID,
            is_listed: false,
            delisted_at: "2026-12-18T14:00:00Z",
            delisted_reason: "Abuse report",
          });
        },
      ),
      http.post(
        `/admin/api/v1/directory/servers/${VALID_SERVER_ID}/reinstate`,
        async ({ request }) => {
          seen.push({
            method: request.method,
            url: request.url,
            body: await request.json(),
          });
          return HttpResponse.json({
            server_id: VALID_SERVER_ID,
            reinstated: true,
          });
        },
      ),
      http.post(
        `/admin/api/v1/directory/servers/${VALID_SERVER_ID}/allowlist`,
        async ({ request }) => {
          seen.push({
            method: request.method,
            url: request.url,
            body: await request.json(),
          });
          return HttpResponse.json({
            server_id: VALID_SERVER_ID,
            is_brand_allowlisted: true,
            brand_allowlist_reason: "Official Concord server",
            brand_allowlisted_at: "2026-12-18T15:00:00Z",
          });
        },
      ),
      http.post(
        `/admin/api/v1/directory/servers/${VALID_SERVER_ID}/allowlist/revoke`,
        async ({ request }) => {
          seen.push({
            method: request.method,
            url: request.url,
            body: await request.json(),
          });
          return HttpResponse.json({
            server_id: VALID_SERVER_ID,
            revoked: true,
            unlisted: true,
            vanity_cleared: false,
            tag_cleared: true,
          });
        },
      ),
    );

    await airspaceApi.listServers({
      q: "Flight",
      status: "allowlisted",
      limit: 10,
    });
    await airspaceApi.beginStepUp("allowlist_grant", VALID_SERVER_ID);
    await airspaceApi.delistServer(VALID_SERVER_ID, "Abuse report", {
      handle: "h1",
      assertion: { id: "a1" },
    });
    await airspaceApi.reinstateServer(VALID_SERVER_ID, "", {
      handle: "h2",
      assertion: { id: "a2" },
    });
    await airspaceApi.grantAllowlist(
      VALID_SERVER_ID,
      "Official Concord server",
      {
        handle: "h3",
        assertion: { id: "a3" },
      },
    );
    await airspaceApi.revokeAllowlist(VALID_SERVER_ID, "  Audit complete  ", {
      handle: "h4",
      assertion: { id: "a4" },
    });

    expect(seen).toHaveLength(6);
    expect(seen[0]).toMatchObject({
      method: "GET",
      url: "http://localhost/admin/api/v1/directory/servers?q=Flight&status=allowlisted&limit=10",
    });
    expect(seen[1]).toMatchObject({
      method: "POST",
      body: { action: "allowlist_grant", server_id: VALID_SERVER_ID },
    });
    expect(seen[4]).toMatchObject({
      method: "POST",
      body: {
        reason: "Official Concord server",
        stepup: { handle: "h3", assertion: { id: "a3" } },
      },
    });
    expect(seen[5]).toMatchObject({
      method: "POST",
      body: {
        reason: "Audit complete",
        stepup: { handle: "h4", assertion: { id: "a4" } },
      },
    });
  });

  it("maps HTTP errors and malformed JSON cleanly", async () => {
    server.use(
      http.post(
        `/admin/api/v1/directory/servers/${VALID_SERVER_ID}/delist`,
        () =>
          HttpResponse.json(
            { error: "reason_too_short" },
            { status: 400, headers: { "Retry-After": "15" } },
          ),
      ),
      http.get(
        "/admin/api/v1/directory/servers",
        () => new HttpResponse("not-json", { status: 200 }),
        { once: true },
      ),
      http.get("/admin/api/v1/directory/servers", () => HttpResponse.error(), {
        once: true,
      }),
    );

    await expect(
      airspaceApi.delistServer(VALID_SERVER_ID, "bad", {
        handle: "h",
        assertion: {},
      }),
    ).rejects.toMatchObject({
      name: "ApiError",
      status: 400,
      retryAfter: 15,
      code: "reason_too_short",
    });

    await expect(airspaceApi.listServers({})).rejects.toBeInstanceOf(
      ApiContractError,
    );
    await expect(airspaceApi.listServers({})).rejects.toBeInstanceOf(ApiError);
  });
});
