import { ApiContractError, ApiError, retryAfter } from "./api";

export const AIRSPACE_STATUS_FILTERS = [
  "all",
  "listed",
  "delisted",
  "unlisted",
  "allowlisted",
] as const;
export type AirspaceStatusFilter = (typeof AIRSPACE_STATUS_FILTERS)[number];

export interface AirspaceServer {
  server_id: string;
  server_name: string;
  member_count: number;
  is_listed: boolean;
  is_delisted: boolean;
  effective_nsfw: boolean;
  is_adults_only: boolean;
  primary_language: string;
  tags: string[];
  keywords: string[];
  description: string;
  listed_at: string | null;
  delisted_at: string | null;
  delisted_reason: string | null;
  updated_at: string | null;
  is_brand_allowlisted: boolean;
  brand_allowlist_reason: string | null;
  brand_allowlisted_at: string | null;
}

export interface AirspaceListResponse {
  servers: AirspaceServer[];
}

export interface AirspaceStepUpChallenge {
  handle: string;
  publicKey: unknown;
}

export interface AirspaceStepUpProof {
  handle: string;
  assertion: unknown;
}

export interface AirspaceDelistResult {
  server_id: string;
  is_listed: false;
  delisted_at: string;
  delisted_reason: string;
}

export interface AirspaceReinstateResult {
  server_id: string;
  reinstated: true;
}

export interface AirspaceAllowlistGrantResult {
  server_id: string;
  is_brand_allowlisted: true;
  brand_allowlist_reason: string;
  brand_allowlisted_at: string;
}

export interface AirspaceAllowlistRevokeResult {
  server_id: string;
  revoked: true;
  unlisted: boolean;
  vanity_cleared: boolean;
  tag_cleared: boolean;
}

export type AirspaceModerationAction =
  "delist" | "reinstate" | "allowlist_grant" | "allowlist_revoke";

export const MAX_AIRSPACE_SERVERS = 50;
export const MAX_AIRSPACE_TAGS = 5;
export const MAX_AIRSPACE_KEYWORDS = 4;
export const MIN_DELIST_REASON_LENGTH = 5;
export const MAX_DELIST_REASON_LENGTH = 500;

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UTC_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

const SERVER_KEYS = [
  "server_id",
  "server_name",
  "member_count",
  "is_listed",
  "is_delisted",
  "effective_nsfw",
  "is_adults_only",
  "primary_language",
  "tags",
  "keywords",
  "description",
  "listed_at",
  "delisted_at",
  "delisted_reason",
  "updated_at",
  "is_brand_allowlisted",
  "brand_allowlist_reason",
  "brand_allowlisted_at",
] as const;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function ensure(condition: boolean): asserts condition {
  if (!condition) throw new ApiContractError();
}

function ensureExactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
): void {
  const keys = Object.keys(value);
  const expectedSet = new Set(expected);
  ensure(
    keys.length === expected.length && keys.every((k) => expectedSet.has(k)),
  );
}

function ensureTime(value: unknown): string {
  ensure(
    typeof value === "string" &&
      UTC_TIME.test(value) &&
      !Number.isNaN(Date.parse(value)),
  );
  return value;
}

function ensureOptionalTime(value: unknown): string | null {
  if (value === null) return null;
  return ensureTime(value);
}

function ensureOptionalString(value: unknown): string | null {
  if (value === null) return null;
  ensure(typeof value === "string");
  return value;
}

function ensureStringList(value: unknown, maxLen: number): string[] {
  ensure(Array.isArray(value) && value.length <= maxLen);
  return value.map((item) => {
    ensure(typeof item === "string");
    return item;
  });
}

export function parseAirspaceServer(value: unknown): AirspaceServer {
  ensure(isRecord(value));
  ensureExactKeys(value, SERVER_KEYS);
  ensure(
    typeof value.server_id === "string" && UUID_PATTERN.test(value.server_id),
  );
  ensure(typeof value.server_name === "string");
  ensure(
    typeof value.member_count === "number" &&
      Number.isSafeInteger(value.member_count) &&
      value.member_count >= 0,
  );
  ensure(typeof value.is_listed === "boolean");
  ensure(typeof value.is_delisted === "boolean");
  ensure(!(value.is_listed && value.is_delisted));
  ensure(typeof value.effective_nsfw === "boolean");
  ensure(typeof value.is_adults_only === "boolean");
  ensure(typeof value.primary_language === "string");
  ensure(typeof value.description === "string");
  ensure(typeof value.is_brand_allowlisted === "boolean");

  return {
    server_id: value.server_id,
    server_name: value.server_name,
    member_count: value.member_count,
    is_listed: value.is_listed,
    is_delisted: value.is_delisted,
    effective_nsfw: value.effective_nsfw,
    is_adults_only: value.is_adults_only,
    primary_language: value.primary_language,
    tags: ensureStringList(value.tags, MAX_AIRSPACE_TAGS),
    keywords: ensureStringList(value.keywords, MAX_AIRSPACE_KEYWORDS),
    description: value.description,
    listed_at: ensureOptionalTime(value.listed_at),
    delisted_at: ensureOptionalTime(value.delisted_at),
    delisted_reason: ensureOptionalString(value.delisted_reason),
    updated_at: ensureOptionalTime(value.updated_at),
    is_brand_allowlisted: value.is_brand_allowlisted,
    brand_allowlist_reason: ensureOptionalString(value.brand_allowlist_reason),
    brand_allowlisted_at: ensureOptionalTime(value.brand_allowlisted_at),
  };
}

export function parseAirspaceList(value: unknown): AirspaceListResponse {
  ensure(isRecord(value));
  ensureExactKeys(value, ["servers"]);
  ensure(
    Array.isArray(value.servers) &&
      value.servers.length <= MAX_AIRSPACE_SERVERS,
  );
  return {
    servers: value.servers.map(parseAirspaceServer),
  };
}

export function parseAirspaceStepUpChallenge(
  value: unknown,
): AirspaceStepUpChallenge {
  ensure(isRecord(value));
  ensureExactKeys(value, ["handle", "publicKey"]);
  ensure(typeof value.handle === "string" && value.handle.length > 0);
  ensure(isRecord(value.publicKey));
  return {
    handle: value.handle,
    publicKey: value.publicKey,
  };
}

export function parseAirspaceDelistResult(
  value: unknown,
): AirspaceDelistResult {
  ensure(isRecord(value));
  ensureExactKeys(value, [
    "server_id",
    "is_listed",
    "delisted_at",
    "delisted_reason",
  ]);
  ensure(
    typeof value.server_id === "string" && UUID_PATTERN.test(value.server_id),
  );
  ensure(value.is_listed === false);
  const delistedAt = ensureTime(value.delisted_at);
  ensure(
    typeof value.delisted_reason === "string" &&
      value.delisted_reason.length > 0,
  );
  return {
    server_id: value.server_id,
    is_listed: false,
    delisted_at: delistedAt,
    delisted_reason: value.delisted_reason,
  };
}

export function parseAirspaceReinstateResult(
  value: unknown,
): AirspaceReinstateResult {
  ensure(isRecord(value));
  ensureExactKeys(value, ["server_id", "reinstated"]);
  ensure(
    typeof value.server_id === "string" && UUID_PATTERN.test(value.server_id),
  );
  ensure(value.reinstated === true);
  return {
    server_id: value.server_id,
    reinstated: true,
  };
}

export function parseAirspaceAllowlistGrantResult(
  value: unknown,
): AirspaceAllowlistGrantResult {
  ensure(isRecord(value));
  ensureExactKeys(value, [
    "server_id",
    "is_brand_allowlisted",
    "brand_allowlist_reason",
    "brand_allowlisted_at",
  ]);
  ensure(
    typeof value.server_id === "string" && UUID_PATTERN.test(value.server_id),
  );
  ensure(value.is_brand_allowlisted === true);
  ensure(
    typeof value.brand_allowlist_reason === "string" &&
      value.brand_allowlist_reason.length > 0,
  );
  const allowlistedAt = ensureTime(value.brand_allowlisted_at);
  return {
    server_id: value.server_id,
    is_brand_allowlisted: true,
    brand_allowlist_reason: value.brand_allowlist_reason,
    brand_allowlisted_at: allowlistedAt,
  };
}

export function parseAirspaceAllowlistRevokeResult(
  value: unknown,
): AirspaceAllowlistRevokeResult {
  ensure(isRecord(value));
  ensureExactKeys(value, [
    "server_id",
    "revoked",
    "unlisted",
    "vanity_cleared",
    "tag_cleared",
  ]);
  ensure(
    typeof value.server_id === "string" && UUID_PATTERN.test(value.server_id),
  );
  ensure(value.revoked === true);
  ensure(typeof value.unlisted === "boolean");
  ensure(typeof value.vanity_cleared === "boolean");
  ensure(typeof value.tag_cleared === "boolean");
  return {
    server_id: value.server_id,
    revoked: true,
    unlisted: value.unlisted,
    vanity_cleared: value.vanity_cleared,
    tag_cleared: value.tag_cleared,
  };
}

async function errorCode(response: Response): Promise<string | null> {
  try {
    const body: unknown = await response.json();
    if (isRecord(body) && typeof body.error === "string") {
      return body.error;
    }
  } catch {
    // Ignore malformed error body.
  }
  return null;
}

async function requestJson<T>(
  path: string,
  parser: (value: unknown) => T,
  init: { body?: unknown; method?: "GET" | "POST"; signal?: AbortSignal } = {},
): Promise<T> {
  const headers = new Headers();
  let body: string | undefined;
  if (init.body !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(init.body);
  }
  let response: Response;
  try {
    response = await fetch(path, {
      method: init.method ?? (init.body === undefined ? "GET" : "POST"),
      credentials: "same-origin",
      headers,
      body,
      signal: init.signal,
    });
  } catch {
    throw new ApiError(0, null);
  }
  if (!response.ok) {
    throw new ApiError(
      response.status,
      retryAfter(response.headers.get("Retry-After")),
      await errorCode(response),
    );
  }
  let parsed: unknown;
  try {
    parsed = await response.json();
  } catch {
    throw new ApiContractError();
  }
  return parser(parsed);
}

export const airspaceApi = {
  listServers(
    params: { q?: string; status?: AirspaceStatusFilter; limit?: number },
    signal?: AbortSignal,
  ): Promise<AirspaceListResponse> {
    const query = new URLSearchParams();
    if (params.q && params.q.trim().length > 0) {
      query.set("q", params.q.trim());
    }
    if (params.status && params.status !== "all") {
      query.set("status", params.status);
    }
    if (params.limit !== undefined) {
      query.set("limit", String(params.limit));
    }
    const qs = query.toString();
    const path = qs
      ? `/admin/api/v1/directory/servers?${qs}`
      : "/admin/api/v1/directory/servers";
    return requestJson(path, parseAirspaceList, { signal });
  },

  beginStepUp(
    action: AirspaceModerationAction,
    serverId: string,
    signal?: AbortSignal,
  ): Promise<AirspaceStepUpChallenge> {
    return requestJson(
      "/admin/api/v1/directory/stepup",
      parseAirspaceStepUpChallenge,
      {
        body: { action, server_id: serverId },
        method: "POST",
        signal,
      },
    );
  },

  delistServer(
    serverId: string,
    reason: string,
    stepup: AirspaceStepUpProof,
    signal?: AbortSignal,
  ): Promise<AirspaceDelistResult> {
    return requestJson(
      `/admin/api/v1/directory/servers/${encodeURIComponent(serverId)}/delist`,
      parseAirspaceDelistResult,
      {
        body: { reason, stepup },
        method: "POST",
        signal,
      },
    );
  },

  reinstateServer(
    serverId: string,
    reason: string,
    stepup: AirspaceStepUpProof,
    signal?: AbortSignal,
  ): Promise<AirspaceReinstateResult> {
    const trimmed = reason.trim();
    return requestJson(
      `/admin/api/v1/directory/servers/${encodeURIComponent(serverId)}/reinstate`,
      parseAirspaceReinstateResult,
      {
        body: trimmed.length > 0 ? { reason: trimmed, stepup } : { stepup },
        method: "POST",
        signal,
      },
    );
  },

  grantAllowlist(
    serverId: string,
    reason: string,
    stepup: AirspaceStepUpProof,
    signal?: AbortSignal,
  ): Promise<AirspaceAllowlistGrantResult> {
    return requestJson(
      `/admin/api/v1/directory/servers/${encodeURIComponent(serverId)}/allowlist`,
      parseAirspaceAllowlistGrantResult,
      {
        body: { reason, stepup },
        method: "POST",
        signal,
      },
    );
  },

  revokeAllowlist(
    serverId: string,
    reason: string,
    stepup: AirspaceStepUpProof,
    signal?: AbortSignal,
  ): Promise<AirspaceAllowlistRevokeResult> {
    const trimmed = reason.trim();
    return requestJson(
      `/admin/api/v1/directory/servers/${encodeURIComponent(serverId)}/allowlist/revoke`,
      parseAirspaceAllowlistRevokeResult,
      {
        body: trimmed.length > 0 ? { reason: trimmed, stepup } : { stepup },
        method: "POST",
        signal,
      },
    );
  },
};
