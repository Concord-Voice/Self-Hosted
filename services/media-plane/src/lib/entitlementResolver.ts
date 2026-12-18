import { createHash, createHmac } from 'node:crypto';
import type { MediaEntitlement } from './roomManager.js';
import { isCanonicalEnforcementUUID } from './enforcementCommand.js';
import { parseMediaEntitlements } from '../middleware/auth.js';

export const VOICE_ENTITLEMENTS_RESOLVE_PATH = '/api/v1/internal/voice/entitlements/resolve';
const VOICE_ENTITLEMENTS_RESOLVE_CONTEXT = 'concord/voice-entitlements-resolve/v1';
const VOICE_ENTITLEMENTS_RESOLVE_VERSION = 'v1';
const DEFAULT_RESOLVE_TIMEOUT_MS = 5_000;
const MAX_CHANNEL_IDS_PER_REQUEST = 16;

export interface ResolvedVoiceEntitlements {
  userTier: string;
  entitlementVersion: bigint;
  baseEntitlements: MediaEntitlement;
  channelEntitlements: Record<string, MediaEntitlement>;
}

export interface EntitlementResolver {
  resolve(
    userId: string,
    channelIds: readonly string[],
    signal?: AbortSignal
  ): Promise<ResolvedVoiceEntitlements>;
}

export interface ControlPlaneEntitlementResolverOptions {
  controlPlaneUrl: string;
  jwtSecret: string;
  nodeBootId: string;
  timeoutMs?: number;
  nowMs?: () => number;
  fetchImpl?: typeof fetch;
}

function toMediaEntitlement(raw: unknown): MediaEntitlement {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new TypeError('Invalid entitlement object in control-plane response');
  }
  const parsed = parseMediaEntitlements(raw);
  return {
    tier: parsed.userTier,
    allowedAudioTiers: parsed.allowedAudioTiers,
    minPtimeMs: parsed.minPtimeMs,
    maxManualBitrateBps: parsed.maxManualBitrateBps,
    cameraMaxBitrateBps: parsed.cameraMaxBitrateBps,
    screenMaxBitrateBps: parsed.screenMaxBitrateBps,
  };
}

function dedupeCanonicalChannelIds(channelIds: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const id of channelIds) {
    if (!isCanonicalEnforcementUUID(id) || seen.has(id)) continue;
    seen.add(id);
    out.push(id);
  }
  return out;
}

function chunkChannelIds(channelIds: readonly string[]): string[][] {
  if (channelIds.length === 0) return [[]];
  const batches: string[][] = [];
  for (let i = 0; i < channelIds.length; i += MAX_CHANNEL_IDS_PER_REQUEST) {
    batches.push(channelIds.slice(i, i + MAX_CHANNEL_IDS_PER_REQUEST));
  }
  return batches;
}

function parseResolveResponse(raw: unknown): ResolvedVoiceEntitlements {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new TypeError('Malformed voice entitlements resolve response');
  }
  const record = raw as Record<string, unknown>;
  if (typeof record.user_tier !== 'string' || record.user_tier.length === 0) {
    throw new TypeError('Missing user_tier in voice entitlements resolve response');
  }
  if (
    typeof record.entitlement_version !== 'string' ||
    !/^(0|[1-9]\d*)$/.test(record.entitlement_version)
  ) {
    throw new TypeError('Invalid entitlement_version in voice entitlements resolve response');
  }
  const baseEntitlements = toMediaEntitlement(record.base_entitlements);
  const channelEntitlements = Object.create(null) as Record<string, MediaEntitlement>;
  if (record.channel_entitlements !== undefined) {
    if (
      typeof record.channel_entitlements !== 'object' ||
      record.channel_entitlements === null ||
      Array.isArray(record.channel_entitlements)
    ) {
      throw new TypeError('Invalid channel_entitlements in voice entitlements resolve response');
    }
    for (const [channelId, entRaw] of Object.entries(
      record.channel_entitlements as Record<string, unknown>
    )) {
      if (!isCanonicalEnforcementUUID(channelId)) {
        throw new TypeError('Invalid channelId in voice entitlements resolve response');
      }
      channelEntitlements[channelId] = toMediaEntitlement(entRaw);
    }
  }
  return {
    userTier: record.user_tier,
    entitlementVersion: BigInt(record.entitlement_version),
    baseEntitlements,
    channelEntitlements,
  };
}

function stripTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url[end - 1] === '/') end--;
  return url.slice(0, end);
}

export class ControlPlaneEntitlementResolver implements EntitlementResolver {
  private readonly url: string;
  private readonly hmacKey: Buffer;
  private readonly nodeBootId: string;
  private readonly timeoutMs: number;
  private readonly nowMs: () => number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ControlPlaneEntitlementResolverOptions) {
    if (!options.jwtSecret) {
      throw new Error('ControlPlaneEntitlementResolver requires non-empty jwtSecret');
    }
    if (!isCanonicalEnforcementUUID(options.nodeBootId)) {
      throw new Error('ControlPlaneEntitlementResolver requires canonical UUID nodeBootId');
    }
    const base = stripTrailingSlashes(options.controlPlaneUrl);
    this.url = `${base}${VOICE_ENTITLEMENTS_RESOLVE_PATH}`;
    this.hmacKey = createHmac('sha256', options.jwtSecret)
      .update(VOICE_ENTITLEMENTS_RESOLVE_CONTEXT)
      .digest();
    const timeoutMs = options.timeoutMs ?? DEFAULT_RESOLVE_TIMEOUT_MS;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new Error('ControlPlaneEntitlementResolver requires positive finite timeoutMs');
    }
    this.nodeBootId = options.nodeBootId;
    this.timeoutMs = timeoutMs;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async resolve(
    userId: string,
    channelIds: readonly string[],
    signal?: AbortSignal
  ): Promise<ResolvedVoiceEntitlements> {
    if (!isCanonicalEnforcementUUID(userId)) {
      throw new Error('Invalid canonical userId for entitlement resolve');
    }
    const batches = chunkChannelIds(dedupeCanonicalChannelIds(channelIds));
    const maxAttempts = batches.length > 1 ? 2 : 1;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const merged = await this.resolveAllBatches(userId, batches, signal);
      if (merged) return merged;
    }
    throw new Error('Entitlement version skewed across resolve batches');
  }

  private async resolveAllBatches(
    userId: string,
    batches: readonly (readonly string[])[],
    signal?: AbortSignal
  ): Promise<ResolvedVoiceEntitlements | undefined> {
    let merged: ResolvedVoiceEntitlements | undefined;
    for (const batch of batches) {
      const part = await this.resolveBatch(userId, batch, signal);
      if (!merged) {
        merged = part;
        continue;
      }
      if (part.entitlementVersion !== merged.entitlementVersion) {
        return undefined;
      }
      Object.assign(merged.channelEntitlements, part.channelEntitlements);
    }
    return merged;
  }

  private async resolveBatch(
    userId: string,
    channelIds: readonly string[],
    signal?: AbortSignal
  ): Promise<ResolvedVoiceEntitlements> {
    const body = JSON.stringify(
      channelIds.length > 0 ? { user_id: userId, channel_ids: channelIds } : { user_id: userId }
    );
    const timestamp = String(Math.floor(this.nowMs() / 1_000));
    const bodyDigest = createHash('sha256').update(body, 'utf8').digest('hex');
    const proof = createHmac('sha256', this.hmacKey)
      .update(
        [
          VOICE_ENTITLEMENTS_RESOLVE_VERSION,
          timestamp,
          'POST',
          VOICE_ENTITLEMENTS_RESOLVE_PATH,
          this.nodeBootId,
          bodyDigest,
        ].join('\n')
      )
      .digest('hex');

    const timeoutSignal = AbortSignal.timeout(this.timeoutMs);
    const combinedSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;

    const response = await this.fetchImpl(this.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Concord-Voice-Entitlements-Timestamp': timestamp,
        'X-Concord-Voice-Enforcement-Node-Boot-ID': this.nodeBootId,
        'X-Concord-Voice-Entitlements-Proof': proof,
      },
      body,
      signal: combinedSignal,
    });

    if (response.status !== 200) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error(`Control-plane entitlement resolve failed with HTTP ${response.status}`);
    }
    const decoded: unknown = await response.json();
    return parseResolveResponse(decoded);
  }
}
