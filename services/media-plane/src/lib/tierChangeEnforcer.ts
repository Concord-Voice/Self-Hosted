import { createHmac, timingSafeEqual } from 'node:crypto';
import type { EntitlementResolver } from './entitlementResolver.js';
import { isCanonicalEnforcementUUID } from './enforcementCommand.js';
import {
  forceDisconnectUserSessions,
  type ForceDisconnectIO,
  type UserSessionsEvictionRoomManager,
} from './forceDisconnect.js';
import { logger } from './logger.js';
import type { MediaEntitlement, RoomManager } from './roomManager.js';
import type { EmitSecurityEvent } from './securityEvent.js';
import type { UserSocketIndex } from './userSocketIndex.js';

export const ENTITLEMENT_TIER_CHANGED_SUBJECT = 'entitlements.tier_changed';
export const ENTITLEMENT_TIER_CHANGED_MAX_BYTES = 1024;

const TIER_CHANGE_SCHEMA = 'concord.entitlement-tier-change';
const TIER_CHANGE_VERSION = 1;
const TIER_CHANGE_HMAC_PURPOSE = 'concord/entitlement-tier-change/v1';
const TIER_CHANGE_PROOF_VERSION = 'v1';
const MAX_CLOCK_SKEW_MS = 30_000;
const DEFAULT_WATERMARK_MAX_ENTRIES = 100_000;
const DEFAULT_WATERMARK_TTL_MS = 10 * 60_000;
const DEFAULT_RECONCILE_CONCURRENCY = 4;
const MAX_CONCURRENT_ENFORCEMENTS = 32;

export interface ParsedTierChangeEvent {
  userId: string;
  changeVersion: bigint;
  isDowngrade: boolean;
}

export interface TierChangeRoomManager extends UserSessionsEvictionRoomManager {
  getAllActiveUserIds: RoomManager['getAllActiveUserIds'];
  updateParticipantEntitlement: RoomManager['updateParticipantEntitlement'];
}

export interface TierChangeEnforcerOptions {
  jwtSecret: string;
  roomManager: TierChangeRoomManager;
  io: ForceDisconnectIO;
  userSocketIndex: UserSocketIndex;
  resolver: EntitlementResolver;
  emitSecurityEvent?: EmitSecurityEvent;
  nowMs?: () => number;
  reconcileConcurrency?: number;
}

export function deriveTierChangeHMACKey(jwtSecret: string): Buffer | undefined {
  if (!jwtSecret) return undefined;
  return createHmac('sha256', jwtSecret).update(TIER_CHANGE_HMAC_PURPOSE).digest();
}

function hasExactTierChangeEnvelopeShape(data: Record<string, unknown>): boolean {
  if (Object.keys(data).length !== 8) return false;
  if (data.schema !== TIER_CHANGE_SCHEMA || data.version !== TIER_CHANGE_VERSION) return false;
  if (typeof data.userId !== 'string' || !isCanonicalEnforcementUUID(data.userId)) return false;
  if (typeof data.changeVersion !== 'string' || !/^[1-9]\d*$/.test(data.changeVersion)) {
    return false;
  }
  if (typeof data.isDowngrade !== 'boolean') return false;
  if (typeof data.timestamp !== 'string' || !/^(0|[1-9]\d*)$/.test(data.timestamp)) return false;
  if (typeof data.nonce !== 'string' || !/^[0-9a-f]{64}$/.test(data.nonce)) return false;
  if (typeof data.proof !== 'string' || !/^[0-9a-f]{64}$/.test(data.proof)) return false;
  return true;
}

/**
 * Verifies an HMAC-signed `entitlements.tier_changed` NATS envelope.
 * Rejects unknown fields, stale timestamps (> ±30s), invalid formats, and forged proofs.
 */
export function verifyTierChangeEnvelope(
  hmacKey: Buffer | undefined,
  data: Record<string, unknown>,
  nowMs = Date.now()
): ParsedTierChangeEvent | undefined {
  if (!hmacKey || !hasExactTierChangeEnvelopeShape(data)) return undefined;

  const tsSeconds = Number(data.timestamp);
  if (!Number.isSafeInteger(tsSeconds) || Math.abs(nowMs - tsSeconds * 1_000) > MAX_CLOCK_SKEW_MS) {
    return undefined;
  }

  const userId = data.userId as string;
  const changeVersionStr = data.changeVersion as string;
  const isDowngrade = data.isDowngrade as boolean;
  const expected = createHmac('sha256', hmacKey)
    .update(
      [
        TIER_CHANGE_PROOF_VERSION,
        data.timestamp as string,
        TIER_CHANGE_SCHEMA,
        String(TIER_CHANGE_VERSION),
        userId,
        changeVersionStr,
        isDowngrade ? 'true' : 'false',
        data.nonce as string,
      ].join('\n')
    )
    .digest('hex');

  if (!timingSafeEqual(Buffer.from(data.proof as string, 'hex'), Buffer.from(expected, 'hex'))) {
    return undefined;
  }
  return {
    userId,
    changeVersion: BigInt(changeVersionStr),
    isDowngrade,
  };
}

interface WatermarkEntry {
  version: bigint;
  downgradeVersion: bigint;
  updatedAtMs: number;
}

/**
 * Bounded per-user monotonic version watermark. Tracks `downgradeVersion`
 * separately so an out-of-order downgrade arriving after a newer lateral
 * event still triggers revocation once.
 */
export class TierChangeWatermark {
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly entries = new Map<string, WatermarkEntry>();

  constructor(maxEntries = DEFAULT_WATERMARK_MAX_ENTRIES, ttlMs = DEFAULT_WATERMARK_TTL_MS) {
    this.maxEntries = maxEntries > 0 ? maxEntries : DEFAULT_WATERMARK_MAX_ENTRIES;
    this.ttlMs = ttlMs > 0 ? ttlMs : DEFAULT_WATERMARK_TTL_MS;
  }

  accept(userId: string, version: bigint, isDowngrade: boolean, nowMs = Date.now()): boolean {
    if (!userId || version <= 0n) return false;
    this.evictExpired(nowMs);
    const existing = this.entries.get(userId);
    if (!existing) {
      this.insert(userId, version, isDowngrade ? version : 0n, nowMs);
      return true;
    }
    return this.updateExisting(userId, existing, version, isDowngrade, nowMs);
  }

  private updateExisting(
    userId: string,
    existing: WatermarkEntry,
    version: bigint,
    isDowngrade: boolean,
    nowMs: number
  ): boolean {
    const newerVersion = version > existing.version;
    const newerDowngrade = isDowngrade && version > existing.downgradeVersion;
    if (!newerVersion && !newerDowngrade) return false;
    if (newerVersion) existing.version = version;
    if (newerDowngrade) existing.downgradeVersion = version;
    existing.updatedAtMs = nowMs;
    this.entries.delete(userId);
    this.entries.set(userId, existing);
    return true;
  }

  private insert(
    userId: string,
    version: bigint,
    downgradeVersion: bigint,
    nowMs: number
  ): void {
    while (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      this.entries.delete(oldestKey);
    }
    this.entries.set(userId, { version, downgradeVersion, updatedAtMs: nowMs });
  }

  private evictExpired(nowMs: number): void {
    for (const [key, entry] of this.entries) {
      if (nowMs - entry.updatedAtMs <= this.ttlMs) break;
      this.entries.delete(key);
    }
  }
}

interface JoinToken {
  invalidated: boolean;
}

/**
 * Synchronous fence spanning A1->A2 join authorization and room commit for
 * both channels and DMs. If a tier change arrives while a join is in flight,
 * post-commit reconciliation immediately re-checks and enforces fresh state.
 */
export class InFlightJoinFence {
  private readonly active = new Map<string, Set<JoinToken>>();

  constructor(private readonly onInvalidatedJoinCommitted: (userId: string) => void) {}

  beginJoin(userId: string): { finish: (committed: boolean) => void } {
    const token: JoinToken = { invalidated: false };
    let tokens = this.active.get(userId);
    if (!tokens) {
      tokens = new Set<JoinToken>();
      this.active.set(userId, tokens);
    }
    tokens.add(token);

    let finished = false;
    return {
      finish: (committed: boolean) => {
        if (finished) return;
        finished = true;
        const current = this.active.get(userId);
        if (current) {
          current.delete(token);
          if (current.size === 0) this.active.delete(userId);
        }
        if (committed && token.invalidated) {
          this.onInvalidatedJoinCommitted(userId);
        }
      },
    };
  }

  hasInFlightJoin(userId: string): boolean {
    return (this.active.get(userId)?.size ?? 0) > 0;
  }

  markInvalidated(userId: string): void {
    const tokens = this.active.get(userId);
    if (!tokens) return;
    for (const token of tokens) {
      token.invalidated = true;
    }
  }

  markInvalidatedAll(): void {
    for (const tokens of this.active.values()) {
      for (const token of tokens) {
        token.invalidated = true;
      }
    }
  }

  getInFlightUserIds(): string[] {
    return [...this.active.keys()];
  }
}

/** Returns true if moving `current` -> `next` reduces any media entitlement cap. */
export function isEntitlementTightened(
  current: MediaEntitlement,
  next: MediaEntitlement
): boolean {
  if (current.tier === 'premium' && next.tier !== 'premium') return true;
  if (next.minPtimeMs > current.minPtimeMs) return true;
  if (next.maxManualBitrateBps < current.maxManualBitrateBps) return true;
  if (next.cameraMaxBitrateBps < current.cameraMaxBitrateBps) return true;
  if (next.screenMaxBitrateBps < current.screenMaxBitrateBps) return true;
  const nextTiers = new Set(next.allowedAudioTiers);
  for (const tier of current.allowedAudioTiers) {
    if (!nextTiers.has(tier)) return true;
  }
  return false;
}

/**
 * Coordinates cross-replica `entitlements.tier_changed` enforcement on the
 * media plane: fails closed (disconnects with `'access_revoked'`) on downgrade
 * or resolver errors, upgrades capabilities in place, closes A1->A2 join races
 * via `InFlightJoinFence`, and reconciles active users after NATS reconnect.
 */
export class TierChangeEnforcer {
  private readonly hmacKey: Buffer | undefined;
  private readonly roomManager: TierChangeRoomManager;
  private readonly io: ForceDisconnectIO;
  private readonly userSocketIndex: UserSocketIndex;
  private readonly resolver: EntitlementResolver;
  private readonly emitSecurityEvent?: EmitSecurityEvent;
  private readonly nowMs: () => number;
  private readonly reconcileConcurrency: number;
  private readonly watermark = new TierChangeWatermark();
  private readonly userQueues = new Map<string, Promise<void>>();
  private readonly joinFence: InFlightJoinFence;
  private reconcileAbort?: AbortController;
  private closed = false;
  private inFlightSlots = 0;
  private readonly slotWaiters: Array<() => void> = [];

  constructor(options: TierChangeEnforcerOptions) {
    this.hmacKey = deriveTierChangeHMACKey(options.jwtSecret);
    this.roomManager = options.roomManager;
    this.io = options.io;
    this.userSocketIndex = options.userSocketIndex;
    this.resolver = options.resolver;
    this.emitSecurityEvent = options.emitSecurityEvent;
    this.nowMs = options.nowMs ?? (() => Date.now());
    const rawConcurrency = options.reconcileConcurrency ?? DEFAULT_RECONCILE_CONCURRENCY;
    this.reconcileConcurrency =
      Number.isFinite(rawConcurrency) && rawConcurrency >= 1
        ? Math.floor(rawConcurrency)
        : DEFAULT_RECONCILE_CONCURRENCY;
    this.joinFence = new InFlightJoinFence((userId) => {
      void this.enqueueUser(userId, (signal) => this.enforceUser(userId, true, signal));
    });
  }

  private observeSecurityEvent(event: Parameters<EmitSecurityEvent>[0]): void {
    try {
      this.emitSecurityEvent?.(event);
    } catch {
      // Telemetry failures never abort entitlement enforcement.
    }
  }

  beginJoin(userId: string): { finish: (committed: boolean) => void } {
    return this.joinFence.beginJoin(userId);
  }

  async handleEnvelope(data: Record<string, unknown>): Promise<void> {
    if (this.closed) return;
    const now = this.nowMs();
    const parsed = verifyTierChangeEnvelope(this.hmacKey, data, now);
    if (!parsed) {
      this.observeSecurityEvent({
        eventType: 'media_integrity',
        outcome: 'denied',
        severity: 'medium',
        reasonCode: 'media_schema_rejected',
      });
      logger.warn('Rejected invalid entitlements.tier_changed envelope');
      return;
    }

    if (!this.isUserRelevantToNode(parsed.userId)) {
      this.watermark.accept(parsed.userId, parsed.changeVersion, parsed.isDowngrade, now);
      return;
    }

    this.joinFence.markInvalidated(parsed.userId);
    if (!this.watermark.accept(parsed.userId, parsed.changeVersion, parsed.isDowngrade, now)) {
      return;
    }

    // Decouple NATS ingestion from slow HTTP resolution/teardown so buffered
    // events do not exceed MaxClockSkew behind a single slow user.
    void this.enqueueUser(parsed.userId, (signal) =>
      this.enforceUser(parsed.userId, parsed.isDowngrade, signal)
    ).catch((error) => {
      logger.error('Unhandled tier-change enforcement failure', {
        userId: parsed.userId,
        error,
      });
    });
  }

  /** Awaits all currently queued per-user enforcement tasks (useful in tests/shutdown). */
  async flush(): Promise<void> {
    await Promise.allSettled([...this.userQueues.values()]);
  }

  async reconcileActiveUsers(): Promise<void> {
    if (this.closed) return;
    this.reconcileAbort?.abort();
    const controller = new AbortController();
    this.reconcileAbort = controller;

    this.joinFence.markInvalidatedAll();
    const activeUsers = new Set<string>([
      ...this.roomManager.getAllActiveUserIds(),
      ...this.userSocketIndex.getActiveUserIds(),
      ...this.joinFence.getInFlightUserIds(),
    ]);
    const queue = [...activeUsers];
    const workerCount = Math.min(this.reconcileConcurrency, queue.length);
    if (workerCount === 0) return;

    const runWorker = async (): Promise<void> => {
      while (!controller.signal.aborted && !this.closed) {
        const userId = queue.shift();
        if (!userId) return;
        await this.enqueueUser(userId, (sig) => this.enforceUser(userId, false, sig), controller.signal);
      }
    };

    await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  }

  close(): void {
    this.closed = true;
    this.reconcileAbort?.abort();
    while (this.slotWaiters.length > 0) {
      this.slotWaiters.shift()?.();
    }
  }

  private isUserRelevantToNode(userId: string): boolean {
    return (
      this.roomManager.getUserRooms(userId).length > 0 ||
      this.roomManager.getUserProvisionalRooms(userId).length > 0 ||
      this.userSocketIndex.getSockets(userId).size > 0 ||
      this.joinFence.hasInFlightJoin(userId)
    );
  }

  private async acquireEnforcementSlot(): Promise<void> {
    if (this.inFlightSlots < MAX_CONCURRENT_ENFORCEMENTS) {
      this.inFlightSlots += 1;
      return;
    }
    await new Promise<void>((resolve) => {
      this.slotWaiters.push(resolve);
    });
    this.inFlightSlots += 1;
  }

  private releaseEnforcementSlot(): void {
    this.inFlightSlots = Math.max(0, this.inFlightSlots - 1);
    const next = this.slotWaiters.shift();
    if (next) {
      next();
    }
  }

  private enqueueUser(
    userId: string,
    task: (signal?: AbortSignal) => Promise<void>,
    signal?: AbortSignal
  ): Promise<void> {
    const prev = this.userQueues.get(userId) ?? Promise.resolve();
    const next = prev
      .catch(() => undefined)
      .then(async () => {
        if (this.closed || signal?.aborted) return;
        await this.acquireEnforcementSlot();
        try {
          if (this.closed || signal?.aborted) return;
          await task(signal);
        } finally {
          this.releaseEnforcementSlot();
        }
      });
    this.userQueues.set(userId, next);
    const cleanup = () => {
      if (this.userQueues.get(userId) === next) {
        this.userQueues.delete(userId);
      }
    };
    next.then(cleanup, cleanup);
    return next;
  }

  private async enforceUser(
    userId: string,
    isDowngradeHint: boolean,
    signal?: AbortSignal
  ): Promise<void> {
    const admitted = this.roomManager.getUserRooms(userId);
    const provisional = this.roomManager.getUserProvisionalRooms(userId);
    const socketIds = this.userSocketIndex.getSockets(userId);
    if (admitted.length === 0 && provisional.length === 0 && socketIds.size === 0) {
      return;
    }

    let resolved;
    try {
      resolved = await this.resolver.resolve(
        userId,
        admitted.map((r) => r.roomId),
        signal
      );
    } catch (error) {
      if (this.closed || signal?.aborted) return;
      logger.warn('Entitlement resolve failed; failing closed for active user sessions', {
        userId,
        error,
      });
      await forceDisconnectUserSessions(
        this.roomManager,
        this.io,
        userId,
        this.emitSecurityEvent,
        socketIds
      );
      return;
    }

    if (this.shouldDisconnectUser(admitted, provisional, socketIds, isDowngradeHint, resolved)) {
      await forceDisconnectUserSessions(
        this.roomManager,
        this.io,
        userId,
        this.emitSecurityEvent,
        socketIds
      );
      return;
    }

    await this.applyUpgradedCapabilities(userId, admitted, socketIds, resolved);
  }

  private shouldDisconnectUser(
    admitted: ReadonlyArray<{ roomId: string; entitlement: MediaEntitlement }>,
    provisional: ReadonlyArray<{ roomId: string }>,
    socketIds: ReadonlySet<string>,
    isDowngradeHint: boolean,
    resolved: {
      userTier: string;
      baseEntitlements: MediaEntitlement;
      channelEntitlements: Record<string, MediaEntitlement>;
    }
  ): boolean {
    for (const room of admitted) {
      const target = resolved.channelEntitlements[room.roomId] ?? resolved.baseEntitlements;
      if (isEntitlementTightened(room.entitlement, target)) {
        return true;
      }
    }
    if (isDowngradeHint && provisional.length > 0 && resolved.userTier !== 'premium') {
      return true;
    }
    for (const socketId of socketIds) {
      const socket = this.io.sockets.sockets.get(socketId);
      const data = socket?.data as { tier?: unknown } | undefined;
      if (data?.tier === 'premium' && resolved.userTier !== 'premium') {
        return true;
      }
    }
    return false;
  }

  private async applyUpgradedCapabilities(
    userId: string,
    admitted: ReadonlyArray<{ roomId: string }>,
    socketIds: ReadonlySet<string>,
    resolved: {
      userTier: string;
      baseEntitlements: MediaEntitlement;
      channelEntitlements: Record<string, MediaEntitlement>;
    }
  ): Promise<void> {
    try {
      for (const room of admitted) {
        const next = resolved.channelEntitlements[room.roomId] ?? resolved.baseEntitlements;
        await this.roomManager.updateParticipantEntitlement(room.roomId, userId, next);
      }
      for (const socketId of socketIds) {
        const socket = this.io.sockets.sockets.get(socketId);
        const data = socket?.data as { tier?: unknown } | undefined;
        if (data) data.tier = resolved.userTier;
      }
    } catch (error) {
      logger.warn('Failed to update participant entitlements in-place; disconnecting user', {
        userId,
        error,
      });
      await forceDisconnectUserSessions(
        this.roomManager,
        this.io,
        userId,
        this.emitSecurityEvent,
        socketIds
      );
    }
  }
}
