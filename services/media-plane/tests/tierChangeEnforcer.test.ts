import { createHmac, randomBytes } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import type { EntitlementResolver, ResolvedVoiceEntitlements } from '../src/lib/entitlementResolver.js';
import {
  forceDisconnectUserSessions,
  type ForceDisconnectIO,
} from '../src/lib/forceDisconnect.js';
import { RoomManager, type MediaEntitlement } from '../src/lib/roomManager.js';
import {
  deriveTierChangeHMACKey,
  isEntitlementTightened,
  TierChangeEnforcer,
  TierChangeWatermark,
  verifyTierChangeEnvelope,
} from '../src/lib/tierChangeEnforcer.js';
import { UserSocketIndex } from '../src/lib/userSocketIndex.js';

const SECRET = randomBytes(32).toString('hex');
const USER_1 = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';
const USER_2 = '6ba7b812-9dad-11d1-80b4-00c04fd430c8';
const ROOM_1 = '6ba7b811-9dad-11d1-80b4-00c04fd430c8';
const DM_ROOM = '6ba7b813-9dad-11d1-80b4-00c04fd430c8';

const FREE_ENT: MediaEntitlement = {
  tier: 'free',
  allowedAudioTiers: ['minimum', 'low', 'moderate', 'standard'],
  minPtimeMs: 20,
  maxManualBitrateBps: 96_000,
  cameraMaxBitrateBps: 2_500_000,
  screenMaxBitrateBps: 4_000_000,
};

const PREMIUM_ENT: MediaEntitlement = {
  tier: 'premium',
  allowedAudioTiers: ['minimum', 'low', 'moderate', 'standard', 'high', 'hifi', 'studio'],
  minPtimeMs: 10,
  maxManualBitrateBps: 510_000,
  cameraMaxBitrateBps: 6_000_000,
  screenMaxBitrateBps: 10_000_000,
};

function signEnvelope(
  userId: string,
  changeVersion: string,
  isDowngrade: boolean,
  nowMs = 1_700_000_000_000,
  secret = SECRET
): Record<string, unknown> {
  const key = deriveTierChangeHMACKey(secret)!;
  const timestamp = String(Math.floor(nowMs / 1_000));
  const nonce = 'a'.repeat(64);
  const proof = createHmac('sha256', key)
    .update(
      [
        'v1',
        timestamp,
        'concord.entitlement-tier-change',
        '1',
        userId,
        changeVersion,
        isDowngrade ? 'true' : 'false',
        nonce,
      ].join('\n')
    )
    .digest('hex');
  return {
    schema: 'concord.entitlement-tier-change',
    version: 1,
    userId,
    changeVersion,
    isDowngrade,
    timestamp,
    nonce,
    proof,
  };
}

function createHarness(resolved: ResolvedVoiceEntitlements | Error) {
  const nowMs = 1_700_000_000_000;
  const userSocketIndex = new UserSocketIndex();
  const admitted = new Map<string, MediaEntitlement>();
  const provisional = new Set<string>();
  const emitted: Array<{ event: string; payload: unknown }> = [];
  const disconnected: string[] = [];
  const socketData: Record<string, unknown> = { userId: USER_1, roomId: ROOM_1 };

  const io: ForceDisconnectIO = {
    sockets: {
      sockets: new Map([
        [
          'sock-1',
          {
            emit: (event: string, payload: unknown) => {
              emitted.push({ event, payload });
            },
            disconnect: () => {
              disconnected.push('sock-1');
            },
            data: socketData,
          },
        ],
      ]),
      adapter: { rooms: new Map() },
    },
  };

  const leaveOrder: string[] = [];
  const roomManager = {
    getUserRooms: vi.fn((uid: string) =>
      uid === USER_1 && admitted.has(ROOM_1)
        ? [{ roomId: ROOM_1, socketId: 'sock-1', entitlement: admitted.get(ROOM_1)! }]
        : []
    ),
    getUserProvisionalRooms: vi.fn((uid: string) =>
      uid === USER_1 && provisional.has(ROOM_1) ? [{ roomId: ROOM_1, socketId: 'sock-1' }] : []
    ),
    getAllActiveUserIds: vi.fn(() => (admitted.size > 0 || provisional.size > 0 ? [USER_1] : [])),
    leaveRoomIfSocketOwned: vi.fn(async () => {
      leaveOrder.push('leave');
      admitted.delete(ROOM_1);
      return true;
    }),
    removeProvisionalParticipantForEnforcement: vi.fn(async () => {
      leaveOrder.push('removeProvisional');
      provisional.delete(ROOM_1);
      return true;
    }),
    awaitNativeTermination: vi.fn(async () => {
      leaveOrder.push('awaitNative');
    }),
    updateParticipantEntitlement: vi.fn(async (_roomId: string, _uid: string, next: MediaEntitlement) => {
      admitted.set(ROOM_1, next);
      return true;
    }),
  };

  const resolver: EntitlementResolver = {
    resolve: vi.fn(async () => {
      if (resolved instanceof Error) throw resolved;
      return resolved;
    }),
  };

  const securityEvents: unknown[] = [];
  const enforcer = new TierChangeEnforcer({
    jwtSecret: SECRET,
    roomManager,
    io,
    userSocketIndex,
    resolver,
    emitSecurityEvent: (e) => {
      securityEvents.push(e);
      return true;
    },
    nowMs: () => nowMs,
  });

  return {
    nowMs,
    socketData,
    userSocketIndex,
    admitted,
    provisional,
    emitted,
    disconnected,
    leaveOrder,
    roomManager,
    io,
    resolver,
    securityEvents,
    enforcer,
  };
}

describe('verifyTierChangeEnvelope & watermark & tightening', () => {
  it('verifies valid envelopes and rejects forged/stale/unknown-field envelopes', () => {
    const nowMs = 1_700_000_000_000;
    const key = deriveTierChangeHMACKey(SECRET);
    const valid = signEnvelope(USER_1, '5', true, nowMs);
    expect(verifyTierChangeEnvelope(key, valid, nowMs)).toEqual({
      userId: USER_1,
      changeVersion: 5n,
      isDowngrade: true,
    });

    expect(verifyTierChangeEnvelope(key, { ...valid, extra: 1 }, nowMs)).toBeUndefined();
    expect(verifyTierChangeEnvelope(key, valid, nowMs + 31_000)).toBeUndefined();
    expect(verifyTierChangeEnvelope(deriveTierChangeHMACKey('wrong'), valid, nowMs)).toBeUndefined();
    expect(verifyTierChangeEnvelope(key, { ...valid, changeVersion: '0' }, nowMs)).toBeUndefined();
    expect(verifyTierChangeEnvelope(key, { ...valid, schema: 'wrong' }, nowMs)).toBeUndefined();
    expect(verifyTierChangeEnvelope(key, { ...valid, userId: 'bad' }, nowMs)).toBeUndefined();
    expect(verifyTierChangeEnvelope(key, { ...valid, isDowngrade: 'true' }, nowMs)).toBeUndefined();
    expect(verifyTierChangeEnvelope(key, { ...valid, timestamp: 'bad' }, nowMs)).toBeUndefined();
    expect(verifyTierChangeEnvelope(key, { ...valid, nonce: 'short' }, nowMs)).toBeUndefined();
    expect(verifyTierChangeEnvelope(key, { ...valid, proof: 'short' }, nowMs)).toBeUndefined();
  });

  it('tracks downgradeVersion separately in TierChangeWatermark', () => {
    const wm = new TierChangeWatermark(2, 60_000);
    expect(wm.accept('', 1n, false, 1_000)).toBe(false);
    expect(wm.accept(USER_1, 0n, false, 1_000)).toBe(false);
    expect(wm.accept(USER_1, 10n, false, 1_000)).toBe(true);
    expect(wm.accept(USER_1, 9n, true, 1_000)).toBe(true);
    expect(wm.accept(USER_1, 9n, true, 1_000)).toBe(false);
    expect(wm.accept(USER_2, 1n, false, 1_000)).toBe(true);
    expect(wm.accept('third-user', 1n, false, 1_000)).toBe(true);
    expect(wm.accept(USER_1, 1n, false, 1_000)).toBe(true);
    // TTL expiration
    expect(wm.accept('third-user', 1n, false, 100_000)).toBe(true);
  });

  it('detects any tightened entitlement cap', () => {
    expect(isEntitlementTightened(PREMIUM_ENT, PREMIUM_ENT)).toBe(false);
    expect(isEntitlementTightened(FREE_ENT, PREMIUM_ENT)).toBe(false);
    expect(isEntitlementTightened(PREMIUM_ENT, FREE_ENT)).toBe(true);
    expect(isEntitlementTightened(PREMIUM_ENT, { ...PREMIUM_ENT, minPtimeMs: 20 })).toBe(true);
    expect(
      isEntitlementTightened(PREMIUM_ENT, { ...PREMIUM_ENT, maxManualBitrateBps: 100_000 })
    ).toBe(true);
    expect(
      isEntitlementTightened(PREMIUM_ENT, { ...PREMIUM_ENT, cameraMaxBitrateBps: 100_000 })
    ).toBe(true);
    expect(
      isEntitlementTightened(PREMIUM_ENT, { ...PREMIUM_ENT, screenMaxBitrateBps: 100_000 })
    ).toBe(true);
    expect(
      isEntitlementTightened(PREMIUM_ENT, { ...PREMIUM_ENT, allowedAudioTiers: ['standard'] })
    ).toBe(true);
  });
});

describe('TierChangeEnforcer', () => {
  it('emits media_integrity security event and ignores invalid envelopes', async () => {
    const h = createHarness({
      userTier: 'free',
      entitlementVersion: 1n,
      baseEntitlements: FREE_ENT,
      channelEntitlements: {},
    });
    await h.enforcer.handleEnvelope({ bad: true });
    expect(h.securityEvents).toHaveLength(1);
    expect(h.resolver.resolve).not.toHaveBeenCalled();
  });

  it('makes zero HTTP resolve calls for users not active on this node', async () => {
    const h = createHarness({
      userTier: 'free',
      entitlementVersion: 2n,
      baseEntitlements: FREE_ENT,
      channelEntitlements: {},
    });
    await h.enforcer.handleEnvelope(signEnvelope(USER_1, '2', true, h.nowMs));
    expect(h.resolver.resolve).not.toHaveBeenCalled();
  });

  it('fails closed with access_revoked on downgrade and preserves teardown order', async () => {
    const h = createHarness({
      userTier: 'free',
      entitlementVersion: 2n,
      baseEntitlements: FREE_ENT,
      channelEntitlements: { [ROOM_1]: FREE_ENT },
    });
    h.admitted.set(ROOM_1, PREMIUM_ENT);
    h.provisional.add(ROOM_1);
    h.userSocketIndex.add(USER_1, 'sock-1');

    await h.enforcer.handleEnvelope(signEnvelope(USER_1, '2', true, h.nowMs));
    await h.enforcer.flush();
    expect(h.leaveOrder).toEqual(['removeProvisional', 'leave', 'awaitNative', 'awaitNative']);
    expect(h.emitted).toEqual([
      { event: 'force-disconnect', payload: { channelId: ROOM_1, reason: 'access_revoked' } },
    ]);
    expect(h.disconnected).toEqual(['sock-1']);
  });

  it('disconnects idle premium sockets on downgrade and handles resolver/update errors fail-closed', async () => {
    const h = createHarness({
      userTier: 'free',
      entitlementVersion: 3n,
      baseEntitlements: FREE_ENT,
      channelEntitlements: {},
    });
    h.socketData.tier = 'premium';
    h.userSocketIndex.add(USER_1, 'sock-1');

    await h.enforcer.handleEnvelope(signEnvelope(USER_1, '3', true, h.nowMs));
    await h.enforcer.flush();
    expect(h.disconnected).toEqual(['sock-1']);

    const hErr = createHarness(new Error('control plane down'));
    hErr.admitted.set(ROOM_1, PREMIUM_ENT);
    hErr.userSocketIndex.add(USER_1, 'sock-1');
    await hErr.enforcer.handleEnvelope(signEnvelope(USER_1, '4', false, hErr.nowMs));
    await hErr.enforcer.flush();
    expect(hErr.disconnected).toEqual(['sock-1']);

    const hUpdateErr = createHarness({
      userTier: 'premium',
      entitlementVersion: 5n,
      baseEntitlements: PREMIUM_ENT,
      channelEntitlements: { [ROOM_1]: PREMIUM_ENT },
    });
    hUpdateErr.admitted.set(ROOM_1, FREE_ENT);
    hUpdateErr.userSocketIndex.add(USER_1, 'sock-1');
    hUpdateErr.roomManager.updateParticipantEntitlement.mockRejectedValueOnce(new Error('worker dead'));
    await hUpdateErr.enforcer.handleEnvelope(signEnvelope(USER_1, '5', false, hUpdateErr.nowMs));
    await hUpdateErr.enforcer.flush();
    expect(hUpdateErr.disconnected).toEqual(['sock-1']);
  });

  it('upgrades capabilities in place without disconnecting', async () => {
    const h = createHarness({
      userTier: 'premium',
      entitlementVersion: 4n,
      baseEntitlements: PREMIUM_ENT,
      channelEntitlements: { [ROOM_1]: PREMIUM_ENT },
    });
    h.admitted.set(ROOM_1, FREE_ENT);
    h.userSocketIndex.add(USER_1, 'sock-1');

    await h.enforcer.handleEnvelope(signEnvelope(USER_1, '4', false, h.nowMs));
    await h.enforcer.flush();
    expect(h.disconnected).toEqual([]);
    expect(h.roomManager.updateParticipantEntitlement).toHaveBeenCalledWith(
      ROOM_1,
      USER_1,
      PREMIUM_ENT
    );
    expect(h.admitted.get(ROOM_1)).toEqual(PREMIUM_ENT);
    expect(h.socketData.tier).toBe('premium');
  });

  it('uses the base entitlement for both a stale channel and a DM omitted by resolution', async () => {
    const h = createHarness({
      userTier: 'free',
      entitlementVersion: 6n,
      baseEntitlements: FREE_ENT,
      channelEntitlements: {},
    });
    h.admitted.set(ROOM_1, FREE_ENT);
    h.userSocketIndex.add(USER_1, 'sock-1');
    h.roomManager.getUserRooms.mockReturnValue([
      { roomId: ROOM_1, socketId: 'sock-1', entitlement: FREE_ENT },
      { roomId: DM_ROOM, socketId: 'sock-1', entitlement: FREE_ENT },
    ]);

    await h.enforcer.handleEnvelope(signEnvelope(USER_1, '6', false, h.nowMs));
    await h.enforcer.flush();

    expect(h.resolver.resolve).toHaveBeenCalledWith(
      USER_1,
      [ROOM_1, DM_ROOM],
      undefined
    );
    expect(h.roomManager.updateParticipantEntitlement).toHaveBeenNthCalledWith(
      1,
      ROOM_1,
      USER_1,
      FREE_ENT
    );
    expect(h.roomManager.updateParticipantEntitlement).toHaveBeenNthCalledWith(
      2,
      DM_ROOM,
      USER_1,
      FREE_ENT
    );
    expect(h.disconnected).toEqual([]);
  });

  it('closes A1->A2 join race via InFlightJoinFence', async () => {
    const h = createHarness({
      userTier: 'free',
      entitlementVersion: 5n,
      baseEntitlements: FREE_ENT,
      channelEntitlements: { [ROOM_1]: FREE_ENT },
    });
    const join = h.enforcer.beginJoin(USER_1);
    await h.enforcer.handleEnvelope(signEnvelope(USER_1, '5', true, h.nowMs));
    expect(h.disconnected).toEqual([]);

    h.admitted.set(ROOM_1, PREMIUM_ENT);
    h.userSocketIndex.add(USER_1, 'sock-1');
    join.finish(true);
    join.finish(true); // idempotent double finish

    await vi.waitFor(() => {
      expect(h.disconnected).toEqual(['sock-1']);
    });
  });

  it('reconciles active users with bounded concurrency and aborts superseded/closed sweeps', async () => {
    const userSocketIndex = new UserSocketIndex();
    const users = Array.from({ length: 6 }, (_, i) => {
      const hex = (0x10 + i).toString(16).padStart(2, '0');
      const uid = `6ba7b8${hex}-9dad-11d1-80b4-00c04fd430c8`;
      userSocketIndex.add(uid, `sock-${i}`);
      return uid;
    });
    let active = 0;
    let maxActive = 0;
    const resolver: EntitlementResolver = {
      resolve: vi.fn(async () => {
        active++;
        maxActive = Math.max(maxActive, active);
        await new Promise((r) => setTimeout(r, 15));
        active--;
        return {
          userTier: 'free',
          entitlementVersion: 1n,
          baseEntitlements: FREE_ENT,
          channelEntitlements: {},
        };
      }),
    };
    const io: ForceDisconnectIO = {
      sockets: {
        sockets: new Map(
          users.map((uid, i) => [
            `sock-${i}`,
            { emit: vi.fn(), disconnect: vi.fn(), data: { userId: uid } },
          ])
        ),
        adapter: { rooms: new Map() },
      },
    };
    const roomManager = {
      getUserRooms: () => [],
      getUserProvisionalRooms: () => [],
      getAllActiveUserIds: () => [],
      leaveRoomIfSocketOwned: async () => false,
      removeProvisionalParticipantForEnforcement: async () => false,
      awaitNativeTermination: async () => undefined,
      updateParticipantEntitlement: async () => false,
    };
    const enforcer = new TierChangeEnforcer({
      jwtSecret: SECRET,
      roomManager,
      io,
      userSocketIndex,
      resolver,
      reconcileConcurrency: 4,
    });

    await enforcer.reconcileActiveUsers();
    expect(maxActive).toBeLessThanOrEqual(4);
    expect(resolver.resolve).toHaveBeenCalledTimes(6);

    enforcer.close();
    await enforcer.reconcileActiveUsers();
    expect(resolver.resolve).toHaveBeenCalledTimes(6);
  });

  it('forceDisconnectUserSessions is idempotent when user has no sessions', async () => {
    const h = createHarness({
      userTier: 'free',
      entitlementVersion: 1n,
      baseEntitlements: FREE_ENT,
      channelEntitlements: {},
    });
    const res = await forceDisconnectUserSessions(h.roomManager, h.io, USER_2);
    expect(res).toEqual({ evictedRooms: 0, disconnectedSockets: 0 });
  });

  it('RoomManager helpers track admitted/provisional rooms and update entitlements', async () => {
    const rm = new RoomManager({} as never);
    expect(rm.getUserRooms(USER_1)).toEqual([]);
    expect(rm.getUserProvisionalRooms(USER_1)).toEqual([]);
    expect(rm.getAllActiveUserIds()).toEqual([]);
    expect(await rm.updateParticipantEntitlement(ROOM_1, USER_1, PREMIUM_ENT)).toBe(false);

    const setMaxIncomingBitrate = vi.fn(async () => undefined);
    const roomsMap = (rm as unknown as { rooms: Map<string, unknown> }).rooms;
    roomsMap.set(ROOM_1, {
      participants: new Map([
        [
          USER_1,
          {
            userId: USER_1,
            socketId: 'sock-1',
            tier: 'free',
            allowedAudioTiers: ['standard'],
            minPtimeMs: 20,
            maxManualBitrateBps: 96_000,
            cameraMaxBitrateBps: 2_500_000,
            screenMaxBitrateBps: 4_000_000,
            sendTransport: { id: 't1', closed: false, setMaxIncomingBitrate },
          },
        ],
      ]),
      pendingDMParticipants: new Map([
        [USER_2, { participant: { socketId: 'sock-2', voiceEnforcementSessionGeneration: 'gen-2' } }],
      ]),
      pendingChannelParticipants: new Map([
        [USER_1, { socketId: 'sock-3', voiceEnforcementSessionGeneration: 'gen-3' }],
      ]),
    });

    expect(rm.getUserRooms(USER_1)).toHaveLength(1);
    expect(rm.getUserProvisionalRooms(USER_1)).toHaveLength(1);
    expect(rm.getUserProvisionalRooms(USER_2)).toHaveLength(1);
    expect(rm.getAllActiveUserIds().sort()).toEqual([USER_1, USER_2]);
    expect(await rm.updateParticipantEntitlement(ROOM_1, USER_1, PREMIUM_ENT)).toBe(true);
    expect(setMaxIncomingBitrate).toHaveBeenCalledTimes(1);

    // Transport closes mid-update -> returns false cleanly instead of throwing
    const roomObj = roomsMap.get(ROOM_1) as { participants: Map<string, { sendTransport: { closed: boolean } }> };
    setMaxIncomingBitrate.mockImplementationOnce(async () => {
      roomObj.participants.get(USER_1)!.sendTransport.closed = true;
      throw new Error('transport closed');
    });
    expect(await rm.updateParticipantEntitlement(ROOM_1, USER_1, FREE_ENT)).toBe(false);
  });

  it('forceDisconnectUserSessions isolates awaitNativeTermination, socket, and telemetry errors', async () => {
    const h = createHarness({
      userTier: 'free',
      entitlementVersion: 1n,
      baseEntitlements: FREE_ENT,
      channelEntitlements: {},
    });
    h.admitted.set(ROOM_1, PREMIUM_ENT);
    h.roomManager.awaitNativeTermination.mockRejectedValueOnce(new Error('native timeout'));
    h.io.sockets.sockets.set('sock-2', {
      emit: () => {
        throw new Error('socket emit failed');
      },
      disconnect: vi.fn(),
      data: { userId: USER_1, roomId: ROOM_1 },
    });

    const res = await forceDisconnectUserSessions(
      h.roomManager,
      h.io,
      USER_1,
      () => {
        throw new Error('telemetry sink down');
      }
    );
    expect(res.evictedRooms).toBe(1);
    expect(res.disconnectedSockets).toBe(1);
    expect(h.disconnected).toEqual(['sock-1']);
  });

  it('UserSocketIndex.getSockets returns an isolated snapshot', () => {
    const idx = new UserSocketIndex();
    idx.add(USER_1, 'sock-a');
    const snap = idx.getSockets(USER_1);
    idx.add(USER_1, 'sock-b');
    expect([...snap]).toEqual(['sock-a']);
  });
});
