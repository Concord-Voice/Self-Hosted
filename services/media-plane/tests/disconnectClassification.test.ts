import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import {
  createMockProducer,
  createMockRouter,
  createMockTransport,
  createMockWorker,
  createRtpCapabilities,
  createRtpParameters,
} from './mocks/mediasoup.js';
import './mocks/logger.js';

vi.mock('mediasoup', () => ({
  createWorker: vi.fn(),
}));

vi.mock('@/config/index.js', () => ({
  config: {
    jwtSecret: 'disconnect-classification-test-secret',
    controlPlaneUrl: 'http://control-plane.test',
    freeVideoPublisherCap: 8,
    freeScreenProducerCap: 1,
    freeAudioLastN: 8,
    audioLastNHoldMs: 2500,
    mediasoup: {
      webRtcTransport: {
        enableUdp: true,
        enableTcp: false,
        preferUdp: true,
        initialAvailableOutgoingBitrate: 1_000_000,
        maxIncomingBitrate: 50_000_000,
      },
    },
    audioLevelObserver: {
      maxEntries: 1,
      threshold: -60,
      interval: 300,
    },
  },
}));

import {
  classifySocketDisconnectReason,
  isForcedDisconnectForSocketData,
} from '../src/lib/disconnectClassification.js';
import {
  RoomManager,
  SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION,
  type RoomEvent,
} from '../src/lib/roomManager.js';
import {
  createCredentialEpochEjectionAckHandler,
  createVoiceEnforcementSessionEjectionHandler,
  handleForceDisconnect,
  type ForceDisconnectIO,
  type VoiceEnforcementSessionRoomManager,
} from '../src/lib/forceDisconnect.js';
import type { MediasoupService } from '../src/lib/mediasoup.js';
import { VoiceAuthConnections } from '../src/lib/voiceAuthConnection.js';
import * as protocol from '../src/lib/voiceAuthProtocol.js';

function createMockMediasoupService(router = createMockRouter()) {
  const worker = createMockWorker();
  const webRtcServer = { closed: false };
  return {
    getOrCreateRouter: vi.fn().mockResolvedValue(router),
    getWebRtcServer: vi.fn().mockReturnValue(webRtcServer),
    removeRouter: vi.fn(),
    captureNativeTermination: vi.fn((targetRouter, transportIds?: readonly string[]) => ({
      worker,
      router: targetRouter,
      routerId: targetRouter.id,
      transportIds: transportIds === undefined ? undefined : [...transportIds],
    })),
    confirmNativeTermination: vi.fn().mockResolvedValue(undefined),
    confirmAllRoutersClosed: vi.fn().mockResolvedValue(undefined),
  };
}

const SHARED_SECRET = 'disconnect-classification-test-secret';
const CHANNEL_ID = '550e8400-e29b-41d4-a716-446655440001';
const USER_ID = '550e8400-e29b-41d4-a716-446655440002';
const SOCKET_ID = 'sock-alice-1';
const SESSION_GEN = '550e8400-e29b-41d4-a716-446655440003';
const PARENT_GEN = '550e8400-e29b-41d4-a716-446655440004';
const NODE_BOOT_ID = '550e8400-e29b-41d4-a716-446655440005';
const CRED_EPOCH = 'a'.repeat(32);
const NEXT_CRED_EPOCH = 'b'.repeat(32);
const TEST_NONCE_1 = 'c'.repeat(64);
const TEST_NONCE_2 = 'd'.repeat(64);

function signProof(context: string, timestamp: string, fields: string[]): string {
  const key = createHmac('sha256', SHARED_SECRET).update(context).digest();
  return createHmac('sha256', key)
    .update(['v1', timestamp, ...fields].join('\n'))
    .digest('hex');
}

describe('classifySocketDisconnectReason', () => {
  it('classifies forcedDisconnect flag or server namespace disconnect as forced', () => {
    expect(classifySocketDisconnectReason('transport close', true)).toBe('forced');
    expect(classifySocketDisconnectReason('server shutting down', true)).toBe('forced');
    expect(classifySocketDisconnectReason('ping timeout', true)).toBe('forced');
    expect(classifySocketDisconnectReason('client namespace disconnect', true)).toBe('forced');
    expect(classifySocketDisconnectReason('server namespace disconnect', false)).toBe('forced');
  });

  it('classifies client namespace disconnect and unknown reasons fail-closed as explicit', () => {
    expect(classifySocketDisconnectReason('client namespace disconnect', false)).toBe('explicit');
    expect(classifySocketDisconnectReason('unexpected reason', false)).toBe('explicit');
    expect(classifySocketDisconnectReason('', false)).toBe('explicit');
  });

  it('classifies involuntary transport/ping/shutdown drops as unclean when not forced', () => {
    expect(classifySocketDisconnectReason('ping timeout', false)).toBe('unclean');
    expect(classifySocketDisconnectReason('transport close', false)).toBe('unclean');
    expect(classifySocketDisconnectReason('transport error', false)).toBe('unclean');
    expect(classifySocketDisconnectReason('server shutting down', false)).toBe('unclean');
  });
});

describe('RoomManager disconnectKind propagation & #2624 immediate teardown', () => {
  it('immediately closes transports/producers and confirms native termination on unclean leave while propagating disconnectKind', async () => {
    const sendTransport = createMockTransport({ id: 'send-t-1' });
    const producer = createMockProducer({ id: 'prod-1', kind: 'audio' });
    sendTransport.produce = vi.fn().mockResolvedValue(producer);
    const router = createMockRouter();
    router.createWebRtcTransport = vi.fn().mockResolvedValue(sendTransport);
    const mediasoup = createMockMediasoupService(router);
    const manager = new RoomManager(mediasoup as unknown as MediasoupService);

    const events: RoomEvent[] = [];
    manager.onEvent((event) => {
      events.push(event);
    });

    await manager.joinRoom(
      CHANNEL_ID,
      USER_ID,
      SOCKET_ID,
      { username: 'alice' },
      createRtpCapabilities(),
      {
        mediaFrameCryptoVersion: SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION,
        permissions: (1n << 9n) | (1n << 16n) | (1n << 17n),
        roomContext: { roomKind: 'channel' },
        voiceEnforcementSessionGeneration: SESSION_GEN,
      }
    );
    await manager.createTransport(CHANNEL_ID, USER_ID, 'send');
    await manager.produce(CHANNEL_ID, USER_ID, 'send-t-1', 'audio', createRtpParameters(), 'mic');

    const left = await manager.leaveRoomIfSocketOwned(
      CHANNEL_ID,
      USER_ID,
      SOCKET_ID,
      SESSION_GEN,
      'unclean'
    );

    expect(left).toBe(true);
    expect(sendTransport.close).toHaveBeenCalledTimes(1);
    expect(producer.close).toHaveBeenCalledTimes(1);
    expect(mediasoup.confirmNativeTermination).toHaveBeenCalled();
    const userLeft = events.find((event) => event.type === 'user-left');
    expect(userLeft).toMatchObject({
      type: 'user-left',
      roomId: CHANNEL_ID,
      userId: USER_ID,
      socketId: SOCKET_ID,
      disconnectKind: 'unclean',
    });
  });

  it('defaults disconnectKind to explicit on leaveRoom and forwards custom disconnectKind on removeParticipantIfSocketOwned', async () => {
    const router = createMockRouter();
    const mediasoup = createMockMediasoupService(router);
    const manager = new RoomManager(mediasoup as unknown as MediasoupService);
    const events: RoomEvent[] = [];
    manager.onEvent((event) => {
      events.push(event);
    });

    await manager.joinRoom(CHANNEL_ID, USER_ID, SOCKET_ID, { username: 'alice' }, undefined, {
      mediaFrameCryptoVersion: SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION,
      roomContext: { roomKind: 'channel' },
    });
    await manager.leaveRoom(CHANNEL_ID, USER_ID);

    expect(events.find((event) => event.type === 'user-left')).toMatchObject({
      type: 'user-left',
      disconnectKind: 'explicit',
    });

    events.length = 0;
    await manager.joinRoom(CHANNEL_ID, USER_ID, 'sock-2', { username: 'alice' }, undefined, {
      mediaFrameCryptoVersion: SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION,
      roomContext: { roomKind: 'channel' },
    });
    expect(manager.removeParticipantIfSocketOwned(CHANNEL_ID, USER_ID, 'sock-2', 'forced')).toBe(
      true
    );
    expect(events.find((event) => event.type === 'user-left')).toMatchObject({
      type: 'user-left',
      disconnectKind: 'forced',
    });
  });
});

describe('forceDisconnect forced flag and disconnectKind propagation', () => {
  it('handleForceDisconnect marks socket.data.forcedDisconnect=true before leaveRoomIfSocketOwned(..., "forced") and socket.disconnect(true)', async () => {
    const events: string[] = [];
    const socketData: {
      userId: string;
      roomId: string;
      forcedDisconnect?: boolean;
      forcedDisconnectSessionGeneration?: string;
    } = {
      userId: USER_ID,
      roomId: CHANNEL_ID,
    };
    const leaveRoomIfSocketOwned = vi.fn(async () => {
      events.push(`leave:scopedGen=${String(socketData.forcedDisconnectSessionGeneration)}`);
      return true;
    });
    const socket = {
      emit: vi.fn(),
      disconnect: vi.fn(() => {
        events.push(`disconnect:forced=${String(socketData.forcedDisconnect)}`);
      }),
      data: socketData,
    };
    const io: ForceDisconnectIO = {
      sockets: {
        sockets: new Map([[SOCKET_ID, socket]]),
        adapter: { rooms: new Map([[CHANNEL_ID, new Set([SOCKET_ID])]]) },
      },
    };
    const rm = {
      getRoom: vi.fn(),
      getParticipant: vi.fn().mockReturnValue({
        socketId: SOCKET_ID,
        voiceEnforcementSessionGeneration: SESSION_GEN,
      }),
      getProvisionalParticipant: vi.fn(),
      leaveRoomIfSocketOwned,
      removeProvisionalParticipantForEnforcement: vi.fn(),
      awaitNativeTermination: vi.fn().mockResolvedValue(undefined),
    };

    await handleForceDisconnect(rm, io, CHANNEL_ID, USER_ID, undefined, {
      reason: 'access_revoked',
    });

    expect(socketData.forcedDisconnect).toBe(true);
    expect(leaveRoomIfSocketOwned).toHaveBeenCalledWith(
      CHANNEL_ID,
      USER_ID,
      SOCKET_ID,
      SESSION_GEN,
      'forced'
    );
    expect(events).toEqual([`leave:scopedGen=${SESSION_GEN}`, 'disconnect:forced=true']);
  });

  it('removeExactVoiceEnforcementSession marks forcedDisconnect=true before leaveRoomIfSocketOwned(..., "forced") and disconnect', async () => {
    const events: string[] = [];
    const session = {
      sessionGeneration: SESSION_GEN,
      nodeBootId: NODE_BOOT_ID,
      roomId: CHANNEL_ID,
      roomKind: 'channel' as const,
      userId: USER_ID,
      credentialEpoch: CRED_EPOCH,
      socketId: SOCKET_ID,
    };
    const socketData: {
      userId: string;
      credentialEpoch: string;
      roomId: string;
      voiceEnforcementSession: typeof session;
      forcedDisconnect?: boolean;
      forcedDisconnectSessionGeneration?: string;
    } = {
      userId: USER_ID,
      credentialEpoch: CRED_EPOCH,
      roomId: CHANNEL_ID,
      voiceEnforcementSession: session,
    };
    const leaveRoomIfSocketOwned = vi.fn(async () => {
      events.push(`leave:forced=${String(isForcedDisconnectForSocketData(socketData))}`);
      return true;
    });
    const socket = {
      emit: vi.fn(),
      disconnect: vi.fn(() => {
        events.push(`disconnect:forced=${String(socketData.forcedDisconnect)}`);
      }),
      data: socketData,
    };
    const io: ForceDisconnectIO = {
      sockets: {
        sockets: new Map([[SOCKET_ID, socket]]),
        adapter: { rooms: new Map([[CHANNEL_ID, new Set([SOCKET_ID])]]) },
      },
    };
    let present = true;
    const rm: VoiceEnforcementSessionRoomManager = {
      getParticipant: vi.fn(() =>
        present
          ? ({
              socketId: SOCKET_ID,
              credentialEpoch: CRED_EPOCH,
              voiceEnforcementSessionGeneration: SESSION_GEN,
            } as ReturnType<VoiceEnforcementSessionRoomManager['getParticipant']>)
          : undefined
      ),
      getProvisionalParticipant: vi.fn(),
      leaveRoomIfSocketOwned: vi.fn(async (...args) => {
        present = false;
        return leaveRoomIfSocketOwned(...args);
      }),
      removeProvisionalParticipantForEnforcement: vi.fn(),
      awaitNativeTermination: vi.fn().mockResolvedValue(undefined),
    };
    const handler = createVoiceEnforcementSessionEjectionHandler(
      rm,
      io,
      SHARED_SECRET,
      NODE_BOOT_ID
    );
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }));
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = TEST_NONCE_1;
    const proof = signProof('concord/voice-enforcement-session/eject/request/v1', timestamp, [
      PARENT_GEN,
      SESSION_GEN,
      NODE_BOOT_ID,
      CHANNEL_ID,
      'channel',
      USER_ID,
      CRED_EPOCH,
      SOCKET_ID,
      nonce,
    ]);

    try {
      const ack = await handler({
        version: 1,
        parentGeneration: PARENT_GEN,
        sessionGeneration: SESSION_GEN,
        nodeBootId: NODE_BOOT_ID,
        roomId: CHANNEL_ID,
        roomKind: 'channel',
        userId: USER_ID,
        credentialEpoch: CRED_EPOCH,
        socketId: SOCKET_ID,
        timestamp,
        nonce,
        proof,
      });

      expect(ack?.ok).toBe(true);
      expect(socketData.forcedDisconnect).toBe(true);
      expect(rm.leaveRoomIfSocketOwned).toHaveBeenCalledWith(
        CHANNEL_ID,
        USER_ID,
        SOCKET_ID,
        SESSION_GEN,
        'forced'
      );
      expect(events).toEqual(['leave:forced=true', 'disconnect:forced=true']);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('handleCredentialEpochEviction marks forcedDisconnect=true before leaveRoomIfSocketOwned(..., "forced") and disconnect', async () => {
    const events: string[] = [];
    const socketData: {
      userId: string;
      credentialEpoch: string;
      roomId: string;
      forcedDisconnect?: boolean;
      forcedDisconnectSessionGeneration?: string;
    } = {
      userId: USER_ID,
      credentialEpoch: CRED_EPOCH,
      roomId: CHANNEL_ID,
    };
    const leaveRoomIfSocketOwned = vi.fn(async () => {
      events.push(`leave:scopedGen=${String(socketData.forcedDisconnectSessionGeneration)}`);
      return true;
    });
    const socket = {
      emit: vi.fn(),
      disconnect: vi.fn(() => {
        events.push(`disconnect:forced=${String(socketData.forcedDisconnect)}`);
      }),
      data: socketData,
    };
    const io: ForceDisconnectIO = {
      sockets: {
        sockets: new Map([[SOCKET_ID, socket]]),
        adapter: { rooms: new Map([[CHANNEL_ID, new Set([SOCKET_ID])]]) },
      },
    };
    let evicted = false;
    const rm = {
      getSupersededCredentialEpochSessions: vi.fn(() =>
        evicted
          ? []
          : [
              {
                roomId: CHANNEL_ID,
                socketId: SOCKET_ID,
                sessionGeneration: SESSION_GEN,
                provisional: false,
              },
            ]
      ),
      leaveRoomIfSocketOwned: vi.fn(async (...args) => {
        evicted = true;
        return leaveRoomIfSocketOwned(...args);
      }),
      removeProvisionalParticipantForEnforcement: vi.fn(),
      awaitNativeTermination: vi.fn().mockResolvedValue(undefined),
      awaitNativeTerminationForCredentialEpoch: vi.fn().mockResolvedValue(undefined),
    };
    const handler = createCredentialEpochEjectionAckHandler(rm, io, SHARED_SECRET);
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = TEST_NONCE_2;
    const proof = signProof('concord/credential-epoch-voice-ejection/request/v1', timestamp, [
      USER_ID,
      NEXT_CRED_EPOCH,
      CRED_EPOCH,
      'disconnect',
      nonce,
    ]);

    const ack = await handler({
      version: 1,
      userId: USER_ID,
      credentialEpoch: NEXT_CRED_EPOCH,
      supersededCredentialEpoch: CRED_EPOCH,
      action: 'disconnect',
      timestamp,
      nonce,
      proof,
    });

    expect(ack?.ok).toBe(true);
    expect(socketData.forcedDisconnect).toBe(true);
    expect(rm.leaveRoomIfSocketOwned).toHaveBeenCalledWith(
      CHANNEL_ID,
      USER_ID,
      SOCKET_ID,
      SESSION_GEN,
      'forced'
    );
    expect(events).toEqual([`leave:scopedGen=${SESSION_GEN}`, 'disconnect:forced=true']);
  });
});

describe('media-plane index.ts heartbeat & disconnect wiring', () => {
  const indexSrc = readFileSync(new URL('../src/index.ts', import.meta.url), 'utf8');

  it('configures SocketIOServer pingInterval and pingTimeout to 10_000 ms', () => {
    const start = indexSrc.indexOf('const io = new SocketIOServer(httpServer, {');
    expect(start).toBeGreaterThanOrEqual(0);
    const block = indexSrc.slice(start, indexSrc.indexOf('});', start));
    expect(block).toContain('pingInterval: 10_000');
    expect(block).toContain('pingTimeout: 10_000');
  });

  it('emits disconnectKind on Socket.IO user-left broadcast', () => {
    const start = indexSrc.indexOf("if (event.type === 'user-left')");
    expect(start).toBeGreaterThanOrEqual(0);
    const block = indexSrc.slice(start, indexSrc.indexOf('}', start) + 1);
    expect(block).toContain('disconnectKind: event.disconnectKind');
  });

  it('passes explicit on leave-room and classifies disconnect reason via classifySocketDisconnectReason', () => {
    expect(indexSrc).toContain("await handleLeaveRoom(socket, 'explicit')");
    expect(indexSrc).toContain(
      'classifySocketDisconnectReason(\n        reason,\n        isForcedDisconnectForSocketData(data)\n      )'
    );
    expect(indexSrc).toContain('voiceAuthConnections.releaseRoom(enforcementSession, disconnectKind)');
    expect(indexSrc).toContain(
      'roomManager.leaveRoomIfSocketOwned(\n        roomId,\n        userId,\n        socket.id,\n        enforcementSession?.sessionGeneration,\n        disconnectKind\n      )'
    );
  });
});

describe('VoiceAuthConnections disconnectKind forwarding', () => {
  const FAMILY_ID = '550e8400-e29b-41d4-a716-446655440099';
  const FIXED_NOW_MS = 1_800_000_000_000;

  function makeAuthFetch() {
    return vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const path = new URL(String(input)).pathname;
      const endpoint: protocol.Endpoint = path.endsWith('/auth-connections')
        ? 'connection_register'
        : path.endsWith('/auth-connections/release')
          ? 'connection_release'
          : path.endsWith('/enforcement-sessions/release')
            ? 'room_release'
            : 'room_register';
      const headers = Array.from(new Headers(init?.headers), ([name, value]) => ({ name, value }));
      const raw = init?.body;
      if (typeof raw !== 'string' && !(raw instanceof Uint8Array)) {
        throw new Error('Missing exact request bytes');
      }
      const request = protocol.decodeHttpRequest(endpoint, {
        method: 'POST',
        path,
        headers,
        body: Buffer.from(raw),
      });
      protocol.verifyHttpRequest(request, Buffer.from(SHARED_SECRET), BigInt(FIXED_NOW_MS / 1000));
      const registration = request.connectionRegister();
      const room = request.roomRegister();
      const target = registration ?? room;
      const binding = target
        ? {
            userId: USER_ID,
            familyId: FAMILY_ID,
            target: {
              connectionGeneration: target.connectionGeneration,
              nodeBootId: target.nodeBootId,
              socketId: target.socketId,
              credentialEpoch: target.credentialEpoch,
            },
          }
        : undefined;
      const payload: protocol.ResponsePayload =
        registration && binding
          ? { ...binding, version: 1, voiceEnforcementProtocol: 4 }
          : room && binding
            ? {
                schema: 'concord.auth-room-binding',
                version: 1,
                voiceEnforcementProtocol: 4,
                binding,
                room: {
                  sessionGeneration: room.sessionGeneration,
                  roomId: room.roomId,
                  roomKind: room.roomKind,
                },
              }
            : null;
      const signed = protocol.signHttpResponse(
        request,
        payload,
        String(FIXED_NOW_MS / 1000),
        Buffer.from(SHARED_SECRET)
      );
      return new Response(signed.body.length ? Buffer.from(signed.body) : null, {
        status: signed.status,
        headers: signed.headers.map(({ name, value }) => [name, value]),
      });
    });
  }

  it('forwards unclean disconnectKind through terminate and releaseRoom into RoomManager user-left', async () => {
    const fetchMock = makeAuthFetch();
    const owners = new VoiceAuthConnections({
      nodeBootId: NODE_BOOT_ID,
      secret: SHARED_SECRET,
      controlPlaneUrl: 'http://control-plane.test',
      fetch: fetchMock as unknown as typeof fetch,
      now: () => FIXED_NOW_MS,
    });
    const router = createMockRouter();
    const mediasoup = createMockMediasoupService(router);
    const manager = new RoomManager(mediasoup as unknown as MediasoupService);
    manager.setVoiceAuthConnections(owners);
    const events: RoomEvent[] = [];
    manager.onEvent((event) => {
      events.push(event);
    });

    const handle = owners.reserve({
      socketId: SOCKET_ID,
      userId: USER_ID,
      credentialEpoch: CRED_EPOCH,
      token: 'jwt-token',
      tokenExpiresAt: FIXED_NOW_MS + 60_000,
      disconnect: vi.fn(),
    });
    await owners.register(handle);

    const session = {
      sessionGeneration: SESSION_GEN,
      nodeBootId: NODE_BOOT_ID,
      roomId: CHANNEL_ID,
      roomKind: 'channel' as const,
      userId: USER_ID,
      credentialEpoch: CRED_EPOCH,
      socketId: SOCKET_ID,
    };
    manager.reserveVoiceAuthRoom(handle, session);
    await manager.joinRoom(CHANNEL_ID, USER_ID, SOCKET_ID, { username: 'alice' }, undefined, {
      mediaFrameCryptoVersion: SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION,
      roomContext: { roomKind: 'channel' },
      voiceEnforcementSessionGeneration: SESSION_GEN,
    });

    await owners.terminate(handle, 'unclean');

    expect(events.find((event) => event.type === 'user-left')).toMatchObject({
      type: 'user-left',
      roomId: CHANNEL_ID,
      userId: USER_ID,
      socketId: SOCKET_ID,
      disconnectKind: 'unclean',
    });

    // Also verify releaseRoom(..., 'unclean') directly.
    events.length = 0;
    const handle2 = owners.reserve({
      socketId: 'sock-alice-2',
      userId: USER_ID,
      credentialEpoch: CRED_EPOCH,
      token: 'jwt-token',
      tokenExpiresAt: FIXED_NOW_MS + 60_000,
      disconnect: vi.fn(),
    });
    await owners.register(handle2);
    const session2 = {
      sessionGeneration: '550e8400-e29b-41d4-a716-446655440013',
      nodeBootId: NODE_BOOT_ID,
      roomId: CHANNEL_ID,
      roomKind: 'channel' as const,
      userId: USER_ID,
      credentialEpoch: CRED_EPOCH,
      socketId: 'sock-alice-2',
    };
    manager.reserveVoiceAuthRoom(handle2, session2);
    await manager.joinRoom(CHANNEL_ID, USER_ID, 'sock-alice-2', { username: 'alice' }, undefined, {
      mediaFrameCryptoVersion: SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION,
      roomContext: { roomKind: 'channel' },
      voiceEnforcementSessionGeneration: session2.sessionGeneration,
    });

    await owners.releaseRoom(session2, 'unclean');

    expect(events.find((event) => event.type === 'user-left')).toMatchObject({
      type: 'user-left',
      roomId: CHANNEL_ID,
      userId: USER_ID,
      socketId: 'sock-alice-2',
      disconnectKind: 'unclean',
    });
  });

  it('preserves unclean reconnect grace on graceful shutdown terminateAll("unclean") while keeping default terminateAll() forced', async () => {
    const runDrain = async (explicitKind?: 'unclean') => {
      const fetchMock = makeAuthFetch();
      const owners = new VoiceAuthConnections({
        nodeBootId: NODE_BOOT_ID,
        secret: SHARED_SECRET,
        controlPlaneUrl: 'http://control-plane.test',
        fetch: fetchMock as unknown as typeof fetch,
        now: () => FIXED_NOW_MS,
      });
      const router = createMockRouter();
      const mediasoup = createMockMediasoupService(router);
      const manager = new RoomManager(mediasoup as unknown as MediasoupService);
      manager.setVoiceAuthConnections(owners);
      const events: RoomEvent[] = [];
      manager.onEvent((event) => {
        events.push(event);
      });

      const handle = owners.reserve({
        socketId: SOCKET_ID,
        userId: USER_ID,
        credentialEpoch: CRED_EPOCH,
        token: 'jwt-token',
        tokenExpiresAt: FIXED_NOW_MS + 60_000,
        disconnect: vi.fn(),
      });
      await owners.register(handle);
      const session = {
        sessionGeneration: SESSION_GEN,
        nodeBootId: NODE_BOOT_ID,
        roomId: CHANNEL_ID,
        roomKind: 'channel' as const,
        userId: USER_ID,
        credentialEpoch: CRED_EPOCH,
        socketId: SOCKET_ID,
      };
      manager.reserveVoiceAuthRoom(handle, session);
      await manager.joinRoom(CHANNEL_ID, USER_ID, SOCKET_ID, { username: 'alice' }, undefined, {
        mediaFrameCryptoVersion: SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION,
        roomContext: { roomKind: 'channel' },
        voiceEnforcementSessionGeneration: SESSION_GEN,
      });

      if (explicitKind) {
        await owners.terminateAll(explicitKind);
      } else {
        await owners.terminateAll();
      }
      return events.find((event) => event.type === 'user-left');
    };

    expect(await runDrain('unclean')).toMatchObject({
      type: 'user-left',
      roomId: CHANNEL_ID,
      userId: USER_ID,
      disconnectKind: 'unclean',
    });
    expect(await runDrain()).toMatchObject({
      type: 'user-left',
      roomId: CHANNEL_ID,
      userId: USER_ID,
      disconnectKind: 'forced',
    });

    const indexSrc = readFileSync(new URL('../src/index.ts', import.meta.url), 'utf8');
    expect(indexSrc).toContain("shutdownTerminalWork = voiceAuthConnections.terminateAll('unclean')");
    expect(indexSrc).toContain("await voiceAuthConnections.terminateAll('unclean')");
    expect(indexSrc).toContain('const owned = voiceAuthConnections.terminateAll();');
  });
});
