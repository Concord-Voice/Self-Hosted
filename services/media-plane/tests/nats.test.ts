import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import './mocks/logger.js';

// Mock config
vi.mock('@/config/index.js', () => ({
  config: {
    natsUrl: 'tls://nats.test:4222',
    natsNkeySeed: 'SUFAKESEED',
    natsTlsCaFile: '/run/nats/ca.crt',
    natsTlsCertFile: '/run/nats/client.crt',
    natsTlsKeyFile: '/run/nats/client.key',
    busMacKeyring: 'a:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  },
}));


// Build mock NATS connection — vi.hoisted ensures these exist before vi.mock runs
const { mockNc, mockConnect, mockEncode, mockDecode } = vi.hoisted(() => {
  const mockNc = {
    publish: vi.fn(),
    drain: vi.fn().mockResolvedValue(undefined),
    isClosed: vi.fn(() => false),
    status: vi.fn(() => ({
      async *[Symbol.asyncIterator]() {
        yield { type: 'update', data: {} };
        await new Promise<void>(() => {});
      },
    })),
    subscribe: vi.fn(),
  };
  const mockConnect = vi.fn().mockResolvedValue(mockNc);
  const mockEncode = vi.fn((data: unknown) => JSON.stringify(data));
  const mockDecode = vi.fn((data: unknown) => JSON.parse(data as string));
  return { mockNc, mockConnect, mockEncode, mockDecode };
});

vi.mock('nats', () => ({
  connect: (...args: unknown[]) => mockConnect(...args),
  JSONCodec: () => ({ encode: mockEncode, decode: mockDecode }),
  nkeyAuthenticator: vi.fn(() => vi.fn()),
}));

import { config } from '@/config/index.js';
import { NatsService } from '../src/lib/nats.js';
import { FAMILY_LIFECYCLE, FAMILY_TELEMETRY, parseKeyring } from '../src/lib/busMac.js';
import { voiceEnforcementNodeBootId } from '../src/lib/voiceEnforcementIdentity.js';

function publishedEnvelope(): Record<string, unknown> {
  const wire = mockNc.publish.mock.calls.at(-1)?.[1];
  // Decode once, as the control plane does: a second JSON layer must fail here.
  const text = typeof wire === 'string' ? wire : new TextDecoder().decode(wire as Uint8Array);
  return JSON.parse(text) as Record<string, unknown>;
}

function publishedPayload(): Record<string, unknown> {
  const envelope = publishedEnvelope();
  return typeof envelope.body === 'string'
    ? JSON.parse(envelope.body) as Record<string, unknown>
    : envelope;
}

describe('NatsService', () => {
  let service: NatsService;

  beforeEach(() => {
    service = new NatsService();
  });

  afterEach(() => {
    vi.useRealTimers();
    mockNc.isClosed.mockReturnValue(false);
  });

  describe('connect', () => {
    it.each(['', 'nats://nats.test:4222', 'tls://nats.test:4222/extra'])(
      'refuses an unconfigured or invalid broker endpoint before dialing (%s)',
      async (url) => {
        const prior = config.natsUrl;
        const calls = mockConnect.mock.calls.length;
        try {
          Object.assign(config, { natsUrl: url });
          await expect(service.connect()).rejects.toThrow('invalid_nats_security_configuration');
          expect(mockConnect).toHaveBeenCalledTimes(calls);
        } finally {
          Object.assign(config, { natsUrl: prior });
        }
      }
    );

    it('connects with correct URL and reconnect options', async () => {
      await service.connect();

      expect(mockConnect).toHaveBeenCalledWith(
        expect.objectContaining({
          servers: 'tls://nats.test:4222',
          name: 'media-plane',
          reconnect: true,
          maxReconnectAttempts: -1,
          reconnectTimeWait: 2000,
          inboxPrefix: '_INBOX.mp',
          authenticator: expect.any(Function),
          tls: {
            caFile: '/run/nats/ca.crt',
            certFile: '/run/nats/client.crt',
            keyFile: '/run/nats/client.key',
          },
        })
      );
    });

    it('throws on connection failure', async () => {
      mockConnect.mockRejectedValueOnce(new Error('ECONNREFUSED'));
      await expect(service.connect()).rejects.toThrow('ECONNREFUSED');
    });

    it.each(['ends', 'throws'])(
      'degrades when the status iterator %s after external close',
      async (mode) => {
        mockNc.isClosed.mockReturnValue(true);
        mockNc.status.mockReturnValueOnce({
          async *[Symbol.asyncIterator]() {
            if (mode === 'throws') throw new Error('status failed');
            if (mode === 'ends') return;
            yield { type: 'update', data: {} };
          },
        });
        const emit = vi.fn();
        service.setSecurityEventEmitter(emit);

        await service.connect();

        await vi.waitFor(() =>
          expect(emit).toHaveBeenCalledWith(expect.objectContaining({ outcome: 'degraded' }))
        );
        expect(service.publish('voice.joined', {})).toBe(false);
      }
    );
  });

  describe('publish', () => {
    it('encodes data and publishes to subject', async () => {
      await service.connect();

      service.publish('voice.joined', { channelId: 'ch-1', userId: 'u-1' });

      expect(publishedPayload()).toEqual({ channelId: 'ch-1', userId: 'u-1' });
      const envelope = publishedEnvelope();
      expect(envelope).toMatchObject({ v: 1, kid: 'a' });
      expect(
        parseKeyring('a:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA').open(
          FAMILY_LIFECYCLE,
          'voice.joined',
          JSON.stringify(envelope),
          Date.now()
        )
      ).toBe(JSON.stringify({ channelId: 'ch-1', userId: 'u-1' }));
      expect(mockNc.publish).toHaveBeenCalledWith('voice.joined', expect.anything());
    });

    it('sends exactly the envelope bytes that the control plane accepts', async () => {
      // The Go suite opens these same envelopes (busmac_test.go TestVectors).
      const { sign } = JSON.parse(
        readFileSync(
          path.resolve(
            import.meta.dirname,
            '../../control-plane/pkg/busmac/testdata/vectors.json'
          ),
          'utf8'
        )
      ) as {
        sign: {
          name: string;
          keyring: string;
          family: string;
          subject: string;
          body: string;
          now_ms: number;
          envelope: string;
        }[];
      };
      const row = sign.find(({ name }) => name === 'ascii');
      if (!row) throw new Error('shared vector missing');
      expect([row.family, row.subject]).toEqual([FAMILY_LIFECYCLE, 'voice.joined']);
      const priorKeyring = config.busMacKeyring;
      Object.assign(config, { busMacKeyring: row.keyring });
      const now = vi.spyOn(Date, 'now').mockReturnValue(row.now_ms);
      try {
        await service.connect();
        const body = JSON.parse(row.body) as Record<string, unknown>;
        expect(service.publish(row.subject, body)).toBe(true);
        const wire = mockNc.publish.mock.calls.at(-1)?.[1] as Uint8Array;
        expect(Buffer.from(wire).toString('utf8')).toBe(row.envelope);
      } finally {
        now.mockRestore();
        Object.assign(config, { busMacKeyring: priorKeyring });
      }
    });

    it('drops message and logs warning when not connected', () => {
      // Don't call connect — nc stays null
      service.publish('voice.joined', { channelId: 'ch-1' });

      expect(mockNc.publish).not.toHaveBeenCalled();
    });

    it('catches publish errors without throwing', async () => {
      await service.connect();
      mockNc.publish.mockImplementationOnce(() => {
        throw new Error('publish error');
      });

      // Should not throw
      expect(() => service.publish('voice.joined', {})).not.toThrow();
    });

    it('drops messages while disconnected and resumes only after reconnect', async () => {
      let releaseReconnect!: () => void;
      let disconnected!: () => void;
      let reconnected!: () => void;
      const reconnectGate = new Promise<void>((resolve) => {
        releaseReconnect = resolve;
      });
      const disconnectedSeen = new Promise<void>((resolve) => {
        disconnected = resolve;
      });
      const reconnectedSeen = new Promise<void>((resolve) => {
        reconnected = resolve;
      });
      mockNc.status.mockReturnValueOnce({
        async *[Symbol.asyncIterator]() {
          yield { type: 'disconnect', data: 'nats://localhost:4222' };
          disconnected();
          await reconnectGate;
          yield { type: 'reconnect', data: 'nats://localhost:4222' };
          reconnected();
        },
      });

      await service.connect();
      await disconnectedSeen;
      mockNc.publish.mockClear();
      expect(service.publish('ops.metrics.media.v1', { sequence: 1 })).toBe(false);
      expect(mockNc.publish).not.toHaveBeenCalled();

      releaseReconnect();
      await reconnectedSeen;
      expect(service.publish('ops.metrics.media.v1', { sequence: 2 })).toBe(true);
      expect(mockNc.publish).toHaveBeenCalledTimes(1);
    });
  });

  describe('createRoomEventHandler', () => {
    beforeEach(async () => {
      await service.connect();
    });

    it('maps user-joined to voice.joined with correct payload', () => {
      const handler = service.createRoomEventHandler();

      handler({
        type: 'user-joined',
        roomId: 'conv-1',
        userId: 'u-1',
        username: 'alice',
        displayName: 'Alice',
        avatarUrl: 'https://example.test/alice.png',
        e2eeEpoch: 1,
        callId: 'call-1',
        admissionId: 'admission-1',
        socketId: 'socket-1',
        nodeBootId: voiceEnforcementNodeBootId,
      });

      expect(mockNc.publish).toHaveBeenCalled();
      const encodedData = publishedPayload();
      expect(encodedData).toMatchObject({
        channelId: 'conv-1',
        userId: 'u-1',
        username: 'alice',
        displayName: 'Alice',
        avatarUrl: 'https://example.test/alice.png',
        callId: 'call-1',
        admissionId: 'admission-1',
        socketId: 'socket-1',
      });
      expect(encodedData).toHaveProperty('timestamp');
    });

    it('publishes the closed colour and opaque generation identity on lifecycle events', () => {
      service.setMediaInstanceIdentity({
        color: 'green',
        generation: '42',
        instanceId: 'green-42',
      });
      const handler = service.createRoomEventHandler();

      handler({
        type: 'user-left',
        roomId: 'conv-1',
        userId: 'u-1',
        socketId: 'sock-1',
        e2eeEpoch: 3,
        disconnectKind: 'explicit',
      });

      expect(publishedPayload()).toMatchObject({
        colour: 'green',
        instance_id: 'green-42',
      });
      expect(service.mediaLifecycleFields()).toEqual({
        colour: 'green',
        instance_id: 'green-42',
      });
    });

    it('marks ring-only room heartbeats non-authoritative for participants', () => {
      service.setMediaInstanceIdentity({ color: 'blue', generation: '77', instanceId: 'blue-77' });

      service.publishRoomHeartbeat({
        channelId: 'dm-ring',
        userIds: [],
        callId: 'call-1',
        ringId: 'ring-1',
        timestamp: '2026-10-15T12:00:00.000000Z',
      });

      expect(publishedPayload()).toMatchObject({
        colour: 'blue',
        instance_id: 'blue-77',
        participants_authoritative: false,
        channelId: 'dm-ring',
        userIds: [],
      });

      service.publishRoomHeartbeat({
        channelId: 'channel-1',
        userIds: ['user-1'],
        timestamp: '2026-10-15T12:00:30.000000Z',
      });
      expect(publishedPayload()).toMatchObject({
        participants_authoritative: true,
      });
    });

    it('maps user-left to voice.left with disconnectKind', () => {
      const handler = service.createRoomEventHandler();

      handler({
        type: 'user-left',
        roomId: 'conv-1',
        userId: 'u-1',
        socketId: 'sock-1',
        e2eeEpoch: 3,
        callId: 'call-1',
        disconnectKind: 'unclean',
      });

      const subject = mockNc.publish.mock.calls.at(-1)?.[0];
      expect(subject).toBe('voice.left');
      expect(publishedPayload()).toMatchObject({
        callId: 'call-1',
        disconnectKind: 'unclean',
      });
    });

    it('maps room-empty to voice.room_empty', () => {
      const handler = service.createRoomEventHandler();

      handler({
        type: 'room-empty',
        roomId: 'conv-1',
        callId: 'call-1',
        ringId: 'call-1',
        callerUserId: 'u-1',
        participantUserIds: ['u-1', 'u-2'],
        startedAt: '2026-07-14T12:00:00.000Z',
      });

      const subject = mockNc.publish.mock.calls.at(-1)?.[0];
      expect(subject).toBe('voice.room_empty');
      expect(publishedPayload()).toMatchObject({
        callId: 'call-1',
        ringId: 'call-1',
        callerUserId: 'u-1',
        participantUserIds: ['u-1', 'u-2'],
        startedAt: '2026-07-14T12:00:00.000Z',
      });
    });

    it('orders a same-millisecond leave before the successor join', () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-07-15T12:34:56.789Z'));
      const handler = service.createRoomEventHandler();

      handler({
        type: 'user-left',
        roomId: 'old-room',
        userId: 'u-1',
        socketId: 'sock-1',
        e2eeEpoch: 3,
        disconnectKind: 'explicit',
      });
      const leftTimestamp = publishedPayload().timestamp as string;

      handler({
        type: 'user-joined',
        roomId: 'new-room',
        userId: 'u-1',
        username: 'alice',
        displayName: 'Alice',
        e2eeEpoch: 4,
      });
      const joinedTimestamp = publishedPayload().timestamp as string;

      expect(leftTimestamp).toMatch(/\.\d{6}Z$/);
      expect(joinedTimestamp).toMatch(/\.\d{6}Z$/);
      expect(joinedTimestamp > leftTimestamp).toBe(true);
      vi.useRealTimers();
    });

    it('shares lifecycle ordering with heartbeat publication', () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-07-15T12:34:56.789Z'));
      const handler = service.createRoomEventHandler();

      handler({
        type: 'user-joined',
        roomId: 'room-1',
        userId: 'u-1',
        username: 'alice',
        displayName: 'Alice',
        e2eeEpoch: 1,
      });
      const joinedTimestamp = publishedPayload().timestamp as string;
      const heartbeatTimestamp = service.nextVoiceLifecycleTimestamp();

      expect(heartbeatTimestamp).toMatch(/\.\d{6}Z$/);
      expect(heartbeatTimestamp > joinedTimestamp).toBe(true);
      vi.useRealTimers();
    });

    it('maps producer-added to voice.producer_added', () => {
      const handler = service.createRoomEventHandler();

      handler({
        type: 'producer-added',
        roomId: 'ch-1',
        userId: 'u-1',
        producerId: 'p-1',
        kind: 'audio',
        source: 'mic',
      });

      const subject = mockNc.publish.mock.calls.at(-1)?.[0];
      expect(subject).toBe('voice.producer_added');
      const payload = publishedPayload();
      expect(payload).toMatchObject({
        producerId: 'p-1',
        kind: 'audio',
        source: 'mic',
      });
    });

    it('maps producer-removed to voice.producer_removed', () => {
      const handler = service.createRoomEventHandler();

      handler({
        type: 'producer-removed',
        roomId: 'ch-1',
        userId: 'u-1',
        producerId: 'p-1',
        kind: 'video',
        source: 'camera',
      });

      const subject = mockNc.publish.mock.calls.at(-1)?.[0];
      expect(subject).toBe('voice.producer_removed');
    });

    it('maps tier-violation to voice.tier_violation with only the user, reason and stamp (#1308)', () => {
      const handler = service.createRoomEventHandler();

      handler({
        type: 'tier-violation',
        userId: 'u-1',
        reason: 'audio_bitrate_over_tier',
      });

      expect(mockNc.publish).toHaveBeenCalledTimes(1);
      expect(mockNc.publish.mock.calls[0][0]).toBe('voice.tier_violation');
      const payload = publishedPayload() as Record<string, unknown>;
      expect(
        parseKeyring(config.busMacKeyring).open(
          FAMILY_TELEMETRY,
          'voice.tier_violation',
          JSON.stringify(publishedEnvelope()),
          Date.now()
        )
      ).toBe(JSON.stringify(payload));
      // The control plane bounds this payload before parsing it; the room id
      // and every media detail stay on the media plane.
      expect(Object.keys(payload).sort()).toEqual(['reason', 'timestamp', 'userId']);
      expect(payload).toMatchObject({ userId: 'u-1', reason: 'audio_bitrate_over_tier' });
      expect(payload.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    });

    it('does NOT publish active-speaker events to NATS', () => {
      const handler = service.createRoomEventHandler();

      handler({
        type: 'active-speaker',
        roomId: 'ch-1',
        userId: 'u-1',
        volume: -30,
      });

      // active-speaker is handled locally via Socket.IO, not NATS
      expect(mockNc.publish).not.toHaveBeenCalled();
    });
  });

  describe('subscribeRequest', () => {
    it('throws for a required request subscription when not connected', () => {
      const handler = vi.fn().mockResolvedValue({ version: 2, ok: true });

      expect(() =>
        Reflect.apply(service.subscribeRequest, service, [
          'voice.enforce.disconnect.ack',
          handler,
          { required: true },
        ])
      ).toThrow();

      expect(mockNc.subscribe).not.toHaveBeenCalled();
      expect(handler).not.toHaveBeenCalled();
    });

    it('responds only after the awaited handler completes', async () => {
      await service.connect();
      let complete!: () => void;
      const completed = new Promise<void>((resolve) => {
        complete = resolve;
      });
      const respond = vi.fn();
      mockNc.subscribe.mockReturnValueOnce({
        async *[Symbol.asyncIterator]() {
          yield {
            data: JSON.stringify({ channelId: 'dm-1', userId: 'u-1' }),
            reply: '_INBOX.1',
            respond,
          };
        },
      });

      service.subscribeRequest('voice.enforce.disconnect.ack', async () => {
        await completed;
        return { version: 2, ok: true, proof: 'signed' };
      });
      await Promise.resolve();
      expect(respond).not.toHaveBeenCalled();
      complete();
      await vi.waitFor(() => expect(respond).toHaveBeenCalledTimes(1));
      expect(mockDecode).toHaveBeenCalled();
      expect(mockEncode).toHaveBeenCalledWith({ version: 2, ok: true, proof: 'signed' });
    });

    it('does not reply for a rejected request or handler failure', async () => {
      await service.connect();
      const rejectedRespond = vi.fn();
      const failedRespond = vi.fn();
      mockNc.subscribe.mockReturnValueOnce({
        async *[Symbol.asyncIterator]() {
          yield { data: JSON.stringify({}), reply: '_INBOX.reject', respond: rejectedRespond };
          yield { data: JSON.stringify({}), reply: '_INBOX.fail', respond: failedRespond };
        },
      });
      let attempts = 0;
      service.subscribeRequest('voice.enforce.disconnect.ack', async () => {
        attempts++;
        if (attempts === 1) return undefined;
        throw new Error('teardown failed');
      });
      await vi.waitFor(() => expect(attempts).toBe(2));
      expect(rejectedRespond).not.toHaveBeenCalled();
      expect(failedRespond).not.toHaveBeenCalled();
    });

    it('does not run a request handler without a reply inbox', async () => {
      await service.connect();
      const handler = vi.fn().mockResolvedValue({ version: 2, ok: true });
      mockNc.subscribe.mockReturnValueOnce({
        async *[Symbol.asyncIterator]() {
          yield { data: JSON.stringify({ channelId: 'dm-1', userId: 'u-1' }), reply: '' };
        },
      });

      service.subscribeRequest('voice.enforce.disconnect.ack', handler);
      await Promise.resolve();
      await Promise.resolve();

      expect(handler).not.toHaveBeenCalled();
    });
  });

  describe('subscribe', () => {
    it('throws for a required subscription when not connected', () => {
      const handler = vi.fn();

      expect(() =>
        Reflect.apply(service.subscribe, service, [
          'voice.enforcement',
          handler,
          { required: true },
        ])
      ).toThrow();

      expect(mockNc.subscribe).not.toHaveBeenCalled();
      expect(handler).not.toHaveBeenCalled();
    });

    it('does not restore dependency health when a handler finishes while disconnected', async () => {
      mockNc.status.mockReturnValueOnce({
        async *[Symbol.asyncIterator]() {
          yield { type: 'disconnect', data: 'nats://localhost:4222' };
          await new Promise<void>(() => {});
        },
      });
      const emit = vi.fn();
      service.setSecurityEventEmitter(emit);
      await service.connect();
      const handler = vi.fn().mockResolvedValue(undefined);
      mockNc.subscribe.mockReturnValueOnce({
        async *[Symbol.asyncIterator]() {
          yield { data: JSON.stringify({ action: 'enforce' }) };
        },
      });

      await vi.waitFor(() =>
        expect(emit).toHaveBeenCalledWith(expect.objectContaining({ outcome: 'degraded' }))
      );
      service.subscribe('voice.enforcement', handler);
      await vi.waitFor(() => expect(handler).toHaveBeenCalled());
      expect(emit).not.toHaveBeenCalledWith(expect.objectContaining({ outcome: 'restored' }));
    });

    it('calls nc.subscribe and processes decoded messages', async () => {
      await service.connect();

      const messages = [
        { data: JSON.stringify({ userId: 'u-1', action: 'mute' }) },
        { data: JSON.stringify({ userId: 'u-2', action: 'deafen' }) },
      ];

      // Create an async iterable that yields the messages then completes
      mockNc.subscribe.mockReturnValueOnce({
        async *[Symbol.asyncIterator]() {
          for (const msg of messages) {
            yield msg;
          }
        },
      });

      const handler = vi.fn();
      service.subscribe('voice.enforcement', handler);

      // Wait for the async iteration to process
      await vi.waitFor(() => {
        expect(handler).toHaveBeenCalledTimes(2);
      });

      expect(mockNc.subscribe).toHaveBeenCalledWith('voice.enforcement');
      expect(mockDecode).toHaveBeenCalledTimes(2);
      expect(handler).toHaveBeenCalledWith({ userId: 'u-1', action: 'mute' });
      expect(handler).toHaveBeenCalledWith({ userId: 'u-2', action: 'deafen' });
    });

    it('handles decode errors gracefully without crashing', async () => {
      await service.connect();

      mockNc.subscribe.mockReturnValueOnce({
        async *[Symbol.asyncIterator]() {
          yield { data: 'invalid-json' };
        },
      });

      mockDecode.mockImplementationOnce(() => {
        throw new Error('Unexpected token');
      });

      const handler = vi.fn();

      // Should not throw
      service.subscribe('voice.enforcement', handler);

      // Wait for async iteration to complete
      await vi.waitFor(() => {
        expect(mockDecode).toHaveBeenCalled();
      });

      expect(handler).not.toHaveBeenCalled();
    });

    it.each([[null], [[]], ['scalar'], [1], [true]])(
      'rejects a decoded non-object payload without invoking the handler: %j',
      async (payload) => {
        await service.connect();
        mockNc.subscribe.mockReturnValueOnce({
          async *[Symbol.asyncIterator]() {
            yield { data: 'valid-json' };
          },
        });
        mockDecode.mockReturnValueOnce(payload);
        const emit = vi.fn();
        const handler = vi.fn();
        service.setSecurityEventEmitter(emit);

        service.subscribe('voice.enforcement', handler);

        await vi.waitFor(() => expect(mockDecode).toHaveBeenCalledOnce());
        expect(handler).not.toHaveBeenCalled();
        const rejections = emit.mock.calls
          .map(([event]) => event)
          .filter((event) => event.reasonCode === 'media_schema_rejected');
        expect(rejections).toEqual([
          {
            eventType: 'media_integrity',
            outcome: 'denied',
            severity: 'medium',
            reasonCode: 'media_schema_rejected',
          },
        ]);
      }
    );

    it('continues with a later valid message when the invalid-message observer throws', async () => {
      await service.connect();
      mockNc.subscribe.mockReturnValueOnce({
        async *[Symbol.asyncIterator]() {
          yield { data: 'invalid-json' };
          yield { data: JSON.stringify({ action: 'later' }) };
        },
      });
      mockDecode.mockImplementationOnce(() => {
        throw new Error('invalid');
      });
      const handler = vi.fn();
      service.setSecurityEventEmitter(() => {
        throw new Error('observer failure');
      });
      service.subscribe('voice.enforcement', handler);
      await vi.waitFor(() => expect(handler).toHaveBeenCalledWith({ action: 'later' }));
    });

    it.each(['ends', 'throws'])(
      'keeps subscription degradation across a successful publish when the iterator %s',
      async (mode) => {
        const emit = vi.fn();
        service.setSecurityEventEmitter(emit);
        await service.connect();
        mockNc.subscribe.mockReturnValueOnce({
          [Symbol.asyncIterator]() {
            return {
              next: () =>
                mode === 'throws'
                  ? Promise.reject(new Error('subscription iterator failed'))
                  : Promise.resolve({ done: true as const, value: undefined }),
            };
          },
        });

        service.subscribe('voice.enforcement', vi.fn());
        await vi.waitFor(() =>
          expect(emit).toHaveBeenCalledWith(expect.objectContaining({ outcome: 'degraded' }))
        );

        expect(service.publish('voice.joined', { channelId: 'ch-1' })).toBe(true);
        expect(emit).toHaveBeenCalledTimes(1);
        expect(emit).not.toHaveBeenCalledWith(expect.objectContaining({ outcome: 'restored' }));

        mockNc.subscribe.mockReturnValueOnce({
          [Symbol.asyncIterator]() {
            return { next: () => new Promise<never>(() => {}) };
          },
        });
        service.subscribe('voice.enforcement', vi.fn());
        expect(emit).toHaveBeenLastCalledWith(expect.objectContaining({ outcome: 'restored' }));
      }
    );

    it('is a no-op when not connected (nc is null)', () => {
      // Don't call connect — nc stays null
      const handler = vi.fn();
      service.subscribe('voice.enforcement', handler);

      expect(mockNc.subscribe).not.toHaveBeenCalled();
      expect(handler).not.toHaveBeenCalled();
    });
  });

  describe('close', () => {
    it('calls drain on the NATS connection', async () => {
      await service.connect();
      await service.close();
      expect(mockNc.drain).toHaveBeenCalled();
    });

    it('clears failed subscriptions so a later reconnect can restore degradation', async () => {
      const emit = vi.fn();
      service.setSecurityEventEmitter(emit);
      await service.connect();
      mockNc.subscribe.mockReturnValueOnce({
        [Symbol.asyncIterator]() {
          return {
            next: () => Promise.resolve({ done: true as const, value: undefined }),
          };
        },
      });
      service.subscribe('voice.enforcement', vi.fn());
      await vi.waitFor(() =>
        expect(emit).toHaveBeenCalledWith(expect.objectContaining({ outcome: 'degraded' }))
      );

      await service.close();
      mockNc.status.mockReturnValueOnce({
        [Symbol.asyncIterator]() {
          return { next: () => new Promise<never>(() => {}) };
        },
      });
      await service.connect();

      expect(emit).toHaveBeenLastCalledWith({
        eventType: 'dependency',
        outcome: 'restored',
        severity: 'informational',
        reasonCode: 'dependency_recovered',
      });
    });
  });

  it('emits fixed dependency state without subject, payload, or error', async () => {
    const emit = vi.fn();
    service.setSecurityEventEmitter(emit);
    await service.connect();
    mockNc.publish.mockImplementationOnce(() => {
      throw new Error('secret');
    });
    service.publish('private.subject', { token: 'secret' });
    expect(emit).toHaveBeenCalledWith({
      eventType: 'dependency',
      outcome: 'degraded',
      severity: 'high',
      reasonCode: 'dependency_unavailable',
    });
  });

  it('deduplicates degraded state and restores after a successful operation', async () => {
    const emit = vi.fn();
    service.setSecurityEventEmitter(emit);
    service.publish('private.subject', { token: 'secret' });
    service.publish('private.subject', { token: 'secret' });
    expect(emit).toHaveBeenCalledTimes(1);
    await service.connect();
    service.publish('private.subject', { token: 'secret' });
    expect(emit).toHaveBeenLastCalledWith({
      eventType: 'dependency',
      outcome: 'restored',
      severity: 'informational',
      reasonCode: 'dependency_recovered',
    });
  });
});
