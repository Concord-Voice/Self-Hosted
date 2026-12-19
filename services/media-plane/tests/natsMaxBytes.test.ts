import { describe, expect, it, vi } from 'vitest';
import './mocks/logger.js';

vi.mock('@/config/index.js', () => ({
  config: {
    natsUrl: 'nats://localhost:4222',
  },
}));

const { mockNc, mockConnect, mockDecode } = vi.hoisted(() => {
  const mockNc = {
    publish: vi.fn(),
    drain: vi.fn().mockResolvedValue(undefined),
    isClosed: vi.fn(() => false),
    status: vi.fn(() => ({
      async *[Symbol.asyncIterator]() {
        await new Promise<void>(() => {});
      },
    })),
    subscribe: vi.fn(),
  };
  const mockConnect = vi.fn().mockResolvedValue(mockNc);
  const mockDecode = vi.fn((data: Uint8Array) => JSON.parse(Buffer.from(data).toString('utf8')));
  return { mockNc, mockConnect, mockDecode };
});

vi.mock('nats', () => ({
  connect: (...args: unknown[]) => mockConnect(...args),
  JSONCodec: () => ({ encode: vi.fn(), decode: mockDecode }),
}));

import { NatsService } from '../src/lib/nats.js';

describe('NatsService subscribe maxBytes', () => {
  it('rejects oversized payloads before JSON decoding', async () => {
    const oversized = new Uint8Array(1025).fill(123);
    const valid = new TextEncoder().encode('{"ok":true}');
    mockNc.subscribe.mockReturnValueOnce({
      isClosed: () => false,
      unsubscribe: vi.fn(),
      closed: new Promise<void>(() => {}),
      async *[Symbol.asyncIterator]() {
        yield { data: oversized };
        yield { data: valid };
      },
    });

    const service = new NatsService();
    await service.connect();

    const received: Record<string, unknown>[] = [];
    service.subscribe(
      'entitlements.tier_changed',
      (data) => {
        received.push(data);
      },
      { maxBytes: 1024 }
    );

    await vi.waitFor(() => {
      expect(received).toEqual([{ ok: true }]);
    });
    expect(mockDecode).toHaveBeenCalledTimes(1);
  });
});
