import { createHash, createHmac } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import {
  ControlPlaneEntitlementResolver,
  VOICE_ENTITLEMENTS_RESOLVE_PATH,
} from '../src/lib/entitlementResolver.js';

const TEST_SECRET = 'test-jwt-secret-value';
const BOOT_ID = '550e8400-e29b-41d4-a716-446655440000';
const USER_ID = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';
const CH_1 = '6ba7b811-9dad-11d1-80b4-00c04fd430c8';

describe('ControlPlaneEntitlementResolver', () => {
  it('rejects empty jwtSecret, non-canonical nodeBootId, or invalid userId', async () => {
    expect(
      () =>
        new ControlPlaneEntitlementResolver({
          controlPlaneUrl: 'http://localhost:8080',
          jwtSecret: '',
          nodeBootId: BOOT_ID,
        })
    ).toThrow();
    expect(
      () =>
        new ControlPlaneEntitlementResolver({
          controlPlaneUrl: 'http://localhost:8080',
          jwtSecret: TEST_SECRET,
          nodeBootId: 'not-a-uuid',
        })
    ).toThrow();

    const resolver = new ControlPlaneEntitlementResolver({
      controlPlaneUrl: 'http://localhost:8080',
      jwtSecret: TEST_SECRET,
      nodeBootId: BOOT_ID,
    });
    await expect(resolver.resolve('not-a-uuid', [])).rejects.toThrow('Invalid canonical userId');
  });

  it('signs requests with HMAC proof and parses base + channel entitlements', async () => {
    const fetchMock = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const headers = init?.headers as Record<string, string>;
      const body = init?.body as string;
      expect(headers['X-Concord-Voice-Enforcement-Node-Boot-ID']).toBe(BOOT_ID);
      expect(headers['X-Concord-Voice-Entitlements-Timestamp']).toBe('1700000000');
      const expectedKey = createHmac('sha256', TEST_SECRET)
        .update('concord/voice-entitlements-resolve/v1')
        .digest();
      const digest = createHash('sha256').update(body, 'utf8').digest('hex');
      const expectedProof = createHmac('sha256', expectedKey)
        .update(['v1', '1700000000', 'POST', VOICE_ENTITLEMENTS_RESOLVE_PATH, BOOT_ID, digest].join('\n'))
        .digest('hex');
      expect(headers['X-Concord-Voice-Entitlements-Proof']).toBe(expectedProof);

      return new Response(
        JSON.stringify({
          user_tier: 'free',
          entitlement_version: '12',
          base_entitlements: {
            tier: 'free',
            allowed_audio_tiers: ['minimum', 'low', 'moderate', 'standard'],
            min_ptime_ms: 20,
            max_manual_bitrate_bps: 96_000,
            camera_max_bitrate_bps: 2_500_000,
            screen_max_bitrate_bps: 4_000_000,
            channel_audio_uplift: false,
          },
          channel_entitlements: {
            [CH_1]: {
              tier: 'free',
              allowed_audio_tiers: ['minimum', 'low', 'moderate', 'standard', 'high', 'studio'],
              min_ptime_ms: 10,
              max_manual_bitrate_bps: 96_000,
              camera_max_bitrate_bps: 2_500_000,
              screen_max_bitrate_bps: 4_000_000,
              channel_audio_uplift: true,
            },
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    });

    const resolver = new ControlPlaneEntitlementResolver({
      controlPlaneUrl: 'http://control-plane:8080/',
      jwtSecret: TEST_SECRET,
      nodeBootId: BOOT_ID,
      nowMs: () => 1_700_000_000_123,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const resolved = await resolver.resolve(USER_ID, [CH_1, CH_1]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(resolved.userTier).toBe('free');
    expect(resolved.entitlementVersion).toBe(12n);
    expect(resolved.baseEntitlements.minPtimeMs).toBe(20);
    expect(resolved.channelEntitlements[CH_1]?.allowedAudioTiers).toContain('studio');
    expect(resolved.channelEntitlements[CH_1]?.minPtimeMs).toBe(10);
  });

  it('chunks requests with more than 16 channel IDs and merges results', async () => {
    const channels = Array.from({ length: 18 }, (_, i) => {
      const hex = (0x10 + i).toString(16).padStart(2, '0');
      return `6ba7b8${hex}-9dad-11d1-80b4-00c04fd430c8`;
    });
    const fetchMock = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const parsedBody = JSON.parse(init?.body as string) as { channel_ids: string[] };
      const channelEntitlements: Record<string, unknown> = {};
      for (const ch of parsedBody.channel_ids) {
        channelEntitlements[ch] = {
          tier: 'premium',
          allowed_audio_tiers: ['standard', 'studio'],
          min_ptime_ms: 10,
          max_manual_bitrate_bps: 510_000,
          camera_max_bitrate_bps: 6_000_000,
          screen_max_bitrate_bps: 10_000_000,
        };
      }
      return new Response(
        JSON.stringify({
          user_tier: 'premium',
          entitlement_version: '6',
          base_entitlements: {
            tier: 'premium',
            allowed_audio_tiers: ['standard', 'studio'],
            min_ptime_ms: 10,
            max_manual_bitrate_bps: 510_000,
            camera_max_bitrate_bps: 6_000_000,
            screen_max_bitrate_bps: 10_000_000,
          },
          channel_entitlements: channelEntitlements,
        }),
        { status: 200 }
      );
    });

    const resolver = new ControlPlaneEntitlementResolver({
      controlPlaneUrl: 'http://control-plane:8080',
      jwtSecret: TEST_SECRET,
      nodeBootId: BOOT_ID,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const res = await resolver.resolve(USER_ID, channels);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(res.entitlementVersion).toBe(6n);
    expect(Object.keys(res.channelEntitlements)).toHaveLength(18);
  });

  it('fails closed on non-200 HTTP status or malformed response payloads', async () => {
    const responses = [
      new Response('unauthorized', { status: 401 }),
      new Response(JSON.stringify(null), { status: 200 }),
      new Response(JSON.stringify({ entitlement_version: '1' }), { status: 200 }),
      new Response(JSON.stringify({ user_tier: 'free', entitlement_version: 'abc', base_entitlements: {} }), {
        status: 200,
      }),
      new Response(JSON.stringify({ user_tier: 'free', entitlement_version: '1' }), { status: 200 }),
      new Response(
        JSON.stringify({
          user_tier: 'free',
          entitlement_version: '1',
          base_entitlements: { tier: 'free' },
          channel_entitlements: [],
        }),
        { status: 200 }
      ),
    ];
    let idx = 0;
    const resolver = new ControlPlaneEntitlementResolver({
      controlPlaneUrl: 'http://control-plane:8080',
      jwtSecret: TEST_SECRET,
      nodeBootId: BOOT_ID,
      fetchImpl: (async () => responses[idx++]) as unknown as typeof fetch,
    });

    await expect(resolver.resolve(USER_ID, [])).rejects.toThrow('HTTP 401');
    await expect(resolver.resolve(USER_ID, [])).rejects.toThrow('Malformed');
    await expect(resolver.resolve(USER_ID, [])).rejects.toThrow('user_tier');
    await expect(resolver.resolve(USER_ID, [])).rejects.toThrow('entitlement_version');
    await expect(resolver.resolve(USER_ID, [])).rejects.toThrow('Invalid entitlement');
    await expect(resolver.resolve(USER_ID, [])).rejects.toThrow('channel_entitlements');

    // Non-canonical channelId key in channel_entitlements rejected
    const badKeyResolver = new ControlPlaneEntitlementResolver({
      controlPlaneUrl: 'http://control-plane:8080',
      jwtSecret: TEST_SECRET,
      nodeBootId: BOOT_ID,
      timeoutMs: 1000,
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({
            user_tier: 'free',
            entitlement_version: '1',
            base_entitlements: { tier: 'free' },
            channel_entitlements: { 'not-a-uuid': { tier: 'free' } },
          }),
          { status: 200 }
        )) as unknown as typeof fetch,
    });
    await expect(badKeyResolver.resolve(USER_ID, [])).rejects.toThrow('Invalid channelId');
    expect(
      () =>
        new ControlPlaneEntitlementResolver({
          controlPlaneUrl: 'http://control-plane:8080',
          jwtSecret: TEST_SECRET,
          nodeBootId: BOOT_ID,
          timeoutMs: 0,
        })
    ).toThrow('timeoutMs');
  });

  it('retries multi-batch resolve once on version skew and fails closed if skew persists', async () => {
    const channels = Array.from({ length: 17 }, (_, i) => {
      const hex = (0x10 + i).toString(16).padStart(2, '0');
      return `6ba7b8${hex}-9dad-11d1-80b4-00c04fd430c8`;
    });
    const versions = ['1', '2', '2', '2'];
    let call = 0;
    const fetchMock = vi.fn(async () => {
      const v = versions[call++] ?? '2';
      return new Response(
        JSON.stringify({
          user_tier: 'free',
          entitlement_version: v,
          base_entitlements: { tier: 'free' },
          channel_entitlements: {},
        }),
        { status: 200 }
      );
    });
    const resolver = new ControlPlaneEntitlementResolver({
      controlPlaneUrl: 'http://control-plane:8080',
      jwtSecret: TEST_SECRET,
      nodeBootId: BOOT_ID,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const converged = await resolver.resolve(USER_ID, channels);
    expect(converged.entitlementVersion).toBe(2n);
    expect(fetchMock).toHaveBeenCalledTimes(4);

    // Persistent skew fails closed
    let alt = 0;
    const skewedResolver = new ControlPlaneEntitlementResolver({
      controlPlaneUrl: 'http://control-plane:8080',
      jwtSecret: TEST_SECRET,
      nodeBootId: BOOT_ID,
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({
            user_tier: 'free',
            entitlement_version: String(++alt),
            base_entitlements: { tier: 'free' },
            channel_entitlements: {},
          }),
          { status: 200 }
        )) as unknown as typeof fetch,
    });
    await expect(skewedResolver.resolve(USER_ID, channels)).rejects.toThrow('skewed');
  });
});
