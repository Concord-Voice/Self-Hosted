// Non-Frames duplicate consumer cap (#551): screen and screen-audio copies may
// not spend the Frames PiP duplicate budget. Covers concurrent pending
// reservations, every release path, promotion, teardown and a seeded fuzz.
import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  createMockRouter,
  createMockTransport,
  createMockProducer,
  createMockConsumer,
  createMockWorker,
  createRtpCapabilities,
} from './mocks/mediasoup.js';
import './mocks/logger.js';

vi.mock('mediasoup', () => ({ createWorker: vi.fn() }));
vi.mock('@/config/index.js', () => ({
  config: {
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
    audioLevelObserver: { maxEntries: 1, threshold: -60, interval: 300 },
  },
}));

import {
  RoomManager,
  SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION,
  FREE_MEDIA_ENTITLEMENT,
  MAX_NON_FRAMES_DUPLICATE_CONSUMERS_PER_PARTICIPANT as CAP,
} from '../src/lib/roomManager.js';

function createMockMediasoupService(router: any) {
  const worker = createMockWorker();
  return {
    getOrCreateRouter: vi.fn().mockResolvedValue(router),
    getWebRtcServer: vi.fn().mockReturnValue({ closed: false }),
    removeRouter: vi.fn(),
    captureNativeTermination: vi.fn((r: any, ids?: readonly string[]) => ({
      worker, router: r, routerId: r.id, transportIds: ids === undefined ? undefined : [...ids],
    })),
    confirmNativeTermination: vi.fn().mockResolvedValue(undefined),
    confirmAllRoutersClosed: vi.fn().mockResolvedValue(undefined),
  };
}

async function join(m: RoomManager, userId: string, socketId: string, caps?: any) {
  const identity = { username: userId };
  await m.joinRoom('room-1', userId, socketId, identity, caps, {
    entitlement: undefined,
    mediaFrameCryptoVersion: SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION,
    credentialEpoch: '',
    deferChannelPromotion: true,
    roomContext: undefined,
  } as any);
  return m.promoteChannelParticipant('room-1', userId, socketId, {
    identity, entitlement: { ...FREE_MEDIA_ENTITLEMENT }, permissions: undefined as any,
    serverMuted: false, serverDeafened: false, ownerTier: 'free',
  } as any, () => undefined);
}

const flush = () => new Promise<void>((r) => setImmediate(r));
let manager: RoomManager;
let mockRouter: any;
let allConsumers: any[];
let calls: { done: boolean; settle: (ok: boolean) => void }[];
let deferConsumes: boolean;
let closedProducers: Set<string>;

/** Recv transport with mediasoup-faithful close: Transport.close() emits 'transportclose' on its consumers synchronously. */
async function addRecv() {
  const transport: any = createMockTransport();
  const mine: any[] = [];
  transport.close = vi.fn(() => {
    if (transport.closed) return;
    transport.closed = true;
    for (const c of mine) if (!c.closed) { c.closed = true; c._emit('transportclose'); }
  });
  transport.consume.mockImplementation((options: any) => {
    const mint = () => {
      if (transport.closed) throw new Error('transport closed');
      if (closedProducers.has(options.producerId)) throw new Error('producer not found');
      const c: any = createMockConsumer({ producerId: options.producerId, kind: 'video', appData: options.appData });
      c.close = vi.fn(() => { c.closed = true; });
      mine.push(c);
      allConsumers.push(c);
      return c;
    };
    if (!deferConsumes) return Promise.resolve().then(mint);
    return new Promise((resolve, reject) => {
      const call = {
        done: false,
        settle: (ok: boolean) => {
          if (call.done) return;
          call.done = true;
          if (!ok) { reject(new Error('worker consume failed')); return; }
          try { resolve(mint()); } catch (e) { reject(e); }
        },
      };
      calls.push(call);
    });
  });
  mockRouter.createWebRtcTransport.mockResolvedValueOnce(transport);
  await manager.createTransport('room-1', 'u-2', 'recv');
  return transport;
}

function addProducer(id: string, source: 'screen' | 'screen-audio' | 'camera' | 'mic') {
  const kind = source === 'screen-audio' || source === 'mic' ? 'audio' : 'video';
  manager.getParticipant('room-1', 'u-1')!.producers.set(id, {
    producer: createMockProducer({ id, kind }) as any, source, kind, policed: false, createdAtMs: 0,
  } as any);
}

function countDups(consumers: Iterable<any>): number {
  const copies = new Map<string, number>();
  for (const c of consumers) {
    if (c.closed) continue;
    const s = c.appData?.source;
    if (s === 'mic' || s === 'camera') continue;
    copies.set(c.producerId, (copies.get(c.producerId) ?? 0) + 1);
  }
  let n = 0;
  for (const v of copies.values()) n += Math.max(0, v - 1);
  return n;
}
/** Ground truth: every consumer the SFU minted and has not closed (what egress actually costs). */
const liveDups = () => countDups(allConsumers);
const viewer = () => manager.getParticipant('room-1', 'u-2')! as any;
const consume = (pid: string, t: any) => manager.consume('room-1', 'u-2', pid, t.id);
const consumerOn = (pid: string, t: any) =>
  [...viewer().consumers.values()].find((c: any) => c.appData.producerId === pid && c.appData.recvTransportId === t.id);

async function setup() {
  allConsumers = []; calls = []; deferConsumes = false; closedProducers = new Set();
  mockRouter = createMockRouter();
  manager = new RoomManager(createMockMediasoupService(mockRouter) as any);
  await join(manager, 'u-1', 'sock-1');
  await join(manager, 'u-2', 'sock-2', createRtpCapabilities());
}

describe('RoomManager non-Frames duplicate consumer cap', () => {
  beforeEach(setup);

  it('T1 concurrent-pending: 3 deferred screen dups across distinct producers, 4th rejected before transport.consume', async () => {
    const t0 = await addRecv(); const t1 = await addRecv();
    for (let i = 0; i < 4; i++) { addProducer(`s${i}`, 'screen'); await consume(`s${i}`, t0); }
    deferConsumes = true;
    const inflight = [0, 1, 2].map((i) => consume(`s${i}`, t1));
    await flush();
    expect(t1.consume).toHaveBeenCalledTimes(3);
    expect(viewer().pendingNonFramesDuplicateKeys.size).toBe(3);
    await expect(consume('s3', t1)).rejects.toThrow('Non-Frames duplicate consumer limit reached');
    expect(t1.consume).toHaveBeenCalledTimes(3);
    calls.forEach((c) => c.settle(true));
    await Promise.all(inflight);
    expect(viewer().nonFramesDuplicateConsumers).toBe(3);
    expect(viewer().pendingNonFramesDuplicateKeys.size).toBe(0);
    expect(liveDups()).toBe(3);
  });

  it('T2 closing the primary first keeps the counter exact (no bypass, no wrongful block)', async () => {
    const [t0, t1, t2] = [await addRecv(), await addRecv(), await addRecv()];
    for (let i = 0; i < 4; i++) { addProducer(`s${i}`, 'screen'); await consume(`s${i}`, t0); }
    await consume('s0', t1);
    expect(viewer().nonFramesDuplicateConsumers).toBe(1);
    expect(manager.closeConsumer('room-1', 'u-2', consumerOn('s0', t0).id)).toBe(true);
    expect(viewer().nonFramesDuplicateConsumers).toBe(0);
    for (const s of ['s1', 's2', 's3']) await expect(consume(s, t1)).resolves.not.toBeNull();
    await expect(consume('s0', t2)).rejects.toThrow('Non-Frames duplicate consumer limit reached');
    expect([viewer().nonFramesDuplicateConsumers, liveDups()]).toEqual([3, 3]);
  });

  it('T3 failure during consume releases the pending slot exactly once', async () => {
    const t0 = await addRecv(); const t1 = await addRecv();
    for (let i = 0; i < 4; i++) { addProducer(`s${i}`, 'screen'); await consume(`s${i}`, t0); }
    deferConsumes = true;
    const f = consume('s0', t1);
    await flush();
    calls[0].settle(false);
    await expect(f).rejects.toThrow('worker consume failed');
    expect([viewer().nonFramesDuplicateConsumers, viewer().pendingNonFramesDuplicateKeys.size]).toEqual([0, 0]);
    deferConsumes = false;
    for (const s of ['s0', 's1', 's2']) await expect(consume(s, t1)).resolves.not.toBeNull();
    await expect(consume('s3', t1)).rejects.toThrow('Non-Frames duplicate consumer limit reached');
    expect(liveDups()).toBe(3);
  });

  it('T4 promotion of a pending duplicate to primary, then saturation, never exceeds the cap', async () => {
    const [t0, t1, t2] = [await addRecv(), await addRecv(), await addRecv()];
    for (let i = 0; i < 4; i++) { addProducer(`s${i}`, 'screen'); await consume(`s${i}`, t0); }
    deferConsumes = true;
    const a = consume('s0', t1); const b = consume('s0', t2);
    await flush();
    expect(viewer().pendingNonFramesDuplicateKeys.size).toBe(2);
    manager.closeConsumer('room-1', 'u-2', consumerOn('s0', t0).id); // promotes one pending copy
    expect(viewer().nonFramesDuplicateConsumers + viewer().pendingNonFramesDuplicateKeys.size).toBe(1);
    const c = consume('s1', t1); const d = consume('s2', t1);
    await flush();
    await expect(consume('s3', t1)).rejects.toThrow('Non-Frames duplicate consumer limit reached');
    for (const i of [1, 0, 3, 2]) calls[i].settle(true); // t2 copy of s0 commits before the promoted t1 copy
    await Promise.all([a, b, c, d]);
    expect([viewer().nonFramesDuplicateConsumers, liveDups()]).toEqual([3, 3]);
    expect(viewer().pendingNonFramesDuplicateKeys.size + viewer().pendingDuplicateKeys.size).toBe(0);
  });

  it('T5 transportclose on the dup transport and on the primary transport keeps the counter exact', async () => {
    const [t0, t1] = [await addRecv(), await addRecv()];
    for (let i = 0; i < 4; i++) { addProducer(`s${i}`, 'screen'); await consume(`s${i}`, t0); }
    for (const s of ['s0', 's1', 's2']) await consume(s, t1);
    expect(manager.closeRecvTransport('room-1', 'u-2', t0.id)).toBe(true); // primaries die first
    expect([viewer().nonFramesDuplicateConsumers, liveDups()]).toEqual([0, 0]);
    await flush();
    const t2 = await addRecv();
    for (const s of ['s0', 's1', 's2', 's3']) await expect(consume(s, t2)).resolves.not.toBeNull();
    expect([viewer().nonFramesDuplicateConsumers, liveDups()]).toEqual([3, 3]);
    await expect(consume('s3', t1)).rejects.toThrow('Non-Frames duplicate consumer limit reached');
    manager.closeRecvTransport('room-1', 'u-2', t2.id);
    expect([viewer().nonFramesDuplicateConsumers, liveDups()]).toEqual([0, 0]);
  });

  it('T6 producerclose across three copies decrements to zero', async () => {
    const [t0, t1, t2] = [await addRecv(), await addRecv(), await addRecv()];
    addProducer('s0', 'screen');
    for (const t of [t0, t1, t2]) await consume('s0', t);
    expect(viewer().nonFramesDuplicateConsumers).toBe(2);
    for (const c of allConsumers) { c.closed = true; c._emit('producerclose'); }
    expect([viewer().nonFramesDuplicateConsumers, viewer().consumers.size]).toEqual([0, 0]);
  });

  it('T7 teardown with in-flight duplicates leaks no live copy; rejoin starts clean', async () => {
    const t0 = await addRecv(); const t1 = await addRecv();
    for (let i = 0; i < 4; i++) { addProducer(`s${i}`, 'screen'); await consume(`s${i}`, t0); }
    deferConsumes = true;
    const inflight = [0, 1, 2].map((i) => consume(`s${i}`, t1).catch((e) => e));
    await flush();
    const leaving = manager.leaveRoom('room-1', 'u-2');
    await flush();
    calls.forEach((c) => c.settle(true));
    await Promise.all(inflight); await leaving; await flush();
    expect(liveDups()).toBe(0);
    deferConsumes = false;
    await join(manager, 'u-2', 'sock-3', createRtpCapabilities());
    const [n0, n1] = [await addRecv(), await addRecv()];
    for (let i = 0; i < 4; i++) await consume(`s${i}`, n0);
    for (const s of ['s0', 's1', 's2']) await expect(consume(s, n1)).resolves.not.toBeNull();
    await expect(consume('s3', n1)).rejects.toThrow('Non-Frames duplicate consumer limit reached');
  });

  it('T8 mic and camera duplicates never spend the non-Frames budget', async () => {
    const [t0, t1] = [await addRecv(), await addRecv()];
    for (const [id, src] of [['m0', 'mic'], ['c0', 'camera'], ['m1', 'mic'], ['c1', 'camera']] as const) {
      addProducer(id, src);
      await consume(id, t0);
      await consume(id, t1);
    }
    expect(viewer().nonFramesDuplicateConsumers).toBe(0);
    for (let i = 0; i < 4; i++) { addProducer(`s${i}`, i % 2 ? 'screen-audio' : 'screen'); await consume(`s${i}`, t0); }
    for (let i = 0; i < 3; i++) await consume(`s${i}`, t1);
    expect(viewer().nonFramesDuplicateConsumers).toBe(3);
    await expect(consume('s3', t1)).rejects.toThrow('Non-Frames duplicate consumer limit reached');
  });

  it('F seeded fuzz: random interleavings never exceed the cap, never drift, never leak', async () => {
    const violations: string[] = [];
    let maxSeen = 0; let commits = 0;
    for (let seed = 1; seed <= 300; seed++) {
      await setup();
      let a = seed;
      const rnd = () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
      const pick = <T>(xs: T[]) => xs[Math.floor(rnd() * xs.length)];
      for (let i = 0; i < 4; i++) await addRecv();
      const srcs = ['screen', 'screen', 'screen', 'screen', 'screen-audio', 'screen-audio', 'camera', 'mic'] as const;
      let next = 0;
      const pids = srcs.map((s) => { const id = `p${next++}`; addProducer(id, s); return id; });
      deferConsumes = true;
      const inflight: Promise<unknown>[] = [];
      for (let step = 0; step < 80; step++) {
        const r = rnd(); const v = viewer(); const ts = [...v.recvTransports.values()];
        if (r < 0.45 && ts.length) inflight.push(consume(pick(pids), pick(ts)).then(() => { commits++; }, () => null));
        else if (r < 0.75) { const open = calls.filter((c) => !c.done); if (open.length) pick(open).settle(rnd() < 0.8); }
        else if (r < 0.88) { const ids = [...v.consumers.keys()]; if (ids.length) manager.closeConsumer('room-1', 'u-2', pick(ids)); }
        else if (r < 0.95) {
          const idx = Math.floor(rnd() * pids.length); const pid = pids[idx];
          const pub = manager.getParticipant('room-1', 'u-1')!; const src = pub.producers.get(pid)!.source;
          (pub.producers.get(pid)!.producer as any).closed = true; closedProducers.add(pid); pub.producers.delete(pid);
          for (const c of allConsumers) if (!c.closed && c.producerId === pid) { c.closed = true; c._emit('producerclose'); }
          const nid = `p${next++}`; addProducer(nid, src as any); pids[idx] = nid;
        } else if (ts.length) {
          manager.closeRecvTransport('room-1', 'u-2', pick(ts).id); await flush();
          await addRecv().catch(() => null);
        }
        await flush();
        const live = liveDups(); maxSeen = Math.max(maxSeen, live);
        if (live > CAP) violations.push(`seed ${seed} step ${step}: live=${live}`);
        if (viewer().nonFramesDuplicateConsumers !== countDups(viewer().consumers.values()))
          violations.push(`seed ${seed} step ${step}: counter=${viewer().nonFramesDuplicateConsumers} map=${countDups(viewer().consumers.values())}`);
      }
      calls.forEach((c) => c.settle(true));
      await Promise.all(inflight); await flush();
      const v = viewer();
      if (v.nonFramesDuplicateConsumers !== countDups(v.consumers.values())) violations.push(`seed ${seed}: final drift`);
      if (v.pendingConsumeKeys.size + v.pendingDuplicateKeys.size + v.pendingNonFramesDuplicateKeys.size) violations.push(`seed ${seed}: pending leak`);
      const untracked = allConsumers.filter((c) => !c.closed && !v.consumers.has(c.id));
      if (untracked.length) violations.push(`seed ${seed}: ${untracked.length} live consumers untracked`);
    }
    expect(commits).toBeGreaterThan(0);
    expect(maxSeen).toBe(CAP); // the cap was actually reached, so the fuzz exercised the boundary
    expect(violations.slice(0, 10)).toEqual([]);
  }, 300_000);
});
