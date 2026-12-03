/**
 * Pre-upgrade admission gate (#2032).
 *
 * Bounds what per-socket budgets structurally cannot: `socket.data` exists only
 * AFTER a socket is established, so buckets keyed there cannot limit connection
 * ESTABLISHMENT. This gate runs before the socket exists.
 *
 * Extracted from index.ts as a pure predicate for the same reason originGate.ts
 * was (`[internal]rules/media-plane.md`): logic inside the server-construction
 * block is not unit-testable.
 */

import { BlockList, isIPv4, isIPv6 } from 'node:net';
import ipaddr from 'ipaddr.js';

/** 60 handshakes per 10 s = 6/s sustained per source IP. */
export const HANDSHAKE_BURST = 60;
export const HANDSHAKE_WINDOW_MS = 10_000;
/** Hard cap on tracked IPs — the store must not become the DoS it prevents. */
export const MAX_TRACKED_IPS = 10_000;
/** Most entries one eviction inspects, so a full store costs O(1) per request. */
export const EVICTION_SCAN_LIMIT = 64;
/** Hard ceiling on tracked buckets; the store may overshoot MAX_TRACKED_IPS up to here. */
export const HARD_MAX_TRACKED_IPS = MAX_TRACKED_IPS * 2;
/**
 * Ceiling multiplier for the proxy-peer fallback bucket. Every client behind a
 * proxy that drops X-Real-IP lands in that one bucket, so the per-source ceiling
 * would deny voice deployment-wide. It is still counted, with headroom.
 */
export const PROXY_FALLBACK_BURST_MULTIPLIER = 10;
/** Minimum spacing of the "trusted proxy sent no client address" warning. */
export const PROXY_FALLBACK_WARN_INTERVAL_MS = 60_000;

export interface AdmissionRequest {
  headers: Record<string, string | string[] | undefined>;
  socket: { remoteAddress?: string };
}

export interface AdmissionGateOptions {
  now?: () => number;
  /**
   * Peer addresses or CIDR blocks whose forwarded headers may be trusted (the
   * nginx front). An EMPTY list makes the gate inert — see createAdmissionGate.
   */
  trustedProxies: readonly string[];
  /** Production requires a usable trusted-proxy rule for address attribution. */
  required?: boolean;
  /** PII-safe rejection hook — receives no address. */
  onReject?: () => void;
  /**
   * Sink for the one-shot configuration warnings emitted at construction.
   * Defaults to console.warn so the lib stays free of the winston/config import
   * chain; index.ts passes the service logger.
   */
  warn?: (message: string) => void;
}

/** A compiled trusted-proxy allowlist. `size === 0` means nothing is trusted. */
export interface TrustedProxies {
  /** Number of rules that parsed. Zero disables the gate entirely. */
  readonly size: number;
  /** True when `peer` falls inside a configured address or CIDR block. */
  readonly has: (peer: string) => boolean;
}

type IpFamily = 'ipv4' | 'ipv6';

const ipv4AddressSpace = new BlockList();
ipv4AddressSpace.addSubnet('0.0.0.0', 0, 'ipv4');

// ipaddr.isValid keeps this guard and bucketClientIp's ipaddr.process in
// agreement. The only dotted-quad IPv6 form accepted is IPv4-mapped
// (`::ffff:1.2.3.4`); the deprecated IPv4-compatible `::1.2.3.4` and other
// embeddings are rejected for request addresses, whatever ipaddr.js accepts.
function ipFamily(address: string): IpFamily | null {
  if (!ipaddr.isValid(address)) return null;
  if (isIPv4(address)) return 'ipv4';
  if (!isIPv6(address)) return null;
  if (address.includes('.') && !ipv4AddressSpace.check(address, 'ipv6')) return null;
  return 'ipv6';
}

function isIPv4MappedIPv6(address: string, family: IpFamily): boolean {
  return family === 'ipv6' && ipv4AddressSpace.check(address, 'ipv6');
}

/** Parse once for both the development matcher and production startup guard. */
export function parseTrustedProxyEntry(
  raw: string
): { address: string; prefix: number; family: IpFamily } | null {
  const entry = raw.trim();
  const slash = entry.lastIndexOf('/');
  const address = slash < 0 ? entry : entry.slice(0, slash);
  let family = ipFamily(address);
  // Proxy configuration previously accepted the expanded native IPv6 spelling
  // with a dotted tail. Keep this exception out of request address handling.
  if (
    !family &&
    /^(?:[0-9a-f]{1,4}:){6}(?:\d{1,3}\.){3}\d{1,3}$/i.test(address) &&
    !/^(?:0{1,4}:){6}/.test(address) &&
    isIPv6(address)
  ) {
    family = 'ipv6';
  }
  if (!family || isIPv4MappedIPv6(address, family)) return null;
  if (slash < 0) return { address, prefix: family === 'ipv4' ? 32 : 128, family };

  const prefixText = entry.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  if (prefix === 0 || prefix > (family === 'ipv4' ? 32 : 128)) return null;
  return { address, prefix, family };
}

/** Invalid development entries are skipped; production rejects them on import. */
function addTrustedEntry(list: BlockList, entry: string): boolean {
  const parsed = parseTrustedProxyEntry(entry);
  if (!parsed) return false;
  try {
    if (entry.includes('/')) list.addSubnet(parsed.address, parsed.prefix, parsed.family);
    else list.addAddress(parsed.address, parsed.family);
    return true;
  } catch {
    return false;
  }
}

/**
 * Compile the configured trusted-proxy entries into a matcher.
 *
 * Production configuration admits only exact host routes. Development keeps
 * CIDR support and malformed-entry warnings to preserve local test topology.
 *
 * Accepts bare addresses (`10.0.0.9` → /32, `2001:db8::1` → /128) and CIDR
 * blocks, IPv4 and IPv6.
 */
export function compileTrustedProxies(
  entries: readonly string[],
  warn: (message: string) => void = defaultWarn
): TrustedProxies {
  const list = new BlockList();
  let size = 0;

  for (const [index, raw] of entries.entries()) {
    const entry = raw.trim();
    if (!entry) continue;
    if (addTrustedEntry(list, entry)) {
      size += 1;
    } else {
      // Report the POSITION, never the value. The entry is environment-derived
      // (TRUSTED_PROXIES), and echoing an env-derived string into a log sink is
      // what CodeQL's js/clear-text-logging flags: an operator who pastes the
      // wrong value into that variable would have it printed straight back. The
      // value is also an address, which `[internal]rules/observability.md` #2 asks
      // us to keep out of logs where avoidable — and echoing it would contradict
      // this gate's own posture, since it deliberately never logs a REJECTED
      // client IP. A 1-based position locates the typo in a comma-separated list
      // without reproducing anything the operator supplied.
      warn(
        `Ignoring invalid TRUSTED_PROXIES entry at position ${index + 1} — ` +
          'expected an IP address or a CIDR block.'
      );
    }
  }

  return {
    size,
    has: (peer: string) => {
      const address = peer.trim();
      const family = ipFamily(address);
      if (!family) return false;
      // The family MUST be passed: BlockList.check defaults to 'ipv4', which
      // would silently miss every IPv4-mapped IPv6 peer (`::ffff:172.18.0.5`,
      // the form docker commonly presents). Passing 'ipv6' makes node compare
      // such a peer against the IPv4 rules, as documented for net.BlockList.
      return list.check(address, family);
    },
  };
}

function defaultWarn(message: string): void {
  console.warn(message);
}

function firstHeader(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) return value[0];
  return value;
}

/**
 * Resolve the client address.
 *
 * nginx fronts the media-plane and sets X-Real-IP / X-Forwarded-For, so
 * `req.socket.remoteAddress` is the PROXY's address for every client. Trust the
 * forwarded headers only when the immediate peer is a known proxy — an
 * untrusted peer presenting X-Real-IP is spoofing.
 *
 * Returns null when nothing can be determined; the gate rejects such a request.
 */
export function resolveClientIp(
  req: AdmissionRequest,
  trustedProxies: TrustedProxies
): string | null {
  const peer = req.socket?.remoteAddress;

  if (peer && trustedProxies.has(peer)) {
    // Reject malformed headers so they cannot become arbitrary counter keys.
    const realIp = firstHeader(req.headers['x-real-ip'])?.trim();
    if (realIp && ipFamily(realIp)) return realIp;

    const forwarded = firstHeader(req.headers['x-forwarded-for']);
    if (forwarded) {
      const hops = forwarded
        .split(',')
        .map((h) => h.trim())
        .filter(Boolean);
      // nginx overwrites XFF with the observed client address.
      const last = hops.at(-1);
      // Same parse guard as X-Real-IP above — validating only one of the two
      // headers would leave the identical arbitrary-key path open on the other.
      if (last && ipFamily(last)) return last;
    }

    // A verified proxy peer that omits usable forwarding headers still has an
    // attributable observed source. Count it rather than creating an unmetered
    // path; nginx normally overwrites these headers.
    return peer;
  }

  // Untrusted peer: it IS the client, so attribute the request to it directly,
  // but only when it parses; an unparseable peer is treated as peerless.
  return peer && ipFamily(peer) ? peer : null;
}

// bucketClientIp returns canonical IPv4 /32 identities and masks native IPv6
// identities to /64. ipaddr.process also folds IPv4-mapped IPv6 into IPv4.
export function bucketClientIp(address: string): string {
  const parsed = ipaddr.process(address);
  if (parsed.kind() === 'ipv4') return parsed.toString();

  const bytes = parsed.toByteArray();
  bytes.fill(0, 8);
  return ipaddr.fromByteArray(bytes).toString();
}

interface WindowCounters {
  /** Alternating fixed-size windows — no unbounded timestamp arrays. */
  windowStartMs: number;
  current: number;
  previous: number;
}

// Defence in depth: resolveClientIp validates, but a throw inside engine.io's
// allowRequest would otherwise take the process down. null means reject.
function safeBucket(ip: string): string | null {
  try {
    return bucketClientIp(ip);
  } catch {
    return null;
  }
}

/** Slide the alternating windows forward to nowMs. */
function rollWindow(entry: WindowCounters, nowMs: number): void {
  const elapsed = nowMs - entry.windowStartMs;
  if (elapsed >= HANDSHAKE_WINDOW_MS * 2) {
    entry.previous = 0;
    entry.current = 0;
    entry.windowStartMs = nowMs;
  } else if (elapsed >= HANDSHAKE_WINDOW_MS) {
    entry.previous = entry.current;
    entry.current = 0;
    entry.windowStartMs = nowMs;
  }
}

/**
 * Callback shape of engine.io's `allowRequest` option
 * (`engine.io/build/server.d.ts`: `fn: (err: string | null | undefined,
 * success: boolean) => void`). The gate always passes `null` — on `success ===
 * false` engine.io answers FORBIDDEN and carries this value only as diagnostic
 * context, so it must not describe why the client was rejected.
 */
export type AdmissionCallback = (err: string | null | undefined, success: boolean) => void;

export interface AdmissionGate {
  (req: AdmissionRequest, callback: AdmissionCallback): void;
  trackedCount: () => number;
}

export function createAdmissionGate(options: AdmissionGateOptions): AdmissionGate {
  const now = options.now ?? Date.now;
  const warn = options.warn ?? defaultWarn;
  const trustedProxies = compileTrustedProxies(options.trustedProxies, warn);

  // Fail INERT, not fail-shared. With no trusted proxy configured every client
  // resolves to the nginx peer address, so a counting gate would put the whole
  // deployment in ONE bucket and deny voice service-wide on the first reconnect
  // storm. A misconfiguration must degrade to the pre-gate behaviour — the same
  // fail-open posture the design specifies for an unresolvable IP.
  if (trustedProxies.size === 0) {
    if (options.required) {
      throw new Error('Admission gate requires at least one valid trusted proxy.');
    }
    warn(
      'Admission gate INACTIVE: no trusted proxies configured (TRUSTED_PROXIES). ' +
        'Every client would otherwise be attributed to the reverse proxy and share ' +
        'one handshake budget, so the per-source-IP ceiling is disabled. Set ' +
        'TRUSTED_PROXIES to the exact peer the media-plane sees nginx on to enable it.'
    );
    const inert = ((_req, callback) => {
      callback(null, true);
    }) as AdmissionGate;
    inert.trackedCount = () => 0;
    return inert;
  }

  const counters = new Map<string, WindowCounters>();
  let lastProxyFallbackWarnMs = -PROXY_FALLBACK_WARN_INTERVAL_MS;

  const isOverBudget = (entry: WindowCounters, nowMs: number): boolean =>
    nowMs - entry.windowStartMs < HANDSHAKE_WINDOW_MS * 2 &&
    entry.previous + entry.current >= HANDSHAKE_BURST;

  // A trusted proxy that forwards no usable client address collapses every
  // client behind it into the proxy's own bucket. That bucket gets a larger
  // ceiling, and the fallback is made visible at most once a minute.
  const noteProxyFallback = (ip: string | null, peer: string | undefined): boolean => {
    if (!ip || !peer || ip !== peer || !trustedProxies.has(peer)) return false;
    const nowForWarn = now();
    if (nowForWarn - lastProxyFallbackWarnMs >= PROXY_FALLBACK_WARN_INTERVAL_MS) {
      lastProxyFallbackWarnMs = nowForWarn;
      warn(
        'Admission gate: a trusted proxy forwarded no usable client address, so its ' +
          'requests share the proxy peer bucket. Check that the proxy sets X-Real-IP.'
      );
    }
    return true;
  };

  // Bounded store: evict rather than growing without limit under an
  // IPv6-source flood. Never evict a bucket that is currently over budget,
  // because that would reset it. Scan a bounded number of the oldest buckets:
  // evict the first under-budget one, and rotate the over-budget ones to the
  // back so the next eviction starts past them. If a whole scan finds only
  // limited buckets, let the store overshoot MAX_TRACKED_IPS (bounded by
  // HARD_MAX_TRACKED_IPS) instead of resetting a limited bucket; only at the
  // hard ceiling does the oldest bucket go.
  const makeRoomForBucket = (nowMs: number): void => {
    if (counters.size < MAX_TRACKED_IPS) return;
    let victim: string | undefined;
    const rotate: string[] = [];
    for (const [key, candidate] of counters) {
      if (!isOverBudget(candidate, nowMs)) {
        victim = key;
        break;
      }
      rotate.push(key);
      if (rotate.length >= EVICTION_SCAN_LIMIT) break;
    }
    for (const key of rotate) {
      const limited = counters.get(key);
      if (limited) {
        counters.delete(key);
        counters.set(key, limited);
      }
    }
    if (victim === undefined && counters.size >= HARD_MAX_TRACKED_IPS) {
      victim = counters.keys().next().value;
    }
    if (victim !== undefined) counters.delete(victim);
  };

  const entryFor = (bucket: string, nowMs: number): WindowCounters => {
    let entry = counters.get(bucket);
    if (!entry) {
      makeRoomForBucket(nowMs);
      entry = { windowStartMs: nowMs, current: 0, previous: 0 };
      counters.set(bucket, entry);
    }
    rollWindow(entry, nowMs);
    return entry;
  };

  const gate = ((req, callback) => {
    const ip = resolveClientIp(req, trustedProxies);
    const proxyFallback = noteProxyFallback(ip, req.socket?.remoteAddress);
    const burst = proxyFallback
      ? HANDSHAKE_BURST * PROXY_FALLBACK_BURST_MULTIPLIER
      : HANDSHAKE_BURST;

    // A genuinely peerless request has no source identity and cannot enter an
    // admission budget.
    const bucket = ip ? safeBucket(ip) : null;
    if (!bucket) {
      options.onReject?.();
      callback(null, false);
      return;
    }

    const entry = entryFor(bucket, now());
    if (entry.previous + entry.current >= burst) {
      options.onReject?.();
      callback(null, false);
      return;
    }

    entry.current += 1;
    callback(null, true);
  }) as AdmissionGate;

  gate.trackedCount = () => counters.size;
  return gate;
}
