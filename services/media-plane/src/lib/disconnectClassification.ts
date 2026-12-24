export type VoiceDisconnectKind = 'explicit' | 'forced' | 'unclean';

export interface ScopedForcedDisconnectSocketData {
  forcedDisconnect?: boolean;
  forcedDisconnectSessionGeneration?: string;
  voiceEnforcementSession?: { sessionGeneration?: string };
}

/**
 * Resolve whether a socket's current voice session is subject to a forced
 * server-initiated disconnect.
 *
 * Unconditional `forcedDisconnect` marks socket-wide forced teardowns (e.g.,
 * token expiry or confirmed disconnect). `forcedDisconnectSessionGeneration`
 * scopes pre-await ejection markers strictly to the captured session generation
 * so a same-socket successor session that takes over during teardown awaits is
 * never misclassified as `'forced'` on a later unclean transport drop.
 */
export function isForcedDisconnectForSocketData(
  data: ScopedForcedDisconnectSocketData | undefined
): boolean {
  if (!data) return false;
  if (data.forcedDisconnect) return true;
  const scopedGeneration = data.forcedDisconnectSessionGeneration;
  if (!scopedGeneration) return false;
  return data.voiceEnforcementSession?.sessionGeneration === scopedGeneration;
}

const UNCLEAN_REASONS = new Set([
  'ping timeout',
  'transport close',
  'transport error',
  'server shutting down',
]);

/**
 * Classify a Socket.IO disconnect reason into a voice soft-presence disconnect kind.
 *
 * - Forced server ejections (explicit `forcedDisconnect` flag or
 *   `'server namespace disconnect'`) always resolve to `'forced'`.
 * - Involuntary transport/heartbeat/shutdown drops resolve to `'unclean'` when
 *   not forced.
 * - Client-initiated disconnects (`'client namespace disconnect'`) and any
 *   unrecognized reason fail closed to `'explicit'`.
 */
export function classifySocketDisconnectReason(
  reason: string,
  forcedDisconnect: boolean
): VoiceDisconnectKind {
  if (forcedDisconnect || reason === 'server namespace disconnect') {
    return 'forced';
  }
  if (UNCLEAN_REASONS.has(reason)) {
    return 'unclean';
  }
  return 'explicit';
}
