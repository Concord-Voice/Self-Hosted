export type VoiceDisconnectKind = 'explicit' | 'forced' | 'unclean';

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
