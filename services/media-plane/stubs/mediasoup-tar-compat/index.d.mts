import type { Writable } from 'node:stream';

export function extract(options: {
  cwd: string;
  newer?: boolean;
  strict?: boolean;
}): Writable;
