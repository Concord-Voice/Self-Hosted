import { execFile } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const controlPlane = fileURLToPath(new URL('../../../control-plane/', import.meta.url));

// Run the cold Go build once per suite, outside the voice protocol deadlines.
// Each broker still owns a separate config, operator identity and JetStream store.
export async function prepareNatsCredentials() {
  const supplied = process.env.NATS_TEST_FIXTURE_DIR;
  if (supplied) return { directory: supplied, cleanup: undefined };

  const directory = await mkdtemp(join(tmpdir(), 'concord-nats-credentials-'));
  const cleanup = () => rm(directory, { recursive: true, force: true });
  try {
    await promisify(execFile)('go', ['run', './cmd/natstest-gen', '--output', directory], {
      cwd: controlPlane,
      timeout: 110_000,
    });
    return { directory, cleanup };
  } catch (error) {
    await cleanup();
    throw error;
  }
}
