import { createReadStream, existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { create } from 'tar-v8';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { extract } from '../stubs/mediasoup-tar-compat/index.mjs';

describe('mediasoup tar compatibility adapter', () => {
  let root: string;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), 'mediasoup-tar-'));
  });

  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('emits finish after the downloaded archive has been extracted', async () => {
    const source = join(root, 'source');
    const destination = join(root, 'destination');
    await mkdir(source);
    await mkdir(destination);
    await writeFile(join(source, 'worker.txt'), 'synthetic worker');
    const archive = join(root, 'worker.tgz');
    await create({ cwd: source, file: archive, gzip: true }, ['worker.txt']);

    const target = extract({ cwd: destination, newer: false, strict: true });
    const worker = join(destination, 'worker.txt');
    let contentsAtFinish: string | undefined;
    target.once('finish', () => {
      if (existsSync(worker)) contentsAtFinish = readFileSync(worker, 'utf8');
    });
    await pipeline(createReadStream(archive, { highWaterMark: 17 }), target);

    expect(contentsAtFinish).toBe('synthetic worker');
  });

  it('forwards invalid archive errors without emitting finish', async () => {
    const target = extract({ cwd: root, newer: false, strict: true });
    const finish = vi.fn();
    target.once('finish', finish);

    await expect(pipeline(Readable.from([Buffer.from('not an archive')]), target)).rejects.toThrow();
    expect(finish).not.toHaveBeenCalled();
  });
});
