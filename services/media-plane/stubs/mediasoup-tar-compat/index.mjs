import { PassThrough, Writable } from 'node:stream';
import { extract as extractArchive } from 'tar-v8';

// Mediasoup pipes its download into tar 7's Writable and waits for finish.
// Tar 8 consumes an async iterable and resolves after filesystem writes finish.
export function extract({ cwd, newer, strict }) {
  const input = new PassThrough();
  const extraction = Promise.resolve().then(() =>
    extractArchive({ input, cwd, newer, strict }),
  );
  const destination = new Writable({
    write(chunk, encoding, callback) {
      input.write(chunk, encoding, callback);
    },
    final(callback) {
      input.end();
      extraction.then(() => callback(), callback);
    },
    destroy(error, callback) {
      input.destroy();
      callback(error);
    },
  });
  // A rejected extraction must reach the worker installer's source-build fallback.
  extraction.catch(error => destination.destroy(error));
  return destination;
}
