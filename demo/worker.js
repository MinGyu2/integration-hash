// Hashing worker: keeps the page responsive while large files are hashed.
//
// Request:  { id, algos: "sha256,md5", xofLen: number | null, source: Blob | Uint8Array }
// Replies:  { id, type: "progress", bytes }
//           { id, type: "done", result: { size, hashes }, elapsedMs }
//           { id, type: "error", message }
import init, { MultiHasher } from "../pkg/integration_hash.js";

const ready = init();
const PROGRESS_INTERVAL_MS = 100;

self.onmessage = async ({ data: req }) => {
  const { id, algos, xofLen, source } = req;
  let hasher;
  try {
    await ready;
    hasher = new MultiHasher(algos, xofLen ?? undefined);
    const started = performance.now();

    if (source instanceof Blob) {
      const reader = source.stream().getReader();
      let bytes = 0;
      let lastReport = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        hasher.update(value);
        bytes += value.byteLength;
        const now = performance.now();
        if (now - lastReport >= PROGRESS_INTERVAL_MS) {
          lastReport = now;
          self.postMessage({ id, type: "progress", bytes });
        }
      }
    } else {
      hasher.update(source);
    }

    const result = JSON.parse(hasher.finalize()); // finalize frees the hasher
    hasher = undefined;
    self.postMessage({ id, type: "done", result, elapsedMs: performance.now() - started });
  } catch (err) {
    hasher?.free();
    self.postMessage({ id, type: "error", message: String(err?.message ?? err) });
  }
};
