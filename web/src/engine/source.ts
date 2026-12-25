// A random-access byte source. In the browser it wraps a File (File.slice -> arrayBuffer), so a multi-GB
// recording is never loaded whole; in tests it wraps a Uint8Array.

export interface ByteSource {
  readonly size: number;
  read(offset: number, length: number): Promise<Uint8Array>;
}

export function fromBytes(b: Uint8Array): ByteSource {
  return {
    size: b.length,
    async read(offset, length) {
      return b.subarray(offset, Math.min(b.length, offset + length));
    },
  };
}

export function fromBlob(f: Blob): ByteSource {
  return {
    size: f.size,
    async read(offset, length) {
      return new Uint8Array(await f.slice(offset, offset + length).arrayBuffer());
    },
  };
}

/** Read up to `window` bytes per call, in order, over [offset, offset+length). */
export async function* chunks(src: ByteSource, offset: number, length: number, window = 4 * 1024 * 1024) {
  let o = offset;
  const end = offset + length;
  while (o < end) {
    const n = Math.min(window, end - o);
    const b = await src.read(o, n);
    if (b.length === 0) return;
    yield b;
    o += b.length;
  }
}
