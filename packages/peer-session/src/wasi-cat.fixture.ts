/** A WASI program that prints one file, `cat <path>` with the path built in, and a reducer that runs it. */
import { utf8 } from '@chronolog/canonical'

const uleb = (n: number): number[] => { const out: number[] = []; let v = n >>> 0; do { let b = v & 0x7f; v >>>= 7; if (v !== 0) b |= 0x80; out.push(b) } while (v !== 0); return out }
const str = (s: string): number[] => { const b = utf8(s); return [...uleb(b.byteLength), ...b] }
const section = (id: number, body: number[]): number[] => [id, ...uleb(body.length), ...body]
const i32 = (n: number): number[] => {
  const out: number[] = [0x41]
  let v = n | 0, more = true
  while (more) { let b = v & 0x7f; v >>= 7; if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) more = false; else b |= 0x80; out.push(b) }
  return out
}
/** Prints the file at `path`. */
export function catWasm(path: string): Uint8Array {
  const at = 64, name = utf8(path)
  const data = new Uint8Array(at + name.byteLength)
  data.set(name, at)
  const IOV = 0, NREAD = 8, FD = 12, BUF = 512
  const body = [0,
    // path_open(3, 0, path, len, 0, 0, 0, 0, &fd)
    ...i32(3), ...i32(0), ...i32(at), ...i32(name.byteLength), ...i32(0), 0x42, 0, 0x42, 0, ...i32(0), ...i32(FD), 0x10, 2, 0x1a,
    // fd_read(fd, iov{BUF, 256}, 1, &n)
    ...i32(IOV), ...i32(BUF), 0x36, 2, 0, ...i32(IOV + 4), ...i32(256), 0x36, 2, 0,
    ...i32(FD), 0x28, 2, 0, ...i32(IOV), ...i32(1), ...i32(NREAD), 0x10, 1, 0x1a,
    // fd_write(1, iov{BUF, n}, 1, &n)
    ...i32(IOV + 4), ...i32(NREAD), 0x28, 2, 0, 0x36, 2, 0,
    ...i32(1), ...i32(IOV), ...i32(1), ...i32(NREAD), 0x10, 0, 0x1a,
    0x0b]
  return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [3, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0, 0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f]),
    ...section(2, [3, ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0, 0, ...str('wasi_snapshot_preview1'), ...str('fd_read'), 0, 0,
      ...str('wasi_snapshot_preview1'), ...str('path_open'), 0, 2]),
    ...section(3, [1, 1]),
    ...section(5, [1, 0x01, 1, 2]),
    ...section(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 3]),
    ...section(10, [1, ...uleb(body.length), ...body]),
    ...section(11, [1, 0x00, ...i32(0), 0x0b, ...uleb(data.byteLength), ...data]),
  ])
}

/** A reducer whose every write runs the one program of its binding, and keeps what that printed. */
export const RUNNER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['cat'], timeMs: tx.authorTimestampMs, intentId: tx.opId }, context: {} });
    return { ok: true, state: out.rejected ?? out.stdout };
  },
  query(state) { return state ?? null; },
};`
