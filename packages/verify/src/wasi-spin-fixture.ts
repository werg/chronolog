/**
 * The smallest `wasi-proc-v3` program for reducer-host tests: it counts down `loops` times (fuel
 * and wall time grow with it) and writes `message` to stdout with `fd_write`.
 */
import { utf8 } from '@chronolog/canonical'

function uleb(n: number): number[] {
  const out: number[] = []
  let v = n >>> 0
  do {
    let b = v & 0x7f
    v >>>= 7
    if (v !== 0) b |= 0x80
    out.push(b)
  } while (v !== 0)
  return out
}

function str(s: string): number[] {
  const b = utf8(s)
  return [...uleb(b.byteLength), ...b]
}

function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body]
}

function i32Const(n: number): number[] {
  const out: number[] = [0x41]
  let v = n | 0
  let more = true
  while (more) {
    let b = v & 0x7f
    v >>= 7
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) more = false
    else b |= 0x80
    out.push(b)
  }
  return out
}

export function wasiSpinWasm(message: string, loops: number): Uint8Array<ArrayBuffer> {
  const msg = utf8(message)
  // Memory: 0..7 iov { ptr = 16, len }, 8..11 nwritten, 16.. the message
  const data = new Uint8Array(16 + msg.byteLength)
  const dv = new DataView(data.buffer)
  dv.setUint32(0, 16, true)
  dv.setUint32(4, msg.byteLength, true)
  data.set(msg, 16)
  const body = [
    1, 1, 0x7f, // one i32 local: the counter
    ...i32Const(loops), 0x21, 0,
    0x02, 0x40, 0x03, 0x40, // block, loop
    0x20, 0, 0x45, 0x0d, 1, // counter == 0: leave
    0x20, 0, ...i32Const(1), 0x6b, 0x21, 0, // counter -= 1
    0x0c, 0, // again
    0x0b, 0x0b,
    ...i32Const(1), ...i32Const(0), ...i32Const(1), ...i32Const(8), 0x10, 0x00, 0x1a, // fd_write(1, iov, 1, &n)
    0x0b,
  ]
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0]),
    ...section(2, [1, ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 0]),
    ...section(3, [1, 1]),
    ...section(5, [1, 0x01, 1, 2]),
    ...section(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 1]),
    ...section(10, [1, ...uleb(body.length), ...body]),
    ...section(11, [1, 0x00, ...i32Const(0), 0x0b, ...uleb(data.byteLength), ...data]),
  ])
}
