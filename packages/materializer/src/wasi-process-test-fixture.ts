import { utf8 } from '@chronolog/canonical'

/** Encode unsigned LEB128 for hand-assembled minimal WASM test modules. */
export function leb(n: number): number[] {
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

/** Encode signed LEB128 (i32.const). */
export function sleb(n: number): number[] {
  const out: number[] = []
  let v = n | 0
  for (;;) {
    const b = v & 0x7f
    v >>= 7
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b)
      return out
    }
    out.push(b | 0x80)
  }
}

export function section(id: number, body: readonly number[]): number[] {
  return [id, ...leb(body.length), ...body]
}

export function str(s: string): number[] {
  const b = utf8(s)
  return [...leb(b.length), ...b]
}

/** Writes its arguments and up to 1 KiB of its standard input to its output and its environment to its errors, then exits with the chosen code. */
export function buildInvocationWasiProcWasm(exitCode = 0): Uint8Array {
  const types = section(1, [
    4,
    0x60, 2, 0x7f, 0x7f, 1, 0x7f,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
    0x60, 1, 0x7f, 0,
    0x60, 0, 0,
  ])
  const imports = section(2, [
    7,
    ...str('wasi_snapshot_preview1'), ...str('args_sizes_get'), 0, 0,
    ...str('wasi_snapshot_preview1'), ...str('args_get'), 0, 0,
    ...str('wasi_snapshot_preview1'), ...str('environ_sizes_get'), 0, 0,
    ...str('wasi_snapshot_preview1'), ...str('environ_get'), 0, 0,
    ...str('wasi_snapshot_preview1'), ...str('fd_read'), 0, 1,
    ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0, 1,
    ...str('wasi_snapshot_preview1'), ...str('proc_exit'), 0, 2,
  ])
  const c = (n: number): number[] => [0x41, ...sleb(n)]
  const load = (ptr: number): number[] => [...c(ptr), 0x28, 2, 0]
  const body = [
    0,
    ...c(0), ...c(4), 0x10, 0, 0x1a,
    ...c(8), ...c(128), 0x10, 1, 0x1a,
    ...c(32), ...c(36), 0x10, 2, 0x1a,
    ...c(40), ...c(512), 0x10, 3, 0x1a,
    ...c(0), ...c(80), ...c(1), ...c(88), 0x10, 4, 0x1a,
    ...c(100), ...load(4), 0x36, 2, 0,
    ...c(108), ...load(88), 0x36, 2, 0,
    ...c(116), ...load(36), 0x36, 2, 0,
    ...c(1), ...c(96), ...c(2), ...c(124), 0x10, 5, 0x1a,
    ...c(2), ...c(112), ...c(1), ...c(124), 0x10, 5, 0x1a,
    ...c(exitCode), 0x10, 6, 0x0b,
  ]
  const data = section(11, [
    2,
    0, ...c(80), 0x0b, 8, 0, 4, 0, 0, 0, 4, 0, 0,
    0, ...c(96), 0x0b, 24,
    128, 0, 0, 0, 0, 0, 0, 0,
    0, 4, 0, 0, 0, 0, 0, 0,
    0, 2, 0, 0, 0, 0, 0, 0,
  ])
  return Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...types, ...imports, ...section(3, [1, 3]), ...section(5, [1, 1, 1, 2]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 7]),
    ...section(10, [1, ...leb(body.length), ...body]), ...data,
  ])
}

/** One bounded guest import call, with an optional initialized iovec/path buffer. */
export function buildWasiImportCallWasm(
  name: string, args: readonly (number | bigint)[],
  options: { readonly module?: string; readonly data?: Uint8Array } = {},
): Uint8Array {
  const body = [0, ...args.flatMap(n => typeof n === 'bigint' ? [0x42, ...sleb(Number(n))] : [0x41, ...sleb(n)]), 0x10, 0, 0x1a, 0x0b]
  return Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [2, 0x60, ...leb(args.length), ...args.map(n => typeof n === 'bigint' ? 0x7e : 0x7f), 1, 0x7f, 0x60, 0, 0]),
    ...section(2, [1, ...str(options.module ?? 'wasi_snapshot_preview1'), ...str(name), 0, 0]),
    ...section(3, [1, 1]), ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 1]),
    ...section(10, [1, ...leb(body.length), ...body]),
    ...(options.data === undefined ? [] : section(11, [1, 0, 0x41, 0, 0x0b, ...leb(options.data.length), ...options.data])),
  ])
}
