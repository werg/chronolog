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

/** Many handles share one empty Merkle page root, but each needs its own result entry. */
export function buildManyPageHandlesWasiProcWasm(count: number): Uint8Array {
  const c = (n: number): number[] => [0x41, ...sleb(n)]
  const body = [
    1, 1, 0x7f, 0x03, 0x40, // local i32 counter, loop
    ...c(-1), ...c(4096), 0x10, 0, ...c(0), 0x10, 1, 0x1a, // commit(open(-1, 4096), 0)
    0x20, 0, ...c(1), 0x6a, 0x22, 0, ...c(count), 0x49, 0x0d, 0, 0x0b, 0x0b,
  ]
  return Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [2, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0]),
    ...section(2, [2, ...str('chronolog_pages'), ...str('open'), 0, 0, ...str('chronolog_pages'), ...str('commit'), 0, 0]),
    ...section(3, [1, 1]), ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 2]),
    ...section(10, [1, ...leb(body.length), ...body]),
  ])
}

/** Create/close uniquely named empty files whose directory metadata can exceed one CAS node. */
export function buildManyFilesWasiProcWasm(count = 8000, distinctContents = false): Uint8Array {
  const c = (n: number): number[] => [0x41, ...sleb(n)]
  const path = utf8('a'.repeat(200) + '/' + 'b'.repeat(245) + '0000')
  const table = utf8('0123456789abcdef')
  const body = [1, 1, 0x7f, 0x03, 0x40] // one i32 counter, then the creation loop
  for (let digit = 0; digit < 4; digit++) body.push(
    ...c(64 + path.length - 4 + digit), ...c(1024), 0x20, 0,
    ...c((3 - digit) * 4), 0x76, ...c(15), 0x71, 0x6a, 0x2d, 0, 0, 0x3a, 0, 0,
  )
  body.push(
    // path_open(preopen, path, create, ...), then close the resulting fd.
    ...c(3), ...c(0), ...c(64), ...c(path.length), ...c(1), 0x42, 0, 0x42, 0,
    ...c(0), ...c(32), 0x10, 0, 0x1a,
    ...(distinctContents ? [
      ...c(1200), 0x20, 0, 0x36, 2, 0,
      ...c(16), ...c(1200), 0x36, 2, 0, ...c(20), ...c(4), 0x36, 2, 0,
      ...c(32), 0x28, 2, 0, ...c(16), ...c(1), ...c(24), 0x10, 2, 0x1a,
    ] : []),
    ...c(32), 0x28, 2, 0, 0x10, 1, 0x1a,
    0x20, 0, ...c(1), 0x6a, 0x22, 0, ...c(count), 0x49, 0x0d, 0, 0x0b, 0x0b,
  )
  return Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [distinctContents ? 4 : 3, 0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f,
      0x60, 1, 0x7f, 1, 0x7f, 0x60, 0, 0,
      ...(distinctContents ? [0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f] : [])]),
    ...section(2, [distinctContents ? 3 : 2, ...str('wasi_snapshot_preview1'), ...str('path_open'), 0, 0,
      ...str('wasi_snapshot_preview1'), ...str('fd_close'), 0, 1,
      ...(distinctContents ? [...str('wasi_snapshot_preview1'), ...str('fd_write'), 0, 3] : [])]),
    ...section(3, [1, 2]), ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, distinctContents ? 3 : 2]),
    ...section(10, [1, ...leb(body.length), ...body]),
    ...section(11, [2, 0, ...c(64), 0x0b, ...leb(path.length), ...path,
      0, ...c(1024), 0x0b, ...leb(table.length), ...table]),
  ])
}

/**
 * Hand-assembled minimal valid `wasi-proc-v2` + `chronolog_pages` WASM module:
 * - Imports:
 *   0: wasi_snapshot_preview1.clock_time_get(i32, i64, i32) -> i32
 *   1: wasi_snapshot_preview1.random_get(i32, i32) -> i32
 *   2: wasi_snapshot_preview1.fd_write(i32, i32, i32, i32) -> i32
 *   3: chronolog_pages.open(i32, i32) -> i32
 *   4: chronolog_pages.write(i32, i32, i32, i32) -> i32
 *   5: chronolog_pages.commit(i32, i32) -> i32
 * - Exports: `memory` (1 page), `_start()`
 * - `_start()` calls:
 *   - `clock_time_get(0, 0n, 64)` -> writes 8 bytes at offset 64
 *   - `random_get(72, 16)` -> writes 16 bytes at offset 72
 *   - `fd_write(1, iov@0 {ptr=64, len=24}, 1, 32)` -> emits 24 bytes (time + rand) to stdout
 *   - `h = chronolog_pages.open(-1, 4096)`
 *   - `chronolog_pages.write(h, 4090, 64, 24)` -> spans pages 0 and 1
 *   - `chronolog_pages.commit(h, 128)` -> commits MerklePageFile root
 */
export function buildTestWasiProcWasm(options: { readonly pageSlot?: number; readonly afterCommit?: 'trap' | 'loop' } = {}): Uint8Array {
  // Types:
  // 0: (i32, i64, i32) -> i32
  // 1: (i32, i32) -> i32
  // 2: (i32, i32, i32, i32) -> i32
  // 3: () -> ()
  const typeSec = section(1, [
    4,
    0x60, 3, 0x7f, 0x7e, 0x7f, 1, 0x7f,
    0x60, 2, 0x7f, 0x7f, 1, 0x7f,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
    0x60, 0, 0,
  ])
  const importSec = section(2, [
    6,
    ...str('wasi_snapshot_preview1'), ...str('clock_time_get'), 0x00, 0,
    ...str('wasi_snapshot_preview1'), ...str('random_get'), 0x00, 1,
    ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 2,
    ...str('chronolog_pages'), ...str('open'), 0x00, 1,
    ...str('chronolog_pages'), ...str('write'), 0x00, 2,
    ...str('chronolog_pages'), ...str('commit'), 0x00, 1,
  ])
  const funcSec = section(3, [1, 3])
  const memSec = section(5, [1, 0x01, 1, 2]) // min 1 page, max 2 pages
  const exportSec = section(7, [
    2,
    ...str('memory'), 0x02, 0,
    ...str('_start'), 0x00, 6,
  ])
  // Data segment at offset 0: iov { ptr: 64 (0x40), len: 24 (0x18) }
  const dataSec = section(11, [
    1,
    0, 0x41, 0, 0x0b,
    8,
    64, 0, 0, 0,
    24, 0, 0, 0,
  ])
  const body = [
    1, 1, 0x7f, // 1 local i32 (handle)
    // clock_time_get(0, 0n, 64)
    0x41, ...sleb(0), 0x42, 0, 0x41, ...sleb(64), 0x10, 0, 0x1a,
    // random_get(72, 16)
    0x41, ...sleb(72), 0x41, ...sleb(16), 0x10, 1, 0x1a,
    // fd_write(1, 0, 1, 32)
    0x41, ...sleb(1), 0x41, ...sleb(0), 0x41, ...sleb(1), 0x41, ...sleb(32), 0x10, 2, 0x1a,
    // local 0 = chronolog_pages.open(-1, 4096)
    0x41, ...sleb(options.pageSlot ?? -1), 0x41, ...sleb(4096), 0x10, 3, 0x21, 0,
    // chronolog_pages.write(local 0, 4090, 64, 24)
    0x20, 0, 0x41, ...sleb(4090), 0x41, ...sleb(64), 0x41, ...sleb(24), 0x10, 4, 0x1a,
    // chronolog_pages.commit(local 0, 128)
    0x20, 0, 0x41, ...sleb(128), 0x10, 5, 0x1a,
    ...(options.afterCommit === 'trap' ? [0x00] : options.afterCommit === 'loop' ? [0x03, 0x40, 0x0c, 0, 0x0b] : []),
    0x0b,
  ]
  const codeSec = section(10, [1, ...leb(body.length), ...body])
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
    ...dataSec,
  ])
}

/** Echo explicit argv/environment/stdin, copy stdin to out.txt, then exit with the chosen code. */
export function buildInvocationWasiProcWasm(exitCode = 0): Uint8Array {
  const types = section(1, [
    5,
    0x60, 2, 0x7f, 0x7f, 1, 0x7f,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
    0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f,
    0x60, 1, 0x7f, 0,
    0x60, 0, 0,
  ])
  const imports = section(2, [
    8,
    ...str('wasi_snapshot_preview1'), ...str('args_sizes_get'), 0, 0,
    ...str('wasi_snapshot_preview1'), ...str('args_get'), 0, 0,
    ...str('wasi_snapshot_preview1'), ...str('environ_sizes_get'), 0, 0,
    ...str('wasi_snapshot_preview1'), ...str('environ_get'), 0, 0,
    ...str('wasi_snapshot_preview1'), ...str('fd_read'), 0, 1,
    ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0, 1,
    ...str('wasi_snapshot_preview1'), ...str('path_open'), 0, 2,
    ...str('wasi_snapshot_preview1'), ...str('proc_exit'), 0, 3,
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
    ...c(108), ...load(36), 0x36, 2, 0,
    ...c(116), ...load(88), 0x36, 2, 0,
    ...c(1), ...c(96), ...c(3), ...c(124), 0x10, 5, 0x1a,
    ...c(2), ...c(96), ...c(1), ...c(124), 0x10, 5, 0x1a,
    ...c(3), ...c(0), ...c(1200), ...c(7), ...c(9), 0x42, 0, 0x42, 0, ...c(0), ...c(72), 0x10, 6, 0x1a,
    ...load(72), ...c(112), ...c(1), ...c(124), 0x10, 5, 0x1a,
    ...c(exitCode), 0x10, 7, 0x0b,
  ]
  const data = section(11, [
    3,
    0, ...c(80), 0x0b, 8, 0, 4, 0, 0, 64, 0, 0, 0,
    0, ...c(96), 0x0b, 24,
    128, 0, 0, 0, 0, 0, 0, 0,
    0, 2, 0, 0, 0, 0, 0, 0,
    0, 4, 0, 0, 0, 0, 0, 0,
    0, ...c(1200), 0x0b, 7, ...utf8('out.txt'),
  ])
  return Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...types, ...imports, ...section(3, [1, 4]), ...section(5, [1, 1, 1, 2]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 8]),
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
