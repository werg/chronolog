/** A process's memory as a copy: for a `fork`, for one whose instance is let go, and on the way to a worker and back. */
import type { DynamicLinkState } from './wasm-dynamic-linking.js'
import { base64ToBytes, compileWasmSync, instantiateWasm } from '@chronolog/canonical'

/**
 * `next(at, end)`: the first 64-byte block at or after `at` of an imported memory with a byte that is
 * not zero, or `end`. JavaScript takes several times as long to find that out.
 * (module (import "m" "memory" (memory 0))
 *   (func (export "next") (param $at i32) (param $end i32) (result i32)
 *     (loop $l (result i32)
 *       (if (i32.ge_u (local.get $at) (local.get $end)) (then (return (local.get $end))))
 *       (if (i64.ne (the i64.or of the eight i64.load at $at) (i64.const 0)) (then (return (local.get $at))))
 *       (local.set $at (i32.add (local.get $at) (i32.const 64)))
 *       (br $l))))
 */
export const SCAN_WASM = 'AGFzbQEAAAABBwFgAn9/AX8CDQEBbQZtZW1vcnkCAAADAgEABwgBBG5leHQAAApUAVIAA38gACABTwRAIAEPCyAAKQMAIAApAwiEIAApAxAgACkDGISEIAApAyAgACkDKIQgACkDMCAAKQM4hISEQgBSBEAgAA8LIABBwABqIQAMAAsL'
let scanModule: WebAssembly.Module | undefined
export const COPY_PAGE = 4096

/** The offsets of the 4 KiB pages of `memory` that hold anything but zeros. */
export function writtenPages(memory: WebAssembly.Memory, end: number): number[] {
  scanModule ??= compileWasmSync(base64ToBytes(SCAN_WASM), 'wasi-proc-v3.scan')
  const next = instantiateWasm(scanModule, { m: { memory } }).exports.next as (at: number, end: number) => number
  const pages: number[] = []
  for (let at = next(0, end) >>> 0; at < end; at = next(at, end) >>> 0) {
    at -= at % COPY_PAGE
    pages.push(at)
    at += COPY_PAGE
    if (at >= end) break
  }
  return pages
}

/** A copy of a process's memory and globals: what a forked process starts from, or one whose instance was let go. */
export interface ProcessImage {
  /** The memory's size, and where its pages that are not zero are (`writtenPages`). */
  readonly size: number
  readonly pages: readonly number[]
  /** The memory itself, or (`packed`) those pages alone, in a row. */
  readonly memory: Uint8Array
  readonly packed: boolean
  readonly globals: readonly (number | bigint | Uint8Array)[]
  /** The libraries it has loaded, and the globals of each. */
  readonly libraries?: { readonly state: DynamicLinkState; readonly globals: readonly (readonly (number | bigint | Uint8Array)[])[] }
}

/** The image of a process with this memory and these globals: its pages in a row. */
export function imageOf(memory: WebAssembly.Memory, { globals, libraries }: Pick<ProcessImage, 'globals' | 'libraries'>): ProcessImage {
  const from = new Uint8Array(memory.buffer), pages = writtenPages(memory, from.length), packed = new Uint8Array(pages.length * COPY_PAGE)
  pages.forEach((at, i) => { packed.set(from.subarray(at, at + COPY_PAGE), i * COPY_PAGE) })
  return { size: from.length, pages, memory: packed, packed: true, globals, ...(libraries === undefined ? {} : { libraries }) }
}

/**
 * Give `to`, the memory of an instance that has not run, the bytes of `from`. `own`: the pages its data segments fill. Pages that are zero in both are left alone:
 * most of a process's memory is stack it never reached, and writing there would make the host find room for all of it at each fork.
 */
export function copyImage(own: readonly number[], from: ProcessImage, to: WebAssembly.Memory): void {
  const target = new Uint8Array(to.buffer), written = new Set(from.pages)
  for (const at of own) if (!written.has(at)) target.fill(0, at, at + COPY_PAGE)
  from.pages.forEach((at, i) => { target.set(from.memory.subarray(from.packed ? i * COPY_PAGE : at, (from.packed ? i * COPY_PAGE : at) + COPY_PAGE), at) })
}
