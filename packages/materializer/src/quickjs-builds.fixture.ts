/** Interpreters for tests: the one of this version, and others made of it. */
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { casRef, computeBlobDagHash } from '@chronolog/records'
import { interpreterBody } from './quickjs-interpreter.js'
import { DETERMINISM_PRELUDE } from './quickjs-prelude.js'
import { WasmReader } from './wasm-reader.js'

export const QUICKJS_WASM = new Uint8Array(readFileSync(createRequire(import.meta.url).resolve('@jitl/quickjs-ng-wasmfile-release-sync/wasm')))
export const refOf = (body: Uint8Array): string => casRef(computeBlobDagHash(body))

/** `wasm` with one more section at its end. */
export function withSection(wasm: Uint8Array, id: number, content: readonly number[]): Uint8Array {
  return new Uint8Array([...wasm, id, ...content.length < 128 ? [content.length] : [(content.length & 127) | 128, content.length >> 7], ...content])
}
/** The same program built on another day: only a custom section differs. */
export const builtAgain = (note: string): Uint8Array<ArrayBuffer> => interpreterBody(withSection(QUICKJS_WASM, 0, [5, ...utf8('build'), ...utf8(note)]), DETERMINISM_PRELUDE)

/** `wasm` with `from`, which its data has once, written as `to`. */
export function rewritten(wasm: Uint8Array, from: string, to: string): Uint8Array {
  const at = Buffer.from(wasm).indexOf(from)
  if (at < 0 || from.length !== to.length || decodeUtf8(wasm.subarray(at, at + from.length)) !== from) throw new Error(`QUICKJS_HAS_NO:${from}`)
  const out = wasm.slice()
  out.set(utf8(to), at)
  return out
}
/** `wasm` where the function that it exports as `name` does what `code` says, which leaves nothing for what comes after it to do. */
export function doing(wasm: Uint8Array, name: string, code: readonly number[]): Uint8Array {
  const r = new WasmReader(wasm), out = wasm.slice()
  let imported = 0, index = -1
  for (r.pos = 8; !r.done;) {
    const id = r.byte(), size = r.u32(), end = r.pos + size
    if (id === 2) for (let n = r.u32(); n > 0; n--) { r.name(); r.name(); if (r.byte() === 0) { r.u32(); imported++ } else { r.byte(); r.u32(); r.u32() } }
    if (id === 7) for (let n = r.u32(); n > 0; n--) { const exported = r.name(), kind = r.byte(), at = r.u32(); if (exported === name && kind === 0) index = at }
    if (id === 10) {
      r.u32()
      for (let at = imported; at < index; at++) r.skip(r.u32())
      // No locals, the code, and nothing but `nop` until the end
      const length = r.u32()
      out.fill(0x01, r.pos, r.pos + length - 1).set([0, ...code], r.pos)
      out[r.pos + length - 1] = 0x0b
    }
    r.pos = end
  }
  return out
}
/** The one this version comes with. */
export const OWN_BUILD = interpreterBody(QUICKJS_WASM, DETERMINISM_PRELUDE)
/** One that behaves otherwise: dividing a BigInt by zero gives another message, which a program can see. */
export const SAYS_OTHERWISE = interpreterBody(rewritten(QUICKJS_WASM, 'division by zero', 'division by null'), DETERMINISM_PRELUDE)
