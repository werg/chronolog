/**
 * Rattle-proved Guard Core Wasm bridge.
 *
 * Runs the zero-import, zero-axiom WebAssembly module compiled & proved directly over its `.wasm`
 * bytes by Chronolog's Rattle fork (`chronolog-rattle/chronolog/guard/`, `Wasm.Promise.FileKeeps Passes`).
 * Verifies the module's pinned SHA-256 before instantiating.
 */
import { bytesToHex, compileWasmSync, hexToBytes, instantiateWasm, sha256Sync } from '@chronolog/peer-session/canonical'
import { computeCasHash } from '@chronolog/peer-session/kernel'
import type { PlaceKind, Sentence } from './app.js'
import { embeddedGuardWasmBytes } from './guard-wasm-bytes.js'

/** Pinned raw SHA-256 of the zero-import linked `packages/ui/wasm/guard.wasm` module. */
export const GUARD_WASM_SHA256 = '357409a15db216d32a955158a48a364200f6956b06408542f639b19d9ec401ca'

export type GuardWasmVerdict = 'permit' | 'sheet' | 'deny'

export interface GuardWasmInput {
  /** 32-byte digest of `means(currentState, me, cmd)` (or 32 zero bytes if disallowed). */
  readonly currentMeansDigest: Uint8Array
  /** 32-byte digest of `means(seenState, me, cmd)`. */
  readonly seenMeansDigest: Uint8Array
  /** 32-byte digest of the sending place's rendered sentence. */
  readonly renderedMeansDigest: Uint8Array
  readonly allowed: boolean
  readonly expectedKind: PlaceKind
  readonly actualKind: PlaceKind
  readonly unreadCount: number
  readonly gestureFresh: boolean
}

const KIND_CODE: Readonly<Record<PlaceKind, bigint>> = { action: 0n, input: 1n, form: 2n, sheet: 3n }
const ZERO_DIGEST = new Uint8Array(32)
const encoder = new TextEncoder()

/** Canonical 32-byte digest of a `Sentence` (or 32 zero bytes if null) using Chronolog's `computeCasHash`. */
export function sentenceDigest(s: Sentence | null): Uint8Array {
  if (!s) return ZERO_DIGEST
  const canonical = JSON.stringify([s.kind, s.title, s.fields.map(f => [f.label, f.value]), s.confirm, s.lang])
  return hexToBytes(computeCasHash(encoder.encode(canonical), []))
}

function writeDigest(dv: DataView, wordOffset: number, bytes: Uint8Array): void {
  if (bytes.length !== 32) throw new Error(`Guard Wasm digest must be 32 bytes, got ${bytes.length}`)
  const src = new DataView(bytes.buffer, bytes.byteOffset, 32)
  for (let i = 0; i < 4; i++) dv.setBigUint64((wordOffset + i) * 8, src.getBigUint64(i * 8, true), true)
}

/** Instantiated Rattle-proved Guard Wasm evaluator (single-call isolated Wasm instance per decision). */
export class ProvedGuardWasm {
  private constructor(readonly module: WebAssembly.Module) {}

  /** Refuses any other module than the pinned one. */
  static fromBytes(bytes: Uint8Array): ProvedGuardWasm {
    const hex = bytesToHex(sha256Sync(bytes))
    if (hex !== GUARD_WASM_SHA256) throw new Error(`Guard Wasm SHA-256 mismatch: expected ${GUARD_WASM_SHA256}, got ${hex}`)
    const module = compileWasmSync(bytes, 'ui-guard')
    if (WebAssembly.Module.imports(module).length !== 0) throw new Error('Guard Wasm must have zero imports')
    return new ProvedGuardWasm(module)
  }

  decide(input: GuardWasmInput): GuardWasmVerdict {
    const buf = new Uint8Array(136)
    const dv = new DataView(buf.buffer)
    writeDigest(dv, 0, input.currentMeansDigest)
    writeDigest(dv, 4, input.seenMeansDigest)
    writeDigest(dv, 8, input.renderedMeansDigest)
    dv.setBigUint64(12 * 8, input.allowed ? 1n : 0n, true)
    dv.setBigUint64(13 * 8, KIND_CODE[input.expectedKind], true)
    dv.setBigUint64(14 * 8, KIND_CODE[input.actualKind], true)
    dv.setBigUint64(15 * 8, BigInt(Math.max(0, input.unreadCount)), true)
    dv.setBigUint64(16 * 8, input.gestureFresh ? 1n : 0n, true)

    const inst = instantiateWasm(this.module)
    const { memory, alloc, call } = inst.exports as {
      readonly memory: WebAssembly.Memory
      readonly alloc: (len: number) => number
      readonly call: (ptr: number, len: number) => bigint
    }
    const ptr = alloc(136)
    new Uint8Array(memory.buffer, ptr, 136).set(buf)
    const packed = call(ptr, 136)
    const outPtr = Number(packed >> 32n), outLen = Number(packed & 0xffffffffn)
    if (outLen !== 1) return 'deny'
    const code = new Uint8Array(memory.buffer, outPtr, 1)[0]
    return code === 1 ? 'permit' : code === 2 ? 'sheet' : 'deny'
  }
}

let cachedDefaultGuard: ProvedGuardWasm | null = null

/** Cached singleton of the pinned, Rattle-proved Guard Wasm module for use in every `CommandGuard`. */
export function defaultProvedGuardWasm(): ProvedGuardWasm {
  return (cachedDefaultGuard ??= ProvedGuardWasm.fromBytes(embeddedGuardWasmBytes()))
}
