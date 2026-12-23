/**
 * Chronolog's one ML-DSA-65 implementation (FIPS 204): RustCrypto `ml-dsa` 0.1.2 compiled to a
 * zero-import wasm module (`rust/mldsa-wasm`, built and pinned by `tools/build-mldsa-wasm.mjs`).
 * Every host, browser, worker and reducer signs and verifies with these exact bytes, synchronously.
 *
 * The module compiles from the embedded copy on first use. A runtime that refuses to compile wasm at
 * run time (workerd) imports `@chronolog/protocol/mldsa65.wasm` statically and passes it to
 * `installMLDSA65Module` before the first signature.
 *
 * Callers go through `primitives.ts`, which fixes the context and keeps the verification memo.
 */
import { compileWasm, compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import { HostFaultError } from './errors.js'
import { MLDSA65_WASM_BASE64 } from './mldsa65-wasm.js'
import { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SEED_BYTES, MLDSA65_SIGNATURE_BYTES } from './standard-constants.js'

// IO region layout: rust/mldsa-wasm/src/lib.rs
const PUB = 0, SIG = 2048, CTX = 5376, SEED = 5632, RND = 5664, MU = 5696, OUT = 5760
const CHUNK_BYTES = 65536

interface MLDSA65Exports {
  readonly memory: WebAssembly.Memory
  io_ptr(): number
  chunk_ptr(): number
  public_key(): number
  sign_begin(contextLength: number): number
  absorb(length: number): number
  sign_end(): number
  verify_begin(contextLength: number): number
  verify_end(): number
  verify_mu(): number
  forget_signer(): void
  forget(): void
  key_expansions(): number
}
interface Loaded { readonly exports: MLDSA65Exports; readonly io: number; readonly chunk: number }

let installed: WebAssembly.Module | null = null
let loaded: Loaded | null = null

/** Use this compiled `mldsa65.wasm` (a runtime that cannot compile wasm at run time). Before first use only. */
export function installMLDSA65Module(module: WebAssembly.Module): void {
  if (loaded !== null) throw new Error('MLDSA65_ALREADY_LOADED: install the module before the first signature or verification')
  installed = module
}

function decodeBase64(text: string): Uint8Array<ArrayBuffer> {
  const fromBase64 = (Uint8Array as { fromBase64?: (s: string) => Uint8Array<ArrayBuffer> }).fromBase64
  if (typeof fromBase64 === 'function') return fromBase64(text)
  const binary = globalThis.atob(text)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

/** The compiled module the current instance came from: an instance that failed is replaced from it. */
let compiled: WebAssembly.Module | null = null
/** Keys expanded by instances that were replaced. */
let expandedBefore = 0

function hostFault(error: unknown): HostFaultError {
  return error instanceof HostFaultError ? error : new HostFaultError(`ML-DSA-65: ${String(error)}`, { cause: error })
}

/** The module has its whole memory from here on: a device that is short of it fails here and not in the middle of a check. */
function instantiate(module: WebAssembly.Module): Loaded {
  compiled = module
  const exports = instantiateWasm(module).exports as unknown as MLDSA65Exports
  return { exports, io: exports.io_ptr(), chunk: exports.chunk_ptr() }
}

let preloading: Promise<void> | null = null

/**
 * Compile the module asynchronously and load it, so the first signature or verification finds it
 * ready instead of compiling ~100 KB synchronously (docs/KERNEL_WORKER.md, "Compiling
 * WebAssembly"). Session open and worker start call it; calling it again is free. A module given to
 * `installMLDSA65Module` is used as is.
 */
export function preloadMLDSA65(): Promise<void> {
  if (loaded !== null) return Promise.resolve()
  preloading ??= (async () => {
    try {
      const module = installed ?? await compileWasm(decodeBase64(MLDSA65_WASM_BASE64), 'mldsa65')
      loaded ??= instantiate(module)
    } catch (error) {
      throw hostFault(error)
    } finally {
      preloading = null
    }
  })()
  return preloading
}

/** The loaded module; before any `preloadMLDSA65` finished, compiled here (counted as a sync compile). */
function load(): Loaded {
  if (loaded !== null) return loaded
  try {
    loaded = instantiate(installed ?? compiled ?? compileWasmSync(decodeBase64(MLDSA65_WASM_BASE64), 'mldsa65'))
  } catch (error) {
    throw hostFault(error)
  }
  return loaded
}

/**
 * Run one operation. If it throws, its instance is not used again (it may be left with half of an operation). A trap of the module comes out
 * as it is; anything else, such as a full stack, is a fault of this device.
 */
function once<T>(run: (m: Loaded) => T): T {
  const m = load()
  try {
    return run(m)
  } catch (error) {
    expandedBefore = mldsa65KeyExpansions()
    loaded = null
    throw error instanceof WebAssembly.RuntimeError ? error : hostFault(error)
  }
}

/**
 * Run one verification. A trap refuses the signature only if a fresh instance, which holds nothing from earlier calls, traps too: then the
 * input is the cause and every device comes to the same. It is not thrown, or anybody could stop every device with a signature made for it.
 */
function check(run: (m: Loaded) => boolean): boolean {
  try { return once(run) } catch (error) {
    if (!(error instanceof WebAssembly.RuntimeError)) throw error
  }
  try { return once(run) } catch (error) {
    if (!(error instanceof WebAssembly.RuntimeError)) throw error
    return false
  }
}

function memory(m: Loaded): Uint8Array {
  return new Uint8Array(m.exports.memory.buffer)
}

function absorbMessage(m: Loaded, message: Uint8Array): void {
  for (let at = 0; at < message.length; at += CHUNK_BYTES) {
    const part = message.subarray(at, Math.min(message.length, at + CHUNK_BYTES))
    memory(m).set(part, m.chunk)
    m.exports.absorb(part.length)
  }
}

/** How many keys the module has expanded so far (signing keys from seeds, verifying keys from encodings). */
export function mldsa65KeyExpansions(): number {
  return expandedBefore + (loaded === null ? 0 : loaded.exports.key_expansions() >>> 0)
}

/** The encoded public key (1952 bytes) of a 32-byte seed. */
export function mldsa65PublicKey(seed: Uint8Array): Uint8Array {
  if (seed.length !== MLDSA65_SEED_BYTES) throw new Error('MLDSA65_SEED_LENGTH')
  return once(m => {
    memory(m).set(seed, m.io + SEED)
    m.exports.public_key()
    return memory(m).slice(m.io + OUT, m.io + OUT + MLDSA65_PUBLIC_KEY_BYTES)
  })
}

/**
 * FIPS 204 ML-DSA.Sign (hedged): the signature of `message` under `context` by the key of `seed`,
 * with `randomness` (32 fresh random bytes) as the per-signature `rnd`.
 */
export function mldsa65Sign(seed: Uint8Array, message: Uint8Array, context: Uint8Array, randomness: Uint8Array): Uint8Array {
  if (seed.length !== MLDSA65_SEED_BYTES) throw new Error('MLDSA65_SEED_LENGTH')
  if (randomness.length !== 32) throw new Error('MLDSA65_RANDOMNESS_LENGTH')
  if (context.length > 255) throw new Error('MLDSA65_CONTEXT_LENGTH')
  const signature = once(m => {
    memory(m).set(context, m.io + CTX)
    memory(m).set(seed, m.io + SEED)
    m.exports.sign_begin(context.length)
    absorbMessage(m, message)
    memory(m).set(randomness, m.io + RND)
    return m.exports.sign_end() === 1 ? memory(m).slice(m.io + OUT, m.io + OUT + MLDSA65_SIGNATURE_BYTES) : null
  })
  if (signature === null) throw new Error('MLDSA65_SIGN_FAILED')
  return signature
}

/**
 * FIPS 204 ML-DSA.Verify of `signature` over `message` under `context`. Any malformed input is refused. Throws `HostFaultError` if this device
 * could not check it, which says nothing about the signature.
 */
export function mldsa65Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array, context: Uint8Array): boolean {
  if (publicKey.length !== MLDSA65_PUBLIC_KEY_BYTES || signature.length !== MLDSA65_SIGNATURE_BYTES || context.length > 255) return false
  return check(m => {
    memory(m).set(context, m.io + CTX)
    memory(m).set(publicKey, m.io + PUB)
    if (m.exports.verify_begin(context.length) !== 1) return false
    absorbMessage(m, message)
    memory(m).set(signature, m.io + SIG)
    return m.exports.verify_end() === 1
  })
}

/** FIPS 204 ML-DSA.Verify with an externally computed 64-byte µ. Throws like `mldsa65Verify`. */
export function mldsa65VerifyMu(publicKey: Uint8Array, mu: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== MLDSA65_PUBLIC_KEY_BYTES || signature.length !== MLDSA65_SIGNATURE_BYTES || mu.length !== 64) return false
  return check(m => {
    const mem = memory(m)
    mem.set(publicKey, m.io + PUB)
    mem.set(mu, m.io + MU)
    mem.set(signature, m.io + SIG)
    return m.exports.verify_mu() === 1
  })
}

/** Drop (and zeroize) the module's expanded signing key for `seed`, if it holds one. */
export function mldsa65ForgetSeed(seed: Uint8Array): void {
  if (loaded === null || seed.length !== MLDSA65_SEED_BYTES) return
  memory(loaded).set(seed, loaded.io + SEED)
  loaded.exports.forget_signer()
}

/** Drop every expanded key the module holds (signing keys are zeroized). */
export function mldsa65ForgetKeys(): void {
  loaded?.exports.forget()
}
