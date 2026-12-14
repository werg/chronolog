// Builds are derivations too (docs/WASI_DYNAMIC_LINKING.md, "Builds as claimed derivations"): a
// program compiled from source bytes under a compiler profile and limits is the same on every
// device, so it is named by a key, stored, claimed and fetched instead of compiled again.
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  resolveContinuationCompileOptions, sideCompileOptions, type WasmContinuationCompileOptions,
} from './wasm-continuation-compiler.js'
import { WASM_CONTINUATION_COMPILER, WASM_CONTINUATION_RESIDENT_TRANSFORM, WASM_CONTINUATION_TRANSFORM, type WasmContinuationProgram } from './wasm-continuation-prototype.js'

/** Every build format starts so; a claim whose runtime does not is no build claim. */
export const BUILD_FORMAT_PREFIX = 'chronolog-build/'

/** What a build is made from: its format, the source's hash, the compiler profile and the limits. */
export interface BuildSpec {
  /** What is built, and how: `chronolog-build/<kind>/v<n>`. */
  readonly format: string
  /** The hex SHA-256 of the source bytes. */
  readonly source: string
  /** The compiler and every option that changes its output. */
  readonly profile: Readonly<Record<string, JsonValue>>
  /** The limits the program is built for. */
  readonly limits: Readonly<Record<string, number>>
}

/** A build's key: the hex SHA-256 of its spec's canonical JSON. */
export function buildKey(spec: BuildSpec): string {
  if (!spec.format.startsWith(BUILD_FORMAT_PREFIX)) throw new Error('BUILD_FORMAT_INVALID')
  if (!/^[0-9a-f]{64}$/u.test(spec.source)) throw new Error('BUILD_SOURCE_INVALID')
  return bytesToHex(sha256Sync(utf8(canonicalJson({ format: spec.format, source: spec.source, profile: spec.profile, limits: spec.limits }))))
}

/**
 * Builds kept beyond one run: a device's own, and those other devices claimed. A build taken from
 * here is checked against what its key names, and compiled instead when it is not that build.
 */
export interface ProgramBuilds {
  /** The stored program (its manifest hash) for a build key, when one may be taken. */
  find(key: string): string | undefined
  /** This device compiled the build `key` (of `format`), stored as `programRef`. */
  built(key: string, programRef: string, format: string): void
  /**
   * Who claimed a build of `key`, trusted or not, so a page can name whose build its own matches:
   * each signer's first claim of each program (`outputRoot`), when its fact says (`atMs`, the
   * author's time; null when it names none), earliest first. Claims by a banned or removed signer
   * are left out.
   */
  claims(key: string): readonly ProgramBuildClaim[]
}

/** One signer's claim of a build (`ProgramBuilds.claims`). */
export interface ProgramBuildClaim {
  readonly signerHex: string
  /** The claimed program (`cas:sha256-`), as `built` stores it. */
  readonly outputRoot: string
  readonly atMs: number | null
}

/** A Wasm continuation program (`compileWasmContinuation`): mains, jobs and side modules alike. */
export const WASM_CONTINUATION_BUILD_FORMAT = 'chronolog-build/wasm-continuation/v1' as const

/** The key of the continuation program `compileWasmContinuation(source, options)` gives, for the source with hash `sourceHash`. */
export function continuationBuildKey(sourceHash: string, options: WasmContinuationCompileOptions): string {
  const { maxMemoryBytes, stackMemoryBytes, maxCounterBytes, allowWasi, side, polls, optimize, residency } = resolveContinuationCompileOptions(options)
  return buildKey({
    format: WASM_CONTINUATION_BUILD_FORMAT, source: sourceHash,
    // A resident build (docs/LAZY_MEMORY.md, B) is another program: its transform names it.
    profile: { transform: residency ? WASM_CONTINUATION_RESIDENT_TRANSFORM : WASM_CONTINUATION_TRANSFORM, compiler: WASM_CONTINUATION_COMPILER, polls, optimize, allowWasi, side },
    limits: { maxMemoryBytes, stackMemoryBytes, maxCounterBytes },
  })
}

/** The key of side module `sideHash`'s build for `main`: its limits and profile. */
export function sideBuildKey(main: WasmContinuationProgram, sideHash: string): string {
  return continuationBuildKey(sideHash, sideCompileOptions(main))
}

/**
 * Whether `program` is the build `continuationBuildKey(sourceHash, options)` names, as far as the
 * program shows: its source, transform, compiler profile and limits, and bytes its module hash names.
 */
export function isContinuationBuildOf(program: WasmContinuationProgram, sourceHash: string, options: WasmContinuationCompileOptions): boolean {
  const o = resolveContinuationCompileOptions(options)
  return program.sourceHash === sourceHash && program.format === (o.residency ? WASM_CONTINUATION_RESIDENT_TRANSFORM : WASM_CONTINUATION_TRANSFORM) &&
    program.maxMemoryBytes === o.maxMemoryBytes && program.stackMemoryBytes === o.stackMemoryBytes &&
    program.maxCounterBytes === o.maxCounterBytes && program.profile?.compiler === WASM_CONTINUATION_COMPILER &&
    program.profile.polls === o.polls && program.profile.optimize === o.optimize &&
    bytesToHex(sha256Sync(program.bytes)) === program.moduleHash
}
