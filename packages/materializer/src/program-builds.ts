// Builds are derivations too (docs/WASI_DYNAMIC_LINKING.md, "Builds as claimed derivations"): a
// program compiled from source bytes under a compiler profile and limits is the same on every
// device, so it is named by a key, stored, claimed and fetched instead of compiled again.
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { computeBlobDagHash } from '@chronolog/records'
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
  /** The hex hash that names the source bytes: their SHA-256, or their blob root (each format says which). */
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
  /**
   * The stored program (its manifest hash) for a build key, when one may be taken. `pinned`: the
   * build the run's pinned packages name for it (`tool.builds`), taken unless the verification
   * policy has this device build it again (then `built` compares the two).
   */
  find(key: string, pinned?: string): string | undefined
  /** This device compiled the build `key` (of `format`), stored as `programRef`. */
  built(key: string, programRef: string, format: string): void
  /**
   * The stored program this device made and kept for itself (`keep`): never one a package pins or
   * another signer claims. For builds that only making them again could check (emitted modules).
   */
  own?(key: string): string | undefined
  /** Keep a build made here for this device alone: it is not claimed. */
  keep?(key: string, programRef: string): void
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
// v3: the program a key names is stored as `chronolog-wasm-continuation-program/v3`
export const WASM_CONTINUATION_BUILD_FORMAT = 'chronolog-build/wasm-continuation/v3' as const

/** The key of the continuation program `compileWasmContinuation(source, options)` gives, for the source with hash `sourceHash`. */
export function continuationBuildKey(sourceHash: string, options: WasmContinuationCompileOptions): string {
  const { maxMemoryBytes, stackMemoryBytes, maxCounterBytes, allowWasi, side, polls, residency } = resolveContinuationCompileOptions(options)
  return buildKey({
    format: WASM_CONTINUATION_BUILD_FORMAT, source: sourceHash,
    // A resident build (docs/LAZY_MEMORY.md, B) is another program: its transform names it.
    profile: { transform: residency ? WASM_CONTINUATION_RESIDENT_TRANSFORM : WASM_CONTINUATION_TRANSFORM, compiler: WASM_CONTINUATION_COMPILER, polls, allowWasi, side },
    limits: { maxMemoryBytes, stackMemoryBytes, maxCounterBytes },
  })
}

/**
 * A one-shot program as `executeWasiProcV3` runs it: the source with its exception handling lowered
 * (`lowering`: `static`, `main` for a dynamic main, `side` for a side module it loads) and
 * metered (`instrumentWasmModule`). `stopping`: one that stops where it waits for another process
 * (`compileForkBuild`), as those that programs start do, or runs whole if it cannot (then as `static`). To run one that
 * stops takes the source too: the build names it, and holds it only where lowering changed it.
 */
// v2: a main program is named by its blob root (`wasiProcV3BuildSource`)
export const WASI_PROC_V3_BUILD_FORMAT = 'chronolog-build/wasi-proc-v3/v2' as const
/**
 * What lowers and meters a one-shot program. A change to either that changes a program's bytes is
 * another builder: bump it, or a device would take the builds it kept under the old one
 * (`wasi-proc-v3-builds.test.ts` pins a build's bytes).
 */
export const WASI_PROC_V3_BUILDER = 'chronolog-wasi-proc-v3-builder/v9' as const
export type WasiProcV3Lowering = 'static' | 'main' | 'side' | 'stopping'

/**
 * How a one-shot build's key names its source: a main program by its blob root, which its package
 * names, so nothing reads the program to find its build; a side module by its SHA-256.
 */
export function wasiProcV3BuildSource(bytes: Uint8Array, lowering: WasiProcV3Lowering): string {
  return lowering === 'side' ? bytesToHex(sha256Sync(bytes)) : computeBlobDagHash(bytes)
}

/** The key of the one-shot build of `source` (`wasiProcV3BuildSource`), under the memory cap `maxMemoryBytes`. */
export function wasiProcV3BuildKey(source: string, options: { readonly maxMemoryBytes: number; readonly lowering: WasiProcV3Lowering }): string {
  return buildKey({
    format: WASI_PROC_V3_BUILD_FORMAT, source,
    // All but `static` are in the pausing compiler's form, which only the host of the same version goes on with
    profile: { builder: WASI_PROC_V3_BUILDER, lowering: options.lowering, ...(options.lowering !== 'static' ? { compiler: WASM_CONTINUATION_COMPILER } : {}) },
    limits: { maxMemoryBytes: options.maxMemoryBytes },
  })
}

/** One-shot builds that a host was built with (`providePrebuiltPrograms`), by their key. */
const broughtBuilds = new Map<string, () => Uint8Array>()
export function provideBuild(key: string, read: () => Uint8Array): void { broughtBuilds.set(key, read) }
export const providedBuild = (source: string, options: { readonly maxMemoryBytes: number; readonly lowering: WasiProcV3Lowering }): Uint8Array | undefined =>
  broughtBuilds.size === 0 ? undefined : broughtBuilds.get(wasiProcV3BuildKey(source, options))?.()

/**
 * The builds a WASI run takes and makes, kept beyond it: one-shot builds (`WASI_PROC_V3_BUILD_FORMAT`,
 * `wasiProcV3BuildKey`) and the side modules a process loads (`WASM_CONTINUATION_BUILD_FORMAT`,
 * `sideBuildKey`), under the session's `ProgramBuilds` rules: `find` gives only this device's own build, or, under a
 * trusting policy, the one enough trusted signers claimed alike (never another peer's otherwise),
 * and `built` keeps, and may claim, one made here. On a reducer worker both ask the session.
 */
export interface WasiProgramBuilds {
  /**
   * The stored build (a one-shot build's blob root hash, a continuation program's manifest hash) for a build key, when one may be taken; `pinned` as for
   * `ProgramBuilds.find`.
   */
  find(key: string, pinned?: string): string | undefined | Promise<string | undefined>
  /** The run built `key` (of `format`), stored as `programRef` (`cas:sha256-<root>`). */
  built(key: string, programRef: string, format: string): void | Promise<void>
  /** `ProgramBuilds.own`. */
  own?(key: string): string | undefined | Promise<string | undefined>
  /** `ProgramBuilds.keep`. */
  keep?(key: string, programRef: string): void | Promise<void>
}

/**
 * `builds` as a run asks for them (`WasiProgramBuilds`). `fetch`: fetch a build to take, with what it
 * links, when this device lacks it; only a build a run takes is fetched (a pinned build is not a
 * link of its package, so nothing else fetches it).
 */
export function wasiProgramBuilds(builds: ProgramBuilds, fetch?: (hashes: readonly string[]) => Promise<unknown>): WasiProgramBuilds {
  return {
    find: async (key, pinned) => {
      const root = builds.find(key, pinned)
      if (root !== undefined && fetch !== undefined) await fetch([root]).catch(() => undefined)
      return root
    },
    built: (key, programRef, format) => builds.built(key, programRef, format),
    own: key => builds.own?.(key),
    keep: (key, programRef) => builds.keep?.(key, programRef),
  }
}

/**
 * Builds made before a run asks for them, on workers nobody waits on: a step that puts libraries on
 * its drive (pip installing a wheel) is followed by the program that loads them, whose `dlopen`s
 * would compile them one after the other inside a step.
 */
export class BuildsAhead {
  /** What was asked for, so a step's preview and its commit ask once. */
  readonly #added = new Map<string, 1>()
  readonly #queue: (() => Promise<void>)[] = []
  #running = 0
  /** Builds being made here now, by key, until the job making them ended. */
  readonly #making = new Map<string, Promise<void>>()
  /** Ref-counted builds a step was told there are none of: it compiles them itself (released when the step ends). */
  readonly #inSteps = new Map<string, number>()

  /** Make the build `id` names with `build`, at most `runs` at a time. Advice: one that fails is left to the `dlopen`. */
  add(id: string, runs: number, builds: WasiProgramBuilds, build: (builds: WasiProgramBuilds) => Promise<unknown>): void {
    if (runs < 1 || this.#added.has(id)) return
    if (this.#added.size >= 4096) this.#added.delete(this.#added.keys().next().value!)
    this.#added.set(id, 1)
    this.#queue.push(async () => {
      const keys: string[] = []
      let end!: () => void
      const ended = new Promise<void>(resolve => { end = resolve })
      try {
        await build({
          // Its first question, asked once a worker runs it: from here on a step waits for this build.
          // The key itself for one that is in hand already: there is nothing to make.
          find: (key, pinned) => {
            if (this.#inSteps.has(key) || this.#making.has(key)) return key
            keys.push(key)
            this.#making.set(key, ended)
            return builds.find(key, pinned)
          },
          built: (key, programRef, format) => builds.built(key, programRef, format),
        })
      } catch {
        this.#added.delete(id)
      } finally {
        for (const key of keys) this.#making.delete(key)
        end()
      }
    })
    void this.#start(runs)
  }

  async #start(runs: number): Promise<void> {
    while (this.#running < runs && this.#queue.length > 0) {
      this.#running++
      try { await this.#queue.shift()!() } finally { this.#running-- }
    }
  }

  #dropInStep(key: string): void {
    const count = this.#inSteps.get(key)
    if (count === undefined) return
    if (count <= 1) this.#inSteps.delete(key)
    else this.#inSteps.set(key, count - 1)
  }

  /**
   * `builds` as a step asks for them: a build being made now is waited for, not made twice. One still
   * queued is not: its worker may be the one that would wait. Call `release()` in `finally` so a
   * failed or interrupted step never leaves a build key stuck in `#inSteps`.
   */
  forRun(builds: WasiProgramBuilds): WasiProgramBuilds & { readonly release: () => void } {
    const held = new Set<string>()
    return {
      ...builds,
      find: async (key, pinned) => {
        const root = await builds.find(key, pinned)
        if (root !== undefined) return root
        const making = this.#making.get(key)
        if (making !== undefined) {
          await making
          const made = await builds.find(key, pinned)
          if (made !== undefined) return made
        }
        if (!held.has(key)) {
          held.add(key)
          this.#inSteps.set(key, (this.#inSteps.get(key) ?? 0) + 1)
        }
        return undefined
      },
      built: async (key, programRef, format) => {
        try {
          await builds.built(key, programRef, format)
        } finally {
          if (held.delete(key)) this.#dropInStep(key)
        }
      },
      release: () => {
        for (const key of held) this.#dropInStep(key)
        held.clear()
      },
    }
  }
}

/** The key of side module `sideHash`'s build for `main`: its limits and profile. */
export function sideBuildKey(main: WasmContinuationProgram, sideHash: string): string {
  return continuationBuildKey(sideHash, sideCompileOptions(main))
}

/** An emitted WebAssembly module build (unguarded or exact-trap form of a continuation program's `prepared` data). */
export const WASM_EMITTED_BUILD_FORMAT = 'chronolog-build/wasm-emitted/v1' as const
/** The CAS manifest format of a stored emitted WebAssembly module. */
export const WASM_EMITTED_MODULE_FORMAT = 'chronolog-wasm-emitted-module/v1' as const

/** Which emitted module variant of a prepared program is requested. */
export interface WasmEmittedVariant {
  readonly pages: boolean
  readonly exactTrap: boolean
  readonly importMemory: boolean
}

/** The stored CAS manifest of an emitted WebAssembly module (linking `wasmRef`). */
export interface StoredEmittedModule {
  readonly format: typeof WASM_EMITTED_MODULE_FORMAT
  readonly preparedHash: string
  readonly compiler: string
  readonly pages: boolean
  readonly exactTrap: boolean
  readonly importMemory: boolean
  readonly moduleHash: string
  readonly wasmRef: string
}

/** The key of the emitted module build for `preparedHash`, `variant`, and the current compiler version. */
export function emittedBuildKey(preparedHash: string, variant: WasmEmittedVariant, compiler: string = WASM_CONTINUATION_COMPILER): string {
  return buildKey({
    format: WASM_EMITTED_BUILD_FORMAT,
    source: preparedHash,
    profile: {
      compiler,
      pages: variant.pages,
      exactTrap: variant.exactTrap,
      importMemory: variant.importMemory,
    },
    limits: {},
  })
}

/**
 * Whether `stored` and `wasmBytes` match the emitted build `emittedBuildKey(preparedHash, variant)` names:
 * its format, prepared hash, compiler version, variant flags, and SHA-256 of the emitted Wasm bytes.
 */
export function isEmittedBuildOf(
  stored: StoredEmittedModule,
  preparedHash: string,
  variant: WasmEmittedVariant,
  wasmBytes: Uint8Array,
): boolean {
  return stored.format === WASM_EMITTED_MODULE_FORMAT
    && stored.preparedHash === preparedHash
    && stored.compiler === WASM_CONTINUATION_COMPILER
    && stored.pages === variant.pages
    && stored.exactTrap === variant.exactTrap
    && stored.importMemory === variant.importMemory
    && bytesToHex(sha256Sync(wasmBytes)) === stored.moduleHash
}

/**
 * Whether `program` is the build `continuationBuildKey(sourceHash, options)` names, as far as the
 * program shows: its source, transform, compiler profile and limits, and bytes its module hash names.
 */
export function isContinuationBuildOf(program: WasmContinuationProgram, sourceHash: string, options: WasmContinuationCompileOptions): boolean {
  const o = resolveContinuationCompileOptions(options)
  return program.sourceHash === sourceHash && program.format === (o.residency ? WASM_CONTINUATION_RESIDENT_TRANSFORM : WASM_CONTINUATION_TRANSFORM) &&
    program.maxMemoryBytes === o.maxMemoryBytes && program.stackMemoryBytes === o.stackMemoryBytes &&
    program.maxCounterBytes === o.maxCounterBytes && program.profile.compiler === WASM_CONTINUATION_COMPILER &&
    program.profile.polls === o.polls &&
    bytesToHex(sha256Sync(program.bytes)) === program.moduleHash && bytesToHex(sha256Sync(program.prepared)) === program.preparedHash
}
