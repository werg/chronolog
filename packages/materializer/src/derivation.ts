import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  decodeDerivationNode,
  decodePackageNode,
  tryParseCasRef,
  type BytesStore,
  type CasPartition,
  type ChronologDerivationNode,
  type ContentAddressedStore,
  type DerivationProfile,
} from '@chronolog/records'
import { MissingDependencyError } from './quickjs-sandbox.js'
import type { ReducerSandbox } from './reducer-host.js'
import type { ReplayDerivationOptions } from './replay-derivation.js'
import { resolveDerivationInputs, type DerivationSaltKeys } from './derivation-salt.js'
import { STANDARD_MODULE_IMPORTS } from './std-modules.js'

/** Thrown when a derivation is `verifiable: false` (an `external` build): only claims vouch for it. */
export class DerivationNotVerifiableError extends Error {
  constructor(readonly drvHash: string) { super(`DRV_NOT_VERIFIABLE:${drvHash}`) }
}

export type DerivationRunner = (
  drv: ChronologDerivationNode,
  /** Every input's ref by name (salted inputs already opened). */
  inputs: Readonly<Record<string, string>>,
  cas: ContentAddressedStore,
  partition: CasPartition,
) => Promise<string>

/** Compatibility name for deterministic CAS-backed WASI runner implementations. */
export type WasiDerivationRunner = DerivationRunner

/** Built-in QuickJS and replay profiles cannot be replaced by a host registration. */
export type RegisteredDerivationProfile = Extract<DerivationProfile, 'wasi-cas-v1' | 'wasi-proc-v1' | 'wasi-proc-v2' | 'wasm-linux-step-experimental-v1'>

/** A wildcard applies only within a WASI profile. Experimental Linux steps require an exact own key. */
export type DerivationRunnerRegistry = Readonly<Partial<Record<RegisteredDerivationProfile, Readonly<Record<string, DerivationRunner>>>>>

export interface DerivationMemoCache {
  get(drvHash: string): Promise<string | null>
  set(drvHash: string, outputHash: string): Promise<void>
}

export function createBytesStoreDerivationMemo(store: BytesStore, prefix = 'drv-memo/'): DerivationMemoCache {
  const mem = new Map<string, string>()
  return {
    async get(drvHash: string): Promise<string | null> {
      const hit = mem.get(drvHash)
      if (hit !== undefined) return hit
      const raw = await store.get(`${prefix}${drvHash}`)
      if (raw === null) return null
      const hash = new TextDecoder().decode(raw)
      if (!/^[0-9a-f]{64}$/u.test(hash)) return null
      mem.set(drvHash, hash)
      return hash
    },
    async set(drvHash: string, outputHash: string): Promise<void> {
      mem.set(drvHash, outputHash)
      await store.put(`${prefix}${drvHash}`, utf8(outputHash), { durability: 'relaxed' })
    },
  }
}

export interface EvaluateDerivationOptions {
  readonly drvRefOrHash: string
  readonly cas: ContentAddressedStore
  /** Required only by the built-in `quickjs-inline` profile. */
  readonly sandbox?: ReducerSandbox
  readonly partition?: CasPartition
  readonly memo?: DerivationMemoCache
  readonly skipMemo?: boolean
  readonly runners?: DerivationRunnerRegistry
  /** Existing wasi-cas-v1 registrations; never used for another profile. Prefer `runners`. */
  readonly wasiRunners?: Readonly<Record<string, WasiDerivationRunner>>
  readonly imports?: Readonly<Record<string, string>>
  /** Runtime dependencies for the pinned Chronolog replay engine (e.g. SQLite's deterministic driver). */
  readonly replayOptions?: ReplayDerivationOptions
  /** Epoch keys that open salted private inputs. */
  readonly saltKeys?: DerivationSaltKeys
}

export interface DerivationEvalResult {
  readonly drvHash: string
  readonly drvRef: string
  readonly outputHash: string
  readonly outputRef: string
  readonly fromCache: boolean
}

/**
 * Evaluate a content-addressed chronolog-drv/v2 derivation deterministically (CAS -> CAS).
 * - 'quickjs-inline' derivations execute directly in QuickJsSandbox (zero external authority).
 * - WASI derivations execute via a deterministic CAS-backed runner registered for their profile.
 * Results are permanently memoizable by drvHash because execution is pure and deterministic.
 */
const verifiedMemo = new WeakMap<DerivationMemoCache, Map<string, { output: string; sandbox: ReducerSandbox | undefined; runner: DerivationRunner | undefined }>>()

export async function evaluateDerivation(options: EvaluateDerivationOptions): Promise<DerivationEvalResult> {
  const drvHash = tryParseCasRef(options.drvRefOrHash) ?? options.drvRefOrHash
  if (!/^[0-9a-f]{64}$/u.test(drvHash)) throw new Error(`DRV_HASH_INVALID:${options.drvRefOrHash}`)
  const partition: CasPartition = options.partition ?? 'public'
  const drvNode = await options.cas.get(drvHash, partition)
  if (drvNode === null) throw new MissingDependencyError(drvHash, 'cas')
  const drv = decodeDerivationNode(drvNode.bytes, drvNode.links)
  if (!drv.verifiable) throw new DerivationNotVerifiableError(drvHash)
  const registrations = drv.profile === 'wasi-cas-v1'
    ? options.runners?.[drv.profile] ?? options.wasiRunners
    : drv.profile === 'wasi-proc-v1' || drv.profile === 'wasi-proc-v2' || drv.profile === 'wasm-linux-step-experimental-v1'
      ? options.runners?.[drv.profile] : undefined
  // An experimental Linux machine is authorized by exact function identity.
  // A catch-all Wasm runner cannot admit arbitrary checkpoints or code.
  const runner = drv.profile === 'wasm-linux-step-experimental-v1'
    ? options.runners && Object.hasOwn(options.runners, drv.profile) && registrations && Object.hasOwn(registrations, drv.fn)
      ? registrations[drv.fn] : undefined
    : registrations?.[drv.fn] ?? registrations?.['*']
  if (drv.profile === 'wasm-linux-step-experimental-v1' && typeof runner !== 'function') {
    throw new Error(`DERIVATION_RUNNER_MISSING:${drv.profile}:${drv.fn}`)
  }
  const hasCustomImports = options.imports !== undefined && Object.keys(options.imports).length > 0
  const memoEligible = !hasCustomImports && options.replayOptions === undefined
  const local = options.memo === undefined ? undefined : verifiedMemo.get(options.memo)?.get(drvHash)
  if (memoEligible && !options.skipMemo && local !== undefined && local.sandbox === options.sandbox && local.runner === runner && await options.cas.ensureLoaded(local.output, partition)) {
    return { drvHash, drvRef: casRef(drvHash), outputHash: local.output, outputRef: casRef(local.output), fromCache: true }
  }

  const inputs = await resolveDerivationInputs(drv, options.saltKeys)

  let outputHash: string
  if (drv.profile === 'quickjs-inline') {
    if (options.sandbox === undefined) throw new Error('DERIVATION_SANDBOX_MISSING:quickjs-inline')
    // If `drv.fn` is a `chronolog-pkg/v1` declaring pinned `chronolog/*` dependencies, prefer
    // those exact CAS-pinned hashes over the host's installed `STANDARD_MODULE_IMPORTS` so
    // replay stays deterministic across Chronolog versions!
    const fnPinnedStdImports: Record<string, string> = {}
    const fnHash = tryParseCasRef(drv.fn)
    if (fnHash !== null) {
      const fnNode = await options.cas.get(fnHash, partition)
      if (fnNode !== null) {
        try {
          const fnPkg = decodePackageNode(fnNode.bytes)
          for (const [depSpec, depRef] of Object.entries(fnPkg.dependencies)) {
            if (depSpec.startsWith('chronolog/')) fnPinnedStdImports[depSpec] = depRef
          }
        } catch { /* raw module, not a package manifest */ }
      }
    }
    const batch = options.cas.beginBatch()
    try {
      const res = await options.sandbox.invoke({
        // `fnPinnedStdImports` always take precedence over caller `options.imports` so pinned
        // harness dependencies cannot be shadowed by caller import maps.
        imports: { ...STANDARD_MODULE_IMPORTS, ...(options.imports ?? {}), ...fnPinnedStdImports, __builder__: drv.fn },
        builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
        moduleSpecifier: '__builder__',
        exportName: 'default',
        method: 'derive',
        executionState: null,
        publicOnly: false,
        logId: null,
        state: null,
        payload: {
          inputs,
          params: drv.params as JsonValue,
        },
        topics: {},
        cas: options.cas,
        casPartition: partition,
        readOnly: false,
        maxMemoryBytes: drv.limits.maxMemoryBytes,
        maxFuel: drv.limits.maxFuel,
      })
      if (!res.ok) {
        throw new Error(`DERIVATION_EXEC_FAILED:${res.code}:${res.detail ?? ''}`)
      }
      const val = res.value
      const rawOut = typeof val === 'string'
        ? val
        : (val !== null && typeof val === 'object' && !Array.isArray(val) && typeof (val as Record<string, unknown>).output === 'string')
          ? String((val as Record<string, unknown>).output)
          : null
      if (rawOut === null) throw new Error('DERIVATION_OUTPUT_INVALID')
      const parsedOut = tryParseCasRef(rawOut) ?? rawOut
      if (!/^[0-9a-f]{64}$/u.test(parsedOut)) throw new Error(`DERIVATION_OUTPUT_HASH_INVALID:${rawOut}`)
      if (!options.cas.hasSync(parsedOut, partition)) throw new Error(`DERIVATION_OUTPUT_MISSING_IN_CAS:${parsedOut}`)
      await options.cas.flushBatch(batch)
      outputHash = parsedOut
    } catch (err) {
      options.cas.rollbackBatch(batch)
      throw err
    }
  } else if (drv.profile === 'chronolog-replay-v1') {
    const { runReplayDerivation } = await import('./replay-derivation.js')
    outputHash = await runReplayDerivation(drv, options.cas, partition, options.replayOptions)
  } else {
    if (runner === undefined) {
      throw new Error(`DERIVATION_RUNNER_MISSING:${drv.profile}:${drv.fn}`)
    }
    const rawOut = await runner(drv, inputs, options.cas, partition)
    const parsedOut = tryParseCasRef(rawOut) ?? rawOut
    if (!/^[0-9a-f]{64}$/u.test(parsedOut)) throw new Error(`DERIVATION_OUTPUT_HASH_INVALID:${rawOut}`)
    outputHash = parsedOut
  }

  if (!await options.cas.ensureLoaded(outputHash, partition)) throw new Error(`DERIVATION_OUTPUT_MISSING_IN_CAS:${outputHash}`)

  if (memoEligible && options.memo !== undefined) {
    await options.memo.set(drvHash, outputHash)
    let verified = verifiedMemo.get(options.memo)
    if (verified === undefined) { verified = new Map(); verifiedMemo.set(options.memo, verified) }
    verified.set(drvHash, { output: outputHash, sandbox: options.sandbox, runner })
  }
  return {
    drvHash,
    drvRef: casRef(drvHash),
    outputHash,
    outputRef: casRef(outputHash),
    fromCache: false,
  }
}

/** Permissionlessly recompute a derivation and verify that it matches an attested output hash. */
export async function verifyDerivationOutput(
  options: EvaluateDerivationOptions & { readonly expectedOutputRef: string },
): Promise<{ readonly valid: boolean; readonly expectedOutputRef: string; readonly actualOutputRef: string }> {
  const expectedHash = tryParseCasRef(options.expectedOutputRef) ?? options.expectedOutputRef
  const evaluated = await evaluateDerivation({ ...options, skipMemo: true })
  return {
    valid: evaluated.outputHash === expectedHash,
    expectedOutputRef: casRef(expectedHash),
    actualOutputRef: evaluated.outputRef,
  }
}
