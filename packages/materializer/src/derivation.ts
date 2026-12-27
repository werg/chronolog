import { assertKnownOptions, optionKeys, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  decodeDerivationNode,
  decodePackageNode,
  parseCasRef,
  tryParseCasRef,
  type BytesStore,
  type CasPartition,
  type ChronologDerivationNode,
  type ContentAddressedStore,
  type DerivationProfile,
} from '@chronolog/records'
import { MissingDependencyError } from './quickjs-sandbox.js'
import type { ReducerSandbox } from './reducer-host.js'
import { resolveDerivationInputs, type DerivationSaltKeys } from './derivation-salt.js'
import { STANDARD_MODULE_IMPORTS } from './std-modules.js'

/** Thrown when a derivation is `verifiable: false` (an `external` build): only claims vouch for it. */
export class DerivationNotVerifiableError extends Error {
  constructor(readonly drvHash: string) { super(`DRV_NOT_VERIFIABLE:${drvHash}`) }
}

/**
 * Thrown when the run itself was refused (it threw, trapped, ran out of fuel, took unusable input or gave no output): everybody who runs it comes to the
 * same, and there is no output. `verifyDerivationOutput` compares refusals that a log can record.
 */
export class DerivationRefusedError extends Error {
  constructor(readonly drvHash: string, readonly rejected: string, /** What a log records for it, if that is recorded. */ readonly refusalRef: string | null = null) { super(`DERIVATION_REFUSED:${rejected}`) }
}

export type DerivationRunner = (
  drv: ChronologDerivationNode,
  /** Every input's ref by name (salted inputs already opened). */
  inputs: Readonly<Record<string, string>>,
  cas: ContentAddressedStore,
  partition: CasPartition,
) => Promise<string>

/** The profile a host registers runners for. `quickjs-inline` and `wasi-proc-v3` are built in and cannot be replaced. */
export type RegisteredDerivationProfile = Extract<DerivationProfile, 'wasi-cas-v1'>

/** By profile and program; `'*'` stands for every program of the profile. */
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
  /** The interpreter that runs `quickjs-inline` (default: the one this device was built with). The derivation doesn't name it, so nothing is remembered of a run under a named one. */
  readonly interpreter?: string
  readonly partition?: CasPartition
  readonly memo?: DerivationMemoCache
  readonly skipMemo?: boolean
  readonly runners?: DerivationRunnerRegistry
  readonly imports?: Readonly<Record<string, string>>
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
 * - 'wasi-proc-v3' derivations run as in a log (`putWasiProcV3Derivation`).
 * - 'wasi-cas-v1' derivations execute via the deterministic CAS-backed runner registered for them.
 * What it returns is always an output. A refused run throws `DerivationRefusedError`.
 * Results are permanently memoizable by drvHash because execution is pure and deterministic.
 */
type VerifiedOutput = { output: string; sandbox: ReducerSandbox | undefined; runner: DerivationRunner | undefined }
const verifiedMemo = new WeakMap<DerivationMemoCache, Map<string, VerifiedOutput>>()

const EVALUATE_DERIVATION_OPTIONS = optionKeys<EvaluateDerivationOptions>()(['drvRefOrHash', 'cas', 'sandbox', 'interpreter', 'partition', 'memo', 'skipMemo', 'runners', 'imports', 'saltKeys'])

export async function evaluateDerivation(options: EvaluateDerivationOptions): Promise<DerivationEvalResult> {
  assertKnownOptions(options, EVALUATE_DERIVATION_OPTIONS, 'evaluateDerivation')
  const drvHash = tryParseCasRef(options.drvRefOrHash) ?? options.drvRefOrHash
  if (!/^[0-9a-f]{64}$/u.test(drvHash)) throw new Error(`DRV_HASH_INVALID:${options.drvRefOrHash}`)
  const partition: CasPartition = options.partition ?? 'public'
  const readPartition: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const drvNode = await options.cas.get(drvHash, readPartition)
  if (drvNode === null) throw new MissingDependencyError(drvHash, 'cas')
  const drv = decodeDerivationNode(drvNode.bytes, drvNode.links)
  if (!drv.verifiable) throw new DerivationNotVerifiableError(drvHash)
  const registrations = drv.profile === 'wasi-cas-v1' ? options.runners?.[drv.profile] : undefined
  const runner = registrations?.[drv.fn] ?? registrations?.['*']
  const hasCustomImports = options.imports !== undefined && Object.keys(options.imports).length > 0
  const memoEligible = !hasCustomImports && options.interpreter === undefined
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
      const fnNode = await options.cas.get(fnHash, readPartition)
      if (fnNode !== null) {
        try {
          const fnPkg = decodePackageNode(fnNode.bytes, fnNode.links)
          for (const [depSpec, depRef] of Object.entries(fnPkg.dependencies)) {
            if (depSpec.startsWith('chronolog/')) fnPinnedStdImports[depSpec] = depRef
          }
        } catch { /* raw module, not a package manifest */ }
      }
    }
    const refused = (why: string): Error => new DerivationRefusedError(drvHash, why)
    const batch = options.cas.beginBatch()
    try {
      const res = await options.sandbox.invoke({
        // `fnPinnedStdImports` always take precedence over caller `options.imports` so pinned
        // harness dependencies cannot be shadowed by caller import maps.
        imports: { ...STANDARD_MODULE_IMPORTS, ...(options.imports ?? {}), ...fnPinnedStdImports, __builder__: drv.fn },
        builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
        moduleSpecifier: '__builder__',
        ...(options.interpreter === undefined ? {} : { interpreter: options.interpreter }),
        exportName: 'default',
        method: 'derive',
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
        throw refused(`${res.code}${res.detail === undefined ? '' : `: ${res.detail}`}`)
      }
      const val = res.value
      const rawOut = typeof val === 'string'
        ? val
        : (val !== null && typeof val === 'object' && !Array.isArray(val) && typeof (val as Record<string, unknown>).output === 'string')
          ? String((val as Record<string, unknown>).output)
          : null
      if (rawOut === null) throw refused('it gave no output')
      const parsedOut = tryParseCasRef(rawOut) ?? rawOut
      if (!/^[0-9a-f]{64}$/u.test(parsedOut)) throw refused(`its output is no hash: ${rawOut.slice(0, 100)}`)
      if (!options.cas.hasSync(parsedOut, partition)) throw refused(`it never put its output: ${parsedOut}`)
      await options.cas.flushBatch(batch)
      outputHash = parsedOut
    } catch (err) {
      options.cas.rollbackBatch(batch)
      throw err
    }
  } else if (drv.profile === 'wasi-proc-v3') {
    const { runWasiProcV3Derivation } = await import(/*! @chronolog-lazy */ './wasi-proc-v3-derivation.js')
    const run = await runWasiProcV3Derivation(drv, inputs, options.cas, partition)
    if (run.rejected !== undefined) throw new DerivationRefusedError(drvHash, run.rejected, run.outputRef)
    outputHash = parseCasRef(run.outputRef)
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
    if (verified === undefined) { verified = new Map<string, VerifiedOutput>(); verifiedMemo.set(options.memo, verified) }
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

/**
 * Whether `expectedOutputRef` is what the derivation comes to. A claimed refusal can be right too, and has no output:
 * then `rejected` says why, and there is no `outputRef` to read.
 */
export type DerivationVerification =
  | { readonly valid: false; readonly expectedOutputRef: string; readonly actualOutputRef: string }
  | { readonly valid: true; readonly outputRef: string }
  | { readonly valid: true; readonly rejected: string }

/** Permissionlessly recompute a derivation and verify that it matches an attested output hash. */
export async function verifyDerivationOutput(
  options: EvaluateDerivationOptions & { readonly expectedOutputRef: string },
): Promise<DerivationVerification> {
  const { expectedOutputRef, ...evaluate } = options
  const expected = casRef(tryParseCasRef(expectedOutputRef) ?? expectedOutputRef)
  let actual: string, rejected: string | undefined
  try { actual = (await evaluateDerivation({ ...evaluate, skipMemo: true })).outputRef } catch (error) {
    if (!(error instanceof DerivationRefusedError) || error.refusalRef === null) throw error
    actual = error.refusalRef
    rejected = error.rejected
  }
  if (actual !== expected) return { valid: false, expectedOutputRef: expected, actualOutputRef: actual }
  return rejected === undefined ? { valid: true, outputRef: actual } : { valid: true, rejected }
}
