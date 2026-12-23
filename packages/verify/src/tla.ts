import { bytesToHex, sha256Sync, utf8, compareCodePoints } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  computeCasHash,
  decodeTraceNode,
  decodeTreeNode,
  isSaltedDerivationInput,
  parseCasRef,
  putBlobDag,
  putVerifyResultNode,
  readBlobDag,
  type CasPartition,
  type ChronologDerivationNode,
  type ChronologTraceNode,
  type ContentAddressedStore,
  type TraceStepNode,
  type VerifyObligationResult,
  type VerifyResultNode,
} from '@chronolog/records'
import type { DerivationRunner } from '@chronolog/materializer'
import { check as tlaCheck, parseConfig, prove as tlaProve, type CheckResult, type ModelConfig, type ProveResult } from 'tla-ts'

export const TLA_TS_VERSION = '0.0.10'
// Changes to verdict or scope semantics must not reuse an existing derivation identity.
export const TLA_DRIVER_VERSION = 'chronolog.2'

/**
 * Deterministic TLA+ verifier descriptor (`chronolog-verify-engine/v1`).
 * Pins `tla-ts` version and protocol; `createTlaTsDerivationRunner()` verifies the installed
 * package's SHA-256 hashes (mirroring `loadPinnedEsbuild()` in `@chronolog/pack`).
 */
export const TLA_TS_VERIFIER_DESCRIPTOR_OBJ = {
  format: 'chronolog-verify-engine/v1' as const,
  tool: 'tla-ts',
  version: `${TLA_TS_VERSION}+${TLA_DRIVER_VERSION}`,
  protocol: 'chronolog-verify/v1' as const,
  files: {} as Readonly<Record<string, string>>,
}

let cachedDescriptor: { readonly bytes: Uint8Array; readonly ref: string; readonly hashes: Readonly<Record<string, string>> } | null = null

// The ESM entry points delegate parsing and checking to separate distribution chunks.
const TLA_TS_PINNED_FILES = [
  'dist/index.js', 'dist/run.js', 'dist/prove.js', 'dist/transfer.js', 'dist/worker.js',
  'dist/deciders.js', 'dist/compile.js', 'dist/tlapm.js', 'dist/parallel-worker.js', 'dist/prove-worker.js',
] as const

/** Compute and cache the pinned file hashes for the installed `tla-ts` distribution. */
export async function loadPinnedTlaTsDescriptor(): Promise<{
  readonly bytes: Uint8Array
  readonly ref: string
  readonly hashes: Readonly<Record<string, string>>
}> {
  if (cachedDescriptor !== null) return cachedDescriptor
  const [fsMod, modMod, pathMod] = await Promise.all([
    import('node:fs/promises'),
    import('node:module'),
    import('node:path'),
  ])
  const req = modMod.createRequire(import.meta.url)
  const root = pathMod.dirname(req.resolve('tla-ts/package.json'))
  const hashes: Record<string, string> = {}
  for (const rel of TLA_TS_PINNED_FILES) {
    const raw = new Uint8Array(await fsMod.readFile(pathMod.join(root, rel)))
    hashes[rel] = bytesToHex(sha256Sync(raw))
  }
  const bytes = utf8(canonicalJson({
    ...TLA_TS_VERIFIER_DESCRIPTOR_OBJ,
    files: hashes,
  }))
  const ref = casRef(computeCasHash(bytes, []))
  cachedDescriptor = { bytes, ref, hashes }
  return cachedDescriptor
}

export interface RunTlaCheckOptions {
  readonly source: string
  readonly config: string
  readonly modules?: Readonly<Record<string, string>>
  readonly maxStates?: number
  readonly maxDepth?: number
  readonly checkDeadlock?: boolean
  readonly livenessCheck?: 'default' | 'final' | 'off'
  readonly maxSetSize?: number
}

export interface TlaCheckVerdict {
  readonly verdict: 'proved' | 'refuted' | 'inconclusive'
  readonly reason: string | null
  readonly distinctStates: number
  readonly generatedStates: number
  readonly depth: number
  readonly violationName: string | null
  readonly trace: readonly JsonValue[]
  readonly raw: CheckResult | null
}

class TlaBudgetExceededError extends Error {
  constructor(
    readonly reason: string,
    readonly distinctStates: number,
    readonly generatedStates: number,
    readonly depth: number,
  ) {
    super(reason)
  }
}

function serializeTlaValue(val: unknown): JsonValue {
  if (val === null || val === undefined) return null
  if (typeof val === 'boolean' || typeof val === 'string') return val
  if (typeof val === 'number') return Number.isFinite(val) ? val : String(val)
  if (typeof val === 'bigint') return val.toString()
  if (Array.isArray(val)) return val.map(serializeTlaValue)
  if (val instanceof Map) {
    const entries: Record<string, JsonValue> = {}
    for (const [k, v] of [...val.entries()].sort(([a], [b]) => compareCodePoints(String(a), String(b)))) {
      entries[String(k)] = serializeTlaValue(v)
    }
    return entries
  }
  if (val instanceof Set) {
    return [...val].map(serializeTlaValue).sort((a, b) => compareCodePoints(canonicalJson(a), canonicalJson(b)))
  }
  if (typeof val === 'object') {
    const obj = val as Record<string, unknown>
    // tla-ts Value wrappers often expose kind/value/elements/entries
    if (typeof obj.kind === 'string') {
      if (obj.kind === 'Int' || obj.kind === 'Bool' || obj.kind === 'String' || obj.kind === 'ModelValue') {
        return serializeTlaValue(obj.value ?? obj.name ?? null)
      }
      if (obj.kind === 'Set' && Array.isArray(obj.elements)) {
        return obj.elements.map(serializeTlaValue).sort((a, b) => compareCodePoints(canonicalJson(a), canonicalJson(b)))
      }
      if (obj.kind === 'Tuple' && Array.isArray(obj.elements)) {
        return obj.elements.map(serializeTlaValue)
      }
      if (obj.kind === 'Record' && obj.fields && typeof obj.fields === 'object') {
        return serializeTlaValue(obj.fields)
      }
    }
    const out: Record<string, JsonValue> = {}
    for (const k of Object.keys(obj).sort()) {
      out[k] = serializeTlaValue(obj[k])
    }
    return out
  }
  return typeof val === 'symbol' ? val.toString() : '[unserializable]'
}

function serializeViolationTrace(result: CheckResult): JsonValue[] {
  const steps = result.violation?.trace ?? result.failure?.trace ?? []
  return steps.map((step, index) => ({
    index,
    action: step.action ?? step.label ?? null,
    state: serializeTlaValue(step.state),
  }))
}

/**
 * Deterministic, single-threaded, bounded TLA+ model check via `tla-ts`.
 *
 * - Pins `workers: 1` and `seed: 0n` (zero nondeterministic thread scheduling).
 * - Enforces explicit `maxStates` and `maxDepth` deterministically via `onProgress` + post-check.
 * - Any budget exhaustion returns `verdict: 'inconclusive'` (never `'proved'`).
 */
export async function runTlaCheck(options: RunTlaCheckOptions): Promise<TlaCheckVerdict> {
  return checkModel(options, modelConfig(options.config, options.checkDeadlock))
}

function modelConfig(source: string, checkDeadlock?: boolean): ModelConfig {
  // The option supplies a default. TLC rejects duplicate directives, so an explicit
  // setting in the spec wins even when the option differs. Comments have no effect.
  if (checkDeadlock === false) {
    try {
      return parseConfig(`${source}\nCHECK_DEADLOCK FALSE\n`)
    } catch {
      return parseConfig(source)
    }
  }
  return parseConfig(source)
}

async function checkModel(
  options: Omit<RunTlaCheckOptions, 'config' | 'checkDeadlock'>,
  config: ModelConfig,
): Promise<TlaCheckVerdict> {
  const maxStates = options.maxStates ?? 100_000
  const maxDepth = options.maxDepth ?? 64
  if (!Number.isSafeInteger(maxStates) || maxStates < 1) throw new Error('TLA_INVALID_MAX_STATES')
  if (!Number.isSafeInteger(maxDepth) || maxDepth < 1) throw new Error('TLA_INVALID_MAX_DEPTH')

  const modules = options.modules ?? {}
  let skippedInvariant = false
  let result: CheckResult
  try {
    result = await tlaCheck({
      source: options.source,
      config,
      workers: 1,
      seed: 0n,
      livenessCheck: options.livenessCheck ?? 'default',
      ...(options.maxSetSize === undefined ? {} : { maxSetSize: options.maxSetSize }),
      loadModule: name => modules[name] ?? modules[`${name}.tla`],
      onProgress: progress => {
        if (progress.kind === 'constant-level-invariant') skippedInvariant = true
        if (progress.kind === 'progress') {
          const { distinctStates, generatedStates, depth } = progress.statistics
          if (distinctStates > maxStates) {
            throw new TlaBudgetExceededError('max_states_exceeded', distinctStates, generatedStates, depth)
          }
          if (depth > maxDepth) {
            throw new TlaBudgetExceededError('max_depth_exceeded', distinctStates, generatedStates, depth)
          }
        }
      },
    })
  } catch (err) {
    if (err instanceof TlaBudgetExceededError) {
      return {
        verdict: 'inconclusive',
        reason: err.reason,
        distinctStates: err.distinctStates,
        generatedStates: err.generatedStates,
        depth: err.depth,
        violationName: null,
        trace: [],
        raw: null,
      }
    }
    throw err
  }

  if (result.distinctStates > maxStates) {
    return {
      verdict: 'inconclusive',
      reason: 'max_states_exceeded',
      distinctStates: result.distinctStates,
      generatedStates: result.generatedStates,
      depth: result.depth,
      violationName: null,
      trace: [],
      raw: result,
    }
  }
  if (result.depth > maxDepth) {
    return {
      verdict: 'inconclusive',
      reason: 'max_depth_exceeded',
      distinctStates: result.distinctStates,
      generatedStates: result.generatedStates,
      depth: result.depth,
      violationName: null,
      trace: [],
      raw: result,
    }
  }

  if (result.status === 'success') {
    // tla-ts can finish successfully without visiting a state or evaluating an invariant.
    // A deadlock-only check remains meaningful, but an empty set of checks does not.
    const hasChecks = config.checkDeadlock || config.invariants.length > 0 || config.postconditions.length > 0 ||
      (options.livenessCheck !== 'off' && config.properties.length > 0)
    const reason = result.distinctStates === 0 ? 'empty_state_space'
      : skippedInvariant ? 'constant_level_invariant'
        : !hasChecks ? 'no_active_checks' : null
    return {
      verdict: reason === null ? 'proved' : 'inconclusive',
      reason,
      distinctStates: result.distinctStates,
      generatedStates: result.generatedStates,
      depth: result.depth,
      violationName: null,
      trace: [],
      raw: result,
    }
  }

  if (result.status === 'error') {
    return {
      verdict: 'inconclusive',
      reason: result.failure?.message ?? 'tla_evaluation_error',
      distinctStates: result.distinctStates,
      generatedStates: result.generatedStates,
      depth: result.depth,
      violationName: null,
      trace: serializeViolationTrace(result),
      raw: result,
    }
  }

  return {
    verdict: 'refuted',
    reason: result.status,
    distinctStates: result.distinctStates,
    generatedStates: result.generatedStates,
    depth: result.depth,
    violationName: result.violation?.name ?? result.status,
    trace: serializeViolationTrace(result),
    raw: result,
  }
}

/**
 * Deterministic TLAPS proof checking via `tla-ts`'s built-in prover (`backend: 'tla-ts'`, `workers: 1`).
 * Any `unsupported` obligation yields `'inconclusive'` (never `'proved'`).
 */
export async function runTlaProve(options: {
  readonly source: string
  readonly modules?: Readonly<Record<string, string>>
}): Promise<{
  readonly verdict: 'proved' | 'refuted' | 'inconclusive'
  readonly reason: string | null
  readonly obligations: readonly VerifyObligationResult[]
  readonly raw: ProveResult
}> {
  const modules = options.modules ?? {}
  const raw = await tlaProve({
    source: options.source,
    backend: 'tla-ts',
    workers: 1,
    loadModule: name => modules[name] ?? modules[`${name}.tla`],
  })
  const obligations: VerifyObligationResult[] = raw.obligations.map(ob => ({
    name: `obligation_${String(ob.id)}`,
    status: ob.status === 'proved' || ob.status === 'trivial'
      ? 'proved'
      : ob.status === 'failed'
        ? 'failed'
        : 'inconclusive',
  }))
  if (raw.missingProofCount > 0 || raw.omittedProofCount > 0) {
    return { verdict: 'inconclusive', reason: 'missing_or_omitted_proofs', obligations, raw }
  }
  if (obligations.some(o => o.status === 'failed')) {
    return { verdict: 'refuted', reason: 'obligation_failed', obligations, raw }
  }
  if (obligations.some(o => o.status === 'inconclusive') || obligations.length === 0) {
    return { verdict: 'inconclusive', reason: 'unsupported_or_empty_obligations', obligations, raw }
  }
  return { verdict: 'proved', reason: null, obligations, raw }
}

/**
 * Encode a JSON value as a TLA+ literal for trace validation modules.
 */
export function jsonToTlaLiteral(value: JsonValue): string {
  if (value === null) return '"__null__"'
  if (typeof value === 'boolean') return value ? 'TRUE' : 'FALSE'
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) return JSON.stringify(String(value))
    return String(value)
  }
  if (typeof value === 'string') return JSON.stringify(value)
  if (Array.isArray(value)) {
    return `<<${value.map(jsonToTlaLiteral).join(', ')}>>`
  }
  const obj = value as Readonly<Record<string, JsonValue>>
  const keys = Object.keys(obj).sort()
  if (keys.length === 1 && keys[0] === '$tlaSet' && Array.isArray(obj.$tlaSet)) {
    return `{${obj.$tlaSet.map(jsonToTlaLiteral).join(', ')}}`
  }
  if (keys.length === 1 && keys[0] === '$tlaFn' && Array.isArray(obj.$tlaFn)) {
    const pairs = obj.$tlaFn as readonly [JsonValue, JsonValue][]
    if (pairs.length === 0) return '[x \\in {} |-> 0]'
    const dom = `{${pairs.map(([k]) => jsonToTlaLiteral(k)).join(', ')}}`
    let expr = jsonToTlaLiteral(pairs[pairs.length - 1]![1])
    for (let i = pairs.length - 2; i >= 0; i--) {
      const [k, v] = pairs[i]!
      expr = `IF x = ${jsonToTlaLiteral(k)} THEN ${jsonToTlaLiteral(v)} ELSE ${expr}`
    }
    return `[x \\in ${dom} |-> ${expr}]`
  }
  if (keys.length === 0) return '[x \\in {} |-> 0]'
  return `[${keys.map(k => `${k} |-> ${jsonToTlaLiteral(obj[k]!)}`).join(', ')}]`
}

/**
 * Validate a recorded `chronolog-trace/v1` against a TLA+ specification by synthesizing a
 * deterministic trace-driver module (`EXTENDS <specModule>`) that steps through every recorded
 * state and verifies `Init` on step 0 and `Next` (or stuttering) on every transition!
 *
 * NOTE: `tla-trace` is strictly diagnostic / DST conformance evidence, never enough on its own to
 * accept an upgrade.
 */
export async function runTlaTraceValidation(options: {
  readonly specModuleName: string
  readonly specSource: string
  readonly trace: ChronologTraceNode
  readonly stateVars: readonly string[]
  readonly constantsConfig?: string
  readonly modules?: Readonly<Record<string, string>>
  readonly allowStuttering?: boolean
}): Promise<TlaCheckVerdict> {
  const { specModuleName, specSource, trace, stateVars } = options
  const states: readonly Readonly<Record<string, JsonValue>>[] = [
    trace.init,
    ...trace.steps.map(s => s.state),
  ]
  const traceSeqLiteral = `<<\n${states.map(st => `  ${jsonToTlaLiteral(st as JsonValue)}`).join(',\n')}\n>>`
  const assignInit = stateVars.map(v => `  /\\ ${v} = TraceLog[1].${v}`).join('\n')
  const assignNext = stateVars.map(v => `  /\\ ${v}' = TraceLog[traceIdx + 1].${v}`).join('\n')
  const nextGuard = options.allowStuttering === false
    ? 'Next'
    : `(Next \\/ UNCHANGED <<${stateVars.join(', ')}>>)`

  const driverName = `${specModuleName}TraceDriver`
  const driverSource = `---- MODULE ${driverName} ----
EXTENDS Naturals, Sequences, ${specModuleName}

VARIABLE traceIdx

TraceLog == ${traceSeqLiteral}

TraceInit ==
  /\\ traceIdx = 1
${assignInit}
  /\\ Init

TraceStep ==
  /\\ traceIdx < Len(TraceLog)
  /\\ traceIdx' = traceIdx + 1
${assignNext}
  /\\ ${nextGuard}

TraceDone ==
  /\\ traceIdx = Len(TraceLog)
  /\\ UNCHANGED <<traceIdx, ${stateVars.join(', ')}>>

TraceNext == TraceStep \\/ TraceDone
TraceMatched == traceIdx <= Len(TraceLog)
====
`
  const driverConfig = [
    options.constantsConfig?.trim() ?? '',
    'INIT TraceInit',
    'NEXT TraceNext',
    'INVARIANT TraceMatched',
    'CHECK_DEADLOCK TRUE',
  ].filter(Boolean).join('\n') + '\n'

  const checkRes = await runTlaCheck({
    source: driverSource,
    config: driverConfig,
    modules: { ...(options.modules ?? {}), [specModuleName]: specSource },
    maxStates: Math.max(states.length + 16, 64),
    maxDepth: Math.max(states.length + 16, 64),
    checkDeadlock: true,
    livenessCheck: 'off',
  })

  // If TraceStep cannot match a recorded transition, traceIdx stops early and deadlocks!
  if ((checkRes.verdict === 'proved' || checkRes.reason === 'empty_state_space') && checkRes.depth < states.length) {
    return {
      ...checkRes,
      verdict: 'refuted',
      reason: `trace_stopped_early_at_${String(checkRes.depth)}_of_${String(states.length)}`,
    }
  }
  return checkRes
}

/**
 * Opt-in, zero-overhead-when-disabled execution trace recorder emitting `chronolog-trace/v1`.
 */
export class TraceRecorder {
  readonly #schema: string
  readonly #init: Readonly<Record<string, JsonValue>>
  readonly #steps: TraceStepNode[] = []

  constructor(schema: string, init: Readonly<Record<string, JsonValue>>) {
    this.#schema = schema
    this.#init = init
  }

  record(action: string, args: Readonly<Record<string, JsonValue>>, state: Readonly<Record<string, JsonValue>>): void {
    this.#steps.push({ seq: this.#steps.length, action, args, state })
  }

  get length(): number { return this.#steps.length }

  build(): ChronologTraceNode {
    return {
      format: 'chronolog-trace/v1',
      schema: this.#schema,
      init: this.#init,
      steps: [...this.#steps],
    }
  }
}

/**
 * Parse checked `INVARIANT`/`INVARIANTS` and `PROPERTY`/`PROPERTIES` names from a TLC `.cfg` file
 * (stripping `\*` line comments and `(* ... *)` block comments) so unchecked obligations can NEVER
 * be reported as `'proved'`.
 */
export function parseTlaCfgCheckedObligations(cfgSource: string): {
  readonly invariants: ReadonlySet<string>
  readonly properties: ReadonlySet<string>
} {
  const config = parseConfig(cfgSource)
  return { invariants: new Set(config.invariants), properties: new Set(config.properties) }
}

/**
 * Deterministic `DerivationRunner` for `tla-ts` (`chronolog-drv/v2`).
 *
 * Expects inputs:
 * - `spec`: `chronolog-tree/v1` containing `<mainModule>.tla` and `<configFile>` (e.g. `spec.cfg`)
 * - optional `trace`: `chronolog-trace/v1` blob (for `mode: 'trace'`)
 *
 * Params:
 * - `mode`: `'check' | 'prove' | 'trace'`
 * - `mainModule`: e.g. `'SnapshotTrust.tla'`
 * - `configFile`: e.g. `'SnapshotTrust.cfg'` (for `'check'`)
 * - `maxStates`, `maxDepth`, `checkDeadlock`, `obligations`, `bindingIdentity`
 * - `stateVars`, `constantsConfig`, `allowStuttering` (trace mode)
 */
export function createTlaTsDerivationRunner(options?: { readonly engineRef?: string }): DerivationRunner {
  return async (
    drv: ChronologDerivationNode,
    inputs: Readonly<Record<string, string>>,
    cas: ContentAddressedStore,
    partition: CasPartition,
  ): Promise<string> => {
    const expectedRef = options?.engineRef ?? (await loadPinnedTlaTsDescriptor()).ref
    if (drv.fn !== expectedRef) {
      throw new Error(`TLA_TS_ENGINE_MISMATCH:expected=${expectedRef}:got=${drv.fn}`)
    }
    const specInput = drv.inputs.find(i => i.name === 'spec')
    if (specInput === undefined) throw new Error('TLA_DRV_MISSING_SPEC_INPUT')
    const specRef = inputs.spec
    if (specRef === undefined) throw new Error('TLA_DRV_MISSING_SPEC_REF')
    const specSalted = isSaltedDerivationInput(specInput)
    const publicSpecRef = specSalted ? `salted:sha256-${specInput.salted}` : specRef

    const targetInput = drv.inputs.find(i => i.name === 'target')
    const publicTargetRef = targetInput === undefined
      ? publicSpecRef
      : isSaltedDerivationInput(targetInput)
        ? `salted:sha256-${targetInput.salted}`
        : inputs.target!

    const specReadPartition: CasPartition = specSalted ? 'private' : partition
    const specNode = await cas.get(parseCasRef(specRef), specReadPartition)
    if (specNode === null) throw new Error(`TLA_DRV_SPEC_MISSING:${specRef}`)
    const tree = decodeTreeNode(specNode.bytes, specNode.links)
    const files: Record<string, string> = {}
    for (const [path, fileRef] of Object.entries(tree.entries)) {
      const bytes = await readBlobDag(cas, parseCasRef(fileRef), specReadPartition)
      if (bytes === null) throw new Error(`TLA_DRV_FILE_MISSING:${path}`)
      files[path] = new TextDecoder().decode(bytes)
    }

    const params = drv.params as Record<string, unknown>
    const mode = params.mode === 'prove' || params.mode === 'trace' ? params.mode : 'check'
    const mainModule = typeof params.mainModule === 'string' ? params.mainModule : Object.keys(files).sort().find(f => f.endsWith('.tla'))
    if (mainModule === undefined || files[mainModule] === undefined) throw new Error('TLA_DRV_MAIN_MODULE_MISSING')
    const bindingIdentity = typeof params.bindingIdentity === 'string' ? params.bindingIdentity : null

    const modules: Record<string, string> = {}
    for (const [k, v] of Object.entries(files)) {
      if (k.endsWith('.tla')) {
        modules[k] = v
        modules[k.slice(0, -4)] = v
      }
    }

    let resultNode: VerifyResultNode
    if (mode === 'check') {
      const configFile = typeof params.configFile === 'string'
        ? params.configFile
        : Object.keys(files).sort().find(f => f.endsWith('.cfg'))
      if (configFile === undefined || files[configFile] === undefined) throw new Error('TLA_DRV_CONFIG_MISSING')
      const maxStates = typeof params.maxStates === 'number' ? params.maxStates : 100_000
      const maxDepth = typeof params.maxDepth === 'number' ? params.maxDepth : 64
      const config = modelConfig(files[configFile], params.checkDeadlock !== false)
      const livenessCheck: 'default' | 'off' | 'final' = params.livenessCheck === 'off' || params.livenessCheck === 'final' ? params.livenessCheck : 'default'
      const configHash = bytesToHex(sha256Sync(utf8(files[configFile])))
      const declared = params.obligations
      if (declared !== undefined && (
        !Array.isArray(declared) || declared.length === 0 ||
        !declared.every((name): name is string => typeof name === 'string' && name.trim().length > 0)
      )) throw new Error('TLA_DRV_INVALID_OBLIGATIONS')
      const res = await checkModel({
        source: files[mainModule],
        modules,
        maxStates,
        maxDepth,
        livenessCheck,
      }, config)
      const declaredObligations: string[] = declared ?? ['model']
      const isCheckedByCfg = (name: string): boolean => {
        if (declared === undefined) return livenessCheck !== 'off' || config.properties.length === 0
        if (config.invariants.includes(name)) return true
        return livenessCheck !== 'off' && config.properties.includes(name)
      }
      let hasUncheckedObligation = false
      const obligations: VerifyObligationResult[] = declaredObligations.map(name => {
        if (!isCheckedByCfg(name)) {
          hasUncheckedObligation = true
          return { name, status: 'inconclusive' }
        }
        return {
          name,
          status: res.verdict === 'proved'
            ? 'proved'
            : res.verdict === 'refuted' && (res.violationName === null || res.violationName === name)
              ? 'failed'
              : 'inconclusive',
        }
      })
      const finalVerdict = res.verdict === 'proved' && hasUncheckedObligation ? 'inconclusive' : res.verdict
      const finalReason = res.verdict === 'proved' && hasUncheckedObligation ? 'unchecked_obligation' : res.reason
      let counterexampleRef: string | null = null
      const targetSalted = targetInput !== undefined && isSaltedDerivationInput(targetInput)
      if (!specSalted && !targetSalted && finalVerdict === 'refuted' && res.trace.length > 0) {
        const ce = await putBlobDag(cas, utf8(canonicalJson(res.trace)), partition)
        counterexampleRef = casRef(ce.hash)
      }
      resultNode = {
        format: 'chronolog-verify-result/v1',
        engineRef: drv.fn,
        kind: 'tla-check',
        verdict: finalVerdict,
        reason: finalReason,
        bindingIdentity,
        targetRef: publicTargetRef,
        specRef: publicSpecRef,
        scope: {
          mainModule,
          configFile,
          configSha256: configHash,
          checkDeadlock: config.checkDeadlock,
          livenessCheck,
          maxStates,
          maxDepth,
          distinctStates: res.distinctStates,
          depth: res.depth,
        },
        obligations,
        counterexampleRef,
      }
    } else if (mode === 'prove') {
      const res = await runTlaProve({ source: files[mainModule], modules })
      resultNode = {
        format: 'chronolog-verify-result/v1',
        engineRef: drv.fn,
        kind: 'tla-prove',
        verdict: res.verdict,
        reason: res.reason,
        bindingIdentity,
        targetRef: publicTargetRef,
        specRef: publicSpecRef,
        scope: { mainModule },
        obligations: res.obligations,
        counterexampleRef: null,
      }
    } else {
      const traceRef = inputs.trace
      const traceInput = drv.inputs.find(i => i.name === 'trace')
      if (traceRef === undefined || traceInput === undefined) throw new Error('TLA_DRV_MISSING_TRACE_REF')
      const salted = isSaltedDerivationInput(traceInput)
      const publicTraceRef = salted ? `salted:sha256-${traceInput.salted}` : traceRef
      const traceBytes = await readBlobDag(cas, parseCasRef(traceRef), salted ? 'private' : partition)
      if (traceBytes === null) throw new Error(`TLA_DRV_TRACE_MISSING:${publicTraceRef}`)
      const trace = decodeTraceNode(traceBytes)
      const allowStuttering = params.allowStuttering !== false
      const stateVars = Array.isArray(params.stateVars)
        ? (params.stateVars as unknown[]).filter((x): x is string => typeof x === 'string')
        : Object.keys(trace.init).sort()
      const specModuleName = mainModule.endsWith('.tla') ? mainModule.slice(0, -4) : mainModule
      const res = await runTlaTraceValidation({
        specModuleName,
        specSource: files[mainModule],
        trace,
        stateVars,
        allowStuttering,
        ...(typeof params.constantsConfig === 'string' ? { constantsConfig: params.constantsConfig } : {}),
        modules,
      })
      resultNode = {
        format: 'chronolog-verify-result/v1',
        engineRef: drv.fn,
        kind: 'tla-trace',
        verdict: res.verdict === 'proved' ? 'passed-bounded' : res.verdict,
        // A checker diagnostic can contain the failing step or values from the trace.
        reason: salted && res.reason !== null ? 'private_trace_check_failed' : res.reason,
        bindingIdentity,
        targetRef: publicTargetRef,
        specRef: publicSpecRef,
        scope: {
          mainModule, allowStuttering, traceRef: publicTraceRef,
          ...(salted ? {} : { traceSchema: trace.schema, stepCount: trace.steps.length }),
        },
        obligations: [{ name: salted ? 'trace' : trace.schema, status: res.verdict === 'proved' ? 'passed-bounded' : res.verdict === 'refuted' ? 'failed' : 'inconclusive' }],
        counterexampleRef: null,
      }
    }

    const stored = await putVerifyResultNode(cas, resultNode, partition)
    return stored.ref
  }
}
