import { utf8 } from '@chronolog/canonical'

import type { BodyLiteral, DatalogProgram } from './parser.js'
import { parseProgram } from './parser.js'
import { STANDARD_PRESETS } from './presets.js'
import type { CostSchedule, UsageVector } from './reference.js'
import {
  DEFAULT_COST_SCHEDULE,
  FuelExhaustedError,
  computeTotalFuel,
  createEmptyUsage,
} from './reference.js'
import type { AnalyzedProgram } from './stratify.js'
import { analyzeProgram } from './stratify.js'
import type { DatalogTuple } from './values.js'
import {
  compareTuples,
  tupleKeyHex,
  vInt,
  vString,
} from './values.js'

const MAX_I64 = 9_223_372_036_854_775_807n

/**
 * Standard stratified Datalog program corresponding 1:1 with the compiled Rust pure-WASM
 * authority jet (`packages/datalog/wasm/authority-jet.wasm` / `rust/authority-jet/src/lib.rs`).
 * Passes strict ingress-profile classification (`enforceIngressProfile: true`).
 */
export const STANDARD_JET_AUTHORITY_RULES = `
relation config(Key, Value) base proof_key(hash-keyed: Key);
relation grant(GrantHash, Issuer, Subject, Cap, Resource, From, Until) base proof_key(hash-keyed: GrantHash);
relation revoke(GrantHash, RevokedAt) base proof_key(hash-keyed: GrantHash);
relation implies(ParentCap, ChildCap) base;
relation statement_sig(StmtId, Contract, Epoch, Height, Signer) base;
relation committee(Contract, Epoch, Signer) base;
relation threshold(Contract, Epoch, Threshold) base proof_key(hash-keyed: Contract, Epoch);

relation active_revoke(GrantHash) derived proof_key(hash-keyed: GrantHash) ingress;
relation delegate_edge(Issuer, Delegatee, Resource) derived ingress;
relation can(Principal, Action, Resource) derived proof_key(hash-keyed: Principal, Action, Resource) ingress;
relation settled(StmtId, Contract, Epoch, Height) derived proof_key(hash-keyed: StmtId, Contract, Epoch, Height) ingress;

active_revoke(GrantHash) :-
  revoke(GrantHash, RevokedAt),
  config("eval_pos", Pos),
  RevokedAt <= Pos.

delegate_edge(Issuer, Subject, Resource) :-
  grant(GrantHash, Issuer, Subject, "delegate", Resource, From, Until),
  config("eval_pos", Pos),
  From <= Pos,
  Pos < Until,
  not active_revoke(GrantHash).

can(Subject, Cap, Resource) :-
  grant(GrantHash, _Issuer, Subject, Cap, Resource, From, Until),
  Cap != "delegate",
  config("eval_pos", Pos),
  From <= Pos,
  Pos < Until,
  not active_revoke(GrantHash).

can(Subject, ChildCap, Resource) :-
  can(Subject, ParentCap, Resource),
  implies(ParentCap, ChildCap).

can(Delegatee, Cap, Resource) :-
  can(Issuer, Cap, Resource),
  delegate_edge(Issuer, Delegatee, Resource).

can(Delegatee, Cap, Resource) :-
  can(Issuer, Cap, Resource),
  delegate_edge(Issuer, Delegatee, "*").

settled(StmtId, Contract, Epoch, Height) :-
  statement_sig(StmtId, Contract, Epoch, Height, _),
  threshold(Contract, Epoch, Thr),
  committee(Contract, Epoch, _),
  count(Signer : statement_sig(StmtId, Contract, Epoch, Height, Signer), committee(Contract, Epoch, Signer)) >= Thr.
`

/**
 * Rulesets a Worker-tier service may evaluate, by identifier, with the exact source bundled for
 * each. Only `standard-authority-jet` runs inside the pure-WASM jet; the standard presets run in
 * the bundled reference and SQL evaluators. A program is accepted under an identifier only when its
 * source is the bundled source, so a modified ruleset can never borrow a standard name.
 */
export const BUNDLED_RULESET_SOURCES: ReadonlyMap<string, string> = new Map<string, string>([
  ['standard-authority-jet', STANDARD_JET_AUTHORITY_RULES],
  ...Object.entries(STANDARD_PRESETS),
])

/** Identifiers of the bundled rulesets (see `BUNDLED_RULESET_SOURCES`). */
export const JETTED_RULESET_IDS: ReadonlySet<string> = new Set(BUNDLED_RULESET_SOURCES.keys())

export type ExecutionTier = 'node' | 'worker'

export type UnsupportedWorkerReason = 'custom-ruleset' | 'predicate-program'

/**
 * Thrown loudly whenever Cloudflare Workers (`tier === 'worker'`) is asked to evaluate
 * a custom non-jetted ruleset or a `predicate(...)` WASM program (REDESIGN.md §5.2).
 */
export class UnsupportedRulesetOnWorkerError extends Error {
  readonly code = 'authority:unsupported_ruleset_on_worker' as const

  constructor(
    readonly reason: UnsupportedWorkerReason,
    message: string,
    readonly rulesetId?: string,
  ) {
    super(message)
    this.name = 'UnsupportedRulesetOnWorkerError'
  }
}

export interface WorkerRulesetGuardOptions {
  readonly tier?: ExecutionTier
  readonly rulesetId?: string
  readonly program?: string | DatalogProgram | AnalyzedProgram
  readonly usesPredicateProgram?: boolean
}

function bodyUsesPredicateProgram(body: readonly BodyLiteral[]): boolean {
  for (const lit of body) {
    if (lit.kind === 'builtin' && lit.name === 'predicate') return true
    if (lit.kind === 'aggregate' && bodyUsesPredicateProgram(lit.body)) return true
    if (lit.kind === 'rank' && lit.body !== undefined && bodyUsesPredicateProgram(lit.body)) return true
  }
  return false
}

function programUsesPredicateBuiltin(program: string | DatalogProgram | AnalyzedProgram): boolean {
  const ast: DatalogProgram =
    typeof program === 'string'
      ? parseProgram(program)
      : 'strata' in program
        ? program.program
        : program
  for (const rule of ast.rules) {
    if (bodyUsesPredicateProgram(rule.body)) return true
  }
  for (const chk of ast.checks) {
    if (bodyUsesPredicateProgram(chk.body)) return true
  }
  return false
}

/**
 * Enforces Cloudflare Workers loud failure: rejects custom non-jetted rulesets
 * and `predicate(...)` programs when `tier === 'worker'`.
 */
export function assertWorkerRulesetSupported(options: WorkerRulesetGuardOptions): void {
  if (options.tier !== 'worker') return

  if (options.usesPredicateProgram) {
    throw new UnsupportedRulesetOnWorkerError(
      'predicate-program',
      'Cloudflare Worker tier cannot execute dynamic predicate(...) programs; use a Node/native participant.',
      options.rulesetId,
    )
  }

  if (options.program !== undefined) {
    if (programUsesPredicateBuiltin(options.program)) {
      throw new UnsupportedRulesetOnWorkerError(
        'predicate-program',
        'Cloudflare Worker tier refuses rulesets containing predicate(...) calls; use a Node/native participant.',
        options.rulesetId,
      )
    }
    if (options.rulesetId === undefined || !JETTED_RULESET_IDS.has(options.rulesetId)) {
      throw new UnsupportedRulesetOnWorkerError(
        'custom-ruleset',
        `Cloudflare Worker tier refuses custom non-jetted ruleset${options.rulesetId ? ` '${options.rulesetId}'` : ''}; only statically bundled Ascent jets are supported on Workers.`,
        options.rulesetId,
      )
    }
    // The program must be the bundled source of the ruleset it names.
    const bundled = BUNDLED_RULESET_SOURCES.get(options.rulesetId)!
    // A parsed program carries no source to compare, so the Worker tier takes named rulesets as text.
    if (typeof options.program !== 'string' || options.program.trim() !== bundled.trim()) {
      throw new UnsupportedRulesetOnWorkerError(
        'custom-ruleset',
        `Cloudflare Worker tier refuses a program named '${options.rulesetId}' whose source differs from the bundled ruleset.`,
        options.rulesetId,
      )
    }
  } else if (options.rulesetId !== undefined && !JETTED_RULESET_IDS.has(options.rulesetId)) {
    throw new UnsupportedRulesetOnWorkerError(
      'custom-ruleset',
      `Cloudflare Worker tier refuses unsupported ruleset '${options.rulesetId}'; only statically bundled Ascent jets are supported on Workers.`,
      options.rulesetId,
    )
  }
}

// ---------------------------------------------------------------------------
// Wire format types & encoding / decoding
// ---------------------------------------------------------------------------

export interface JetGrantInput {
  readonly hash: string
  readonly issuer: string
  readonly subject: string
  readonly cap: string
  readonly resource: string
  readonly from: bigint | number
  readonly until: bigint | number
}

export interface JetRevokeInput {
  readonly grantHash: string
  readonly from: bigint | number
}

export interface JetImpliesInput {
  readonly parentCap: string
  readonly childCap: string
}

export interface JetStatementSigInput {
  readonly stmtId: string
  readonly contract: string
  readonly epoch: bigint | number
  readonly height: bigint | number
  readonly signer: string
}

export interface JetCommitteeInput {
  readonly contract: string
  readonly epoch: bigint | number
  readonly signer: string
}

export interface JetThresholdInput {
  readonly contract: string
  readonly epoch: bigint | number
  readonly threshold: bigint | number
}

export interface WasmJetInput {
  readonly grants?: readonly JetGrantInput[]
  readonly revokes?: readonly JetRevokeInput[]
  readonly implies?: readonly JetImpliesInput[]
  readonly statements?: readonly JetStatementSigInput[]
  readonly committees?: readonly JetCommitteeInput[]
  readonly thresholds?: readonly JetThresholdInput[]
  readonly recoveryFence?: bigint | number
  /** Evaluation position (`P\t<evalPos>`). Defaults to `i64::MAX`. */
  readonly evalPos?: bigint | number
  /** Explicit logical step budget (`B\t<budgetSteps>`). Overrides `maxFuel` when set. */
  readonly budgetSteps?: bigint | number
}

export interface WasmJetEvaluateOptions extends WorkerRulesetGuardOptions {
  /** Maximum logical fuel budget (converted to `budgetSteps = floor(maxFuel / schedule.sqlSteps)` if `input.budgetSteps` is unset). */
  readonly maxFuel?: number
  /** Custom integer CostSchedule (defaults to `DEFAULT_COST_SCHEDULE`). */
  readonly costSchedule?: CostSchedule
}

export interface WasmJetResult {
  readonly can: readonly DatalogTuple[]
  readonly settled: readonly DatalogTuple[]
  readonly steps: number
  readonly exhausted: boolean
  readonly usage: UsageVector
  readonly totalFuel: number
  /** Relation query interface matching `ReferenceResult` & `SqlDbspEvaluator` for `commitAuthorityToProlly`. */
  query(relation: string): readonly DatalogTuple[]
  contains(relation: string, tuple: DatalogTuple): boolean
  relationNames(): readonly string[]
}

function assertCleanWireField(field: string, label: string): string {
  if (field.includes('\t') || field.includes('\n') || field.includes('\r')) {
    throw new Error(`Invalid WASM jet wire field '${label}': must not contain tabs or newlines`)
  }
  return field
}

function toI64String(value: bigint | number): string {
  const b = typeof value === 'bigint' ? value : BigInt(Math.trunc(value))
  return b.toString()
}

/** Encodes a `WasmJetInput` into the deterministic tab/newline UTF-8 wire format expected by `authority-jet.wasm`. */
export function encodeWasmJetInput(
  input: WasmJetInput,
  effectiveBudgetSteps?: bigint,
): string {
  const lines: string[] = []
  if (input.evalPos !== undefined) {
    lines.push(`P\t${toI64String(input.evalPos)}`)
  }
  if (effectiveBudgetSteps !== undefined) {
    lines.push(`B\t${effectiveBudgetSteps.toString()}`)
  } else if (input.budgetSteps !== undefined) {
    lines.push(`B\t${toI64String(input.budgetSteps)}`)
  }
  if (input.recoveryFence !== undefined) {
    lines.push(`F\t${toI64String(input.recoveryFence)}`)
  }
  for (const g of input.grants ?? []) {
    lines.push(
      `G\t${assertCleanWireField(g.hash, 'grant.hash')}\t${assertCleanWireField(g.issuer, 'grant.issuer')}\t${assertCleanWireField(g.subject, 'grant.subject')}\t${assertCleanWireField(g.cap, 'grant.cap')}\t${assertCleanWireField(g.resource, 'grant.resource')}\t${toI64String(g.from)}\t${toI64String(g.until)}`,
    )
  }
  for (const r of input.revokes ?? []) {
    lines.push(`R\t${assertCleanWireField(r.grantHash, 'revoke.grantHash')}\t${toI64String(r.from)}`)
  }
  for (const d of input.implies ?? []) {
    lines.push(`D\t${assertCleanWireField(d.parentCap, 'implies.parentCap')}\t${assertCleanWireField(d.childCap, 'implies.childCap')}`)
  }
  for (const s of input.statements ?? []) {
    lines.push(
      `S\t${assertCleanWireField(s.stmtId, 'stmt.stmtId')}\t${assertCleanWireField(s.contract, 'stmt.contract')}\t${toI64String(s.epoch)}\t${toI64String(s.height)}\t${assertCleanWireField(s.signer, 'stmt.signer')}`,
    )
  }
  for (const c of input.committees ?? []) {
    lines.push(
      `C\t${assertCleanWireField(c.contract, 'committee.contract')}\t${toI64String(c.epoch)}\t${assertCleanWireField(c.signer, 'committee.signer')}`,
    )
  }
  for (const t of input.thresholds ?? []) {
    lines.push(
      `T\t${assertCleanWireField(t.contract, 'threshold.contract')}\t${toI64String(t.epoch)}\t${toI64String(t.threshold)}`,
    )
  }
  return lines.length === 0 ? '' : `${lines.join('\n')}\n`
}

/**
 * Converts a `WasmJetInput` into the exact base fact map consumed by `STANDARD_JET_AUTHORITY_RULES`
 * in the Reference Interpreter and SQL/DBSP+DRed evaluator.
 */
export function standardJetInputToFacts(input: WasmJetInput): Record<string, DatalogTuple[]> {
  const evalPos =
    input.evalPos === undefined
      ? MAX_I64
      : typeof input.evalPos === 'bigint'
        ? input.evalPos
        : BigInt(Math.trunc(input.evalPos))

  return {
    config: [[vString('eval_pos'), vInt(evalPos)]],
    grant: (input.grants ?? []).map(g => [
      vString(g.hash),
      vString(g.issuer),
      vString(g.subject),
      vString(g.cap),
      vString(g.resource),
      vInt(typeof g.from === 'bigint' ? g.from : BigInt(Math.trunc(g.from))),
      vInt(typeof g.until === 'bigint' ? g.until : BigInt(Math.trunc(g.until))),
    ]),
    revoke: (input.revokes ?? []).map(r => [
      vString(r.grantHash),
      vInt(typeof r.from === 'bigint' ? r.from : BigInt(Math.trunc(r.from))),
    ]),
    implies: (input.implies ?? []).map(d => [vString(d.parentCap), vString(d.childCap)]),
    statement_sig: (input.statements ?? []).map(s => [
      vString(s.stmtId),
      vString(s.contract),
      vInt(typeof s.epoch === 'bigint' ? s.epoch : BigInt(Math.trunc(s.epoch))),
      vInt(typeof s.height === 'bigint' ? s.height : BigInt(Math.trunc(s.height))),
      vString(s.signer),
    ]),
    committee: (input.committees ?? []).map(c => [
      vString(c.contract),
      vInt(typeof c.epoch === 'bigint' ? c.epoch : BigInt(Math.trunc(c.epoch))),
      vString(c.signer),
    ]),
    threshold: (input.thresholds ?? []).map(t => [
      vString(t.contract),
      vInt(typeof t.epoch === 'bigint' ? t.epoch : BigInt(Math.trunc(t.epoch))),
      vInt(typeof t.threshold === 'bigint' ? t.threshold : BigInt(Math.trunc(t.threshold))),
    ]),
  }
}

function dedupeAndSort(tuples: readonly DatalogTuple[]): DatalogTuple[] {
  const map = new Map<string, DatalogTuple>()
  for (const t of tuples) map.set(tupleKeyHex(t), t)
  return Array.from(map.values()).sort(compareTuples)
}

function parseWasmJetOutput(raw: string): {
  readonly can: DatalogTuple[]
  readonly settled: DatalogTuple[]
  readonly steps: number
  readonly exhausted: boolean
} {
  const can: DatalogTuple[] = []
  const settled: DatalogTuple[] = []
  let steps = 0
  let exhausted = false
  let sawUsage = false

  for (const line of raw.split('\n')) {
    if (line.length === 0) continue
    const parts = line.split('\t')
    const tag = parts[0]
    if (tag === 'CAN' && parts.length >= 4) {
      can.push([vString(parts[1]!), vString(parts[2]!), vString(parts[3]!)])
    } else if (tag === 'SETTLED' && parts.length >= 5) {
      settled.push([
        vString(parts[1]!),
        vString(parts[2]!),
        vInt(BigInt(parts[3]!)),
        vInt(BigInt(parts[4]!)),
      ])
    } else if (tag === 'USAGE' && parts.length >= 3) {
      steps = Number(parts[1]!)
      exhausted = parts[2] === '1'
      sawUsage = true
    }
  }

  if (!sawUsage) {
    throw new Error('WASM authority jet returned output without USAGE line')
  }

  return {
    can: dedupeAndSort(can),
    settled: dedupeAndSort(settled),
    steps,
    exhausted,
  }
}

// ---------------------------------------------------------------------------
// WASM Module Loading & Bridge Class
// ---------------------------------------------------------------------------

interface AuthorityJetExports {
  readonly memory: WebAssembly.Memory
  jet_alloc_input(len: number): number
  jet_evaluate(): number
  jet_output_ptr(): number
  jet_output_len(): number
}

let cachedDefaultModule: Promise<WebAssembly.Module> | null = null

/**
 * Loads and compiles `authority-jet.wasm`.
 * - On Cloudflare Workers: pass the pre-compiled `WebAssembly.Module` (zero filesystem access).
 * - On Node.js: omit `source` to load `packages/datalog/wasm/authority-jet.wasm` automatically.
 */
export async function loadAuthorityJetModule(
  source?: WebAssembly.Module | Uint8Array | ArrayBuffer,
): Promise<WebAssembly.Module> {
  if (source instanceof WebAssembly.Module) {
    return source
  }
  if (source instanceof Uint8Array) {
    const copy = new Uint8Array(source.byteLength)
    copy.set(source)
    return WebAssembly.compile(copy)
  }
  if (source instanceof ArrayBuffer) {
    return WebAssembly.compile(source)
  }
  if (cachedDefaultModule === null) {
    cachedDefaultModule = (async () => {
      const proc = (globalThis as { process?: { getBuiltinModule?(name: string): unknown } }).process
      const fsMod = proc?.getBuiltinModule?.('node:fs') as { readonly readFileSync?: (p: string) => Uint8Array } | undefined
      const urlMod = proc?.getBuiltinModule?.('node:url') as { readonly fileURLToPath?: (u: URL) => string } | undefined
      if (!fsMod?.readFileSync || !urlMod?.fileURLToPath) {
        throw new Error('AUTHORITY_JET_WASM_SOURCE_REQUIRED: pass a pre-compiled WebAssembly.Module on non-Node runtimes')
      }
      const wasmPath = urlMod.fileURLToPath(new URL('../wasm/authority-jet.wasm', import.meta.url))
      const raw = fsMod.readFileSync(wasmPath)
      const bytes = new Uint8Array(raw.byteLength)
      bytes.set(raw)
      const mod = await WebAssembly.compile(bytes)
      const imports = WebAssembly.Module.imports(mod)
      if (imports.length > 0) {
        throw new Error(`authority-jet.wasm must be pure zero-import WASM, found ${imports.length} imports`)
      }
      return mod
    })()
  }
  return cachedDefaultModule
}

const utf8Decoder = new TextDecoder('utf-8', { fatal: true })

export class WasmAuthorityJet {
  private readonly instance: WebAssembly.Instance
  private readonly exports: AuthorityJetExports

  private constructor(instance: WebAssembly.Instance) {
    this.instance = instance
    const exp = instance.exports as unknown as Partial<AuthorityJetExports>
    if (
      !(exp.memory instanceof WebAssembly.Memory) ||
      typeof exp.jet_alloc_input !== 'function' ||
      typeof exp.jet_evaluate !== 'function' ||
      typeof exp.jet_output_ptr !== 'function' ||
      typeof exp.jet_output_len !== 'function'
    ) {
      throw new Error('WASM module does not export the authority-jet ABI')
    }
    this.exports = exp as AuthorityJetExports
  }

  static async create(
    source?: WebAssembly.Module | Uint8Array | ArrayBuffer,
  ): Promise<WasmAuthorityJet> {
    const mod = await loadAuthorityJetModule(source)
    const instance = await WebAssembly.instantiate(mod, {})
    return new WasmAuthorityJet(instance)
  }

  /** Creates a jet synchronously from a pre-compiled `WebAssembly.Module` (ideal for Cloudflare Workers). */
  static fromModule(module: WebAssembly.Module): WasmAuthorityJet {
    const imports = WebAssembly.Module.imports(module)
    if (imports.length > 0) {
      throw new Error(`authority-jet.wasm must be pure zero-import WASM, found ${imports.length} imports`)
    }
    const instance = new WebAssembly.Instance(module, {})
    return new WasmAuthorityJet(instance)
  }

  evaluate(input: WasmJetInput, options: WasmJetEvaluateOptions = {}): WasmJetResult {
    // Enforce Cloudflare Workers loud failure before executing anything.
    assertWorkerRulesetSupported(options)

    const schedule = options.costSchedule ?? DEFAULT_COST_SCHEDULE
    let effectiveBudgetSteps: bigint | undefined
    let effectiveMaxFuel: number | undefined

    if (input.budgetSteps !== undefined) {
      effectiveBudgetSteps =
        typeof input.budgetSteps === 'bigint'
          ? input.budgetSteps
          : BigInt(Math.trunc(input.budgetSteps))
      effectiveMaxFuel = Number(effectiveBudgetSteps) * schedule.sqlSteps
    } else if (options.maxFuel !== undefined) {
      effectiveMaxFuel = options.maxFuel
      const perStep = Math.max(1, schedule.sqlSteps)
      effectiveBudgetSteps = BigInt(Math.max(0, Math.floor(options.maxFuel / perStep)))
    }

    const wireStr = encodeWasmJetInput(input, effectiveBudgetSteps)
    const wireBytes = utf8(wireStr)

    const inPtr = this.exports.jet_alloc_input(wireBytes.length)
    // Re-read memory.buffer after allocation in case linear memory grew.
    const inView = new Uint8Array(this.exports.memory.buffer, inPtr, wireBytes.length)
    inView.set(wireBytes)

    const rc = this.exports.jet_evaluate()
    if (rc !== 0) {
      throw new Error(`authority-jet.wasm jet_evaluate() returned error code ${rc}`)
    }

    const outPtr = this.exports.jet_output_ptr()
    const outLen = this.exports.jet_output_len()
    const outBytes = new Uint8Array(this.exports.memory.buffer, outPtr, outLen).slice()
    const outText = utf8Decoder.decode(outBytes)

    const parsed = parseWasmJetOutput(outText)
    const usage: UsageVector = {
      ...createEmptyUsage(),
      sqlSteps: parsed.steps,
    }
    const totalFuel = computeTotalFuel(usage, schedule)

    if (parsed.exhausted) {
      throw new FuelExhaustedError(
        usage,
        totalFuel,
        effectiveMaxFuel ?? parsed.steps * schedule.sqlSteps,
      )
    }

    // Build canonical relation map matching `STANDARD_JET_AUTHORITY_RULES` so
    // `commitAuthorityToProlly` produces bit-identical `authorityRoot`s across all 3 engines!
    const baseFacts = standardJetInputToFacts(input)
    const evalPos =
      input.evalPos === undefined
        ? MAX_I64
        : typeof input.evalPos === 'bigint'
          ? input.evalPos
          : BigInt(Math.trunc(input.evalPos))

    const activeRevokes: DatalogTuple[] = []
    for (const r of input.revokes ?? []) {
      const rFrom = typeof r.from === 'bigint' ? r.from : BigInt(Math.trunc(r.from))
      if (rFrom <= evalPos) activeRevokes.push([vString(r.grantHash)])
    }

    const relationMap = new Map<string, readonly DatalogTuple[]>()
    for (const [k, tuples] of Object.entries(baseFacts)) {
      relationMap.set(k, dedupeAndSort(tuples))
    }
    relationMap.set('active_revoke', dedupeAndSort(activeRevokes))
    relationMap.set('can', parsed.can)
    relationMap.set('settled', parsed.settled)

    const keySets = new Map<string, Set<string>>()
    for (const [k, tuples] of relationMap.entries()) {
      keySets.set(k, new Set(tuples.map(t => tupleKeyHex(t))))
    }

    return {
      can: parsed.can,
      settled: parsed.settled,
      steps: parsed.steps,
      exhausted: parsed.exhausted,
      usage,
      totalFuel,
      query(relation: string): readonly DatalogTuple[] {
        return relationMap.get(relation) ?? []
      },
      contains(relation: string, tuple: DatalogTuple): boolean {
        return keySets.get(relation)?.has(tupleKeyHex(tuple)) ?? false
      },
      relationNames(): readonly string[] {
        return Array.from(relationMap.entries())
          .filter(([, tuples]) => tuples.length > 0)
          .map(([name]) => name)
          .sort()
      },
    }
  }
}

/**
 * One-shot helper: loads `authority-jet.wasm` (or uses provided module/bytes)
 * and evaluates `input`.
 */
export async function evaluateWasmAuthorityJet(
  input: WasmJetInput,
  options: WasmJetEvaluateOptions & {
    readonly wasmModule?: WebAssembly.Module | Uint8Array | ArrayBuffer
  } = {},
): Promise<WasmJetResult> {
  assertWorkerRulesetSupported(options)
  const jet = await WasmAuthorityJet.create(options.wasmModule)
  return jet.evaluate(input, options)
}

/**
 * Helper to pre-analyze `STANDARD_JET_AUTHORITY_RULES` under strict ingress-profile verification.
 */
export function getStandardJetAnalyzedProgram(): AnalyzedProgram {
  return analyzeProgram(parseProgram(STANDARD_JET_AUTHORITY_RULES), {
    enforceIngressProfile: true,
  })
}
