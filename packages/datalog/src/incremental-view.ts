import {
  bytesToHex,
  encodeCanonicalCbor,
  utf8,
  setOwn,
} from '@chronolog/canonical'
import {
  createEmptyProllyTree,
  mutateProllyTree,
  rangeProllyEntries,
  type ProllyKeyMode,
  type ProllyMutation,
  type ProllyRangeOptions,
} from '@chronolog/prolly'
import {
  proveProllyLookup,
  verifyProllyProof,
  type ProllyProof,
  type VerifyProllyProofOptions,
} from '@chronolog/prolly/proof'
import type { CasPartition } from '@chronolog/records'
import type { Atom, BodyLiteral, DatalogProgram, Expr, RuleStmt } from './parser.js'
import { atomRelationKey, parseProgram } from './parser.js'
import type { ProllyCasStore } from './prolly-commit.js'
import {
  DATALOG_DEFAULT_COST_SCHEDULE,
  evaluateChecks,
  evaluateExpr,
  evaluateProgram,
  evaluateRuleBody,
  evaluateStratum,
  FuelMeter,
  matchPattern,
  ReferenceResult,
  TupleSet,
  type CheckResult,
  type DatalogBinding,
  type DatalogUsageVector,
  type EvaluateOptions,
} from './reference.js'
import {
  analyzeProgram,
  bodyUsesHookBuiltin,
  collectBodyInputRelations,
  collectExprVars,
  type AnalyzedProgram,
  type ResolvedWindow,
  type Stratum,
} from './stratify.js'
import {
  computeBucket,
  encodeTuple,
  tupleKeyHex,
  valueToCbor,
  type DatalogTuple,
  type DatalogValue,
} from './values.js'

/** Convert a typed DatalogValue into a canonical JSON-safe value for reducer sandboxes. */
export function datalogValueToJson(value: DatalogValue): unknown {
  switch (value.kind) {
    case 'null': return null
    case 'bool': return value.value
    case 'int': return Number.isSafeInteger(Number(value.value)) ? Number(value.value) : value.value.toString()
    case 'float': return value.value
    case 'string': return value.value
    case 'bytes': return bytesToHex(value.value)
    case 'record': {
      const out: Record<string, unknown> = {}
      const keys = [...value.fields.keys()].sort()
      for (const k of keys) setOwn(out, k, datalogValueToJson(value.fields.get(k)!))
      return out
    }
  }
}

export interface ViewDeltaInput {
  readonly inserts?: Readonly<Record<string, readonly DatalogTuple[]>>
  readonly retractions?: Readonly<Record<string, readonly DatalogTuple[]>>
}

export interface RelationDelta {
  readonly relation: string
  readonly root: string | null
  readonly added: readonly DatalogTuple[]
  readonly removed: readonly DatalogTuple[]
}

export type RelationDeltaListener = (delta: RelationDelta) => void

export interface RelationViewConfig {
  readonly keyMode?: ProllyKeyMode
  /** Column indices forming the lookup key (defaults to `[0]` when omitted, or all columns if empty). */
  readonly keyColumns?: readonly number[]
  readonly domain?: string
}

export interface IncrementalDatalogStats {
  readonly incrementalStrata: number
  readonly skippedStrata: number
  readonly fullFallbackStrata: number
}

export interface IncrementalDatalogViewsOptions {
  /** Optional CAS for Prolly-tree view persistence; omit for pure in-memory synchronous DRed evaluation. */
  readonly cas?: ProllyCasStore
  readonly partition?: CasPartition
  readonly evaluateOptions?: EvaluateOptions
  /** Optional explicit per-relation Prolly view configs; otherwise proof_key declarations from the program are used. */
  readonly views?: Readonly<Record<string, RelationViewConfig>>
  /** Optional conforming accelerator (e.g. from `JetRegistry`); falls back to `evaluateProgram` oracle. */
  readonly customEvaluator?: (
    analyzed: AnalyzedProgram,
    baseFacts: Readonly<Record<string, readonly DatalogTuple[]>>,
    options: EvaluateOptions,
  ) => ReferenceResult
}

interface BucketEntry {
  readonly keyBytes: Uint8Array
  readonly valueBytes: Uint8Array
  /** Tuples in this key bucket sorted by canonical tupleKeyHex (enables O(1) `lookup()`). */
  readonly tuples: readonly DatalogTuple[]
  /** tupleKeyHex -> tuple for O(1) incremental bucket updates. */
  readonly byTupleKey: Map<string, DatalogTuple>
}

interface RelationRuntimeState {
  readonly relation: string
  readonly keyMode: ProllyKeyMode
  readonly keyColumns: readonly number[]
  readonly domain: string
  root: string
  /** tupleKeyHex -> tuple */
  tuples: Map<string, DatalogTuple>
  /** keyHex -> BucketEntry (O(1) lookup + O(changed keys) Prolly commit) */
  buckets: Map<string, BucketEntry>
}

interface SavepointState {
  readonly relations: Map<string, TupleSet>
  readonly rawBase: Map<string, TupleSet>
  readonly scoped: Map<string, TupleSet>
  readonly scopedSources: readonly [unknown, unknown]
  readonly evaluateOptions: EvaluateOptions
  readonly initialized: boolean
  readonly result: EngineResultState
  readonly views: Map<string, {
    readonly root: string
    readonly tuples: Map<string, DatalogTuple>
    readonly buckets: Map<string, BucketEntry>
  }>
}

function encodeKeyForTuple(tuple: DatalogTuple, keyColumns: readonly number[]): {
  readonly keyHex: string
  readonly keyBytes: Uint8Array
} {
  if (keyColumns.length === 0) {
    const keyBytes = encodeTuple(tuple)
    return { keyHex: bytesToHex(keyBytes), keyBytes }
  }
  if (keyColumns.length === 1) {
    const col = tuple[keyColumns[0]!]
    const keyBytes = col !== undefined && col.kind === 'string'
      ? utf8(col.value)
      : encodeCanonicalCbor(col !== undefined ? valueToCbor(col) : null)
    return { keyHex: bytesToHex(keyBytes), keyBytes }
  }
  const selected = keyColumns.map(idx => {
    const col = tuple[idx]
    return col !== undefined ? valueToCbor(col) : null
  })
  const keyBytes = encodeCanonicalCbor(selected)
  return { keyHex: bytesToHex(keyBytes), keyBytes }
}

function finalizeBucket(keyBytes: Uint8Array, byTupleKey: Map<string, DatalogTuple>): BucketEntry {
  const keys = [...byTupleKey.keys()].sort()
  const tuples = keys.map(k => byTupleKey.get(k)!)
  const valueBytes = encodeCanonicalCbor(tuples.map(t => t.map(valueToCbor)))
  return { keyBytes, valueBytes, tuples, byTupleKey }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false
  }
  return true
}

function nextPrefixUpperBound(prefix: Uint8Array): Uint8Array | undefined {
  const out = prefix.slice()
  for (let i = out.length - 1; i >= 0; i--) {
    if (out[i]! < 0xff) {
      out[i] = out[i]! + 1
      return out.subarray(0, i + 1)
    }
  }
  return undefined
}

// ---------------------------------------------------------------------------
// Semi-Naive + DRed (Delete & Rederive) incremental stratum maintenance.
//
// Every literal is evaluated by `reference.ts` itself (`evaluateRuleBody`, `evaluateExpr`,
// `matchPattern`, `evaluateStratum`, `evaluateChecks`): this engine only decides WHICH
// bindings to look for (pinned deltas, rederivation goals) and which strata to recompute.
// ---------------------------------------------------------------------------

/** Result fields of the last committed evaluation (checks, usage). */
interface EngineResultState {
  readonly checks: readonly CheckResult[]
  readonly usage: DatalogUsageVector
  readonly totalFuel: number
  readonly usedPredicateProgram: boolean
}

const EMPTY_RESULT_STATE: EngineResultState = Object.freeze({
  checks: [],
  usage: { wasmOps: 0, jsTicks: 0, sqlSteps: 0, pageReads: 0, pageWrites: 0, casBytes: 0, bytesHashed: 0, sigVerifies: 0 },
  totalFuel: 0,
  usedPredicateProgram: false,
})

interface StratumPlan {
  readonly stratum: Stratum
  readonly heads: ReadonlySet<string>
  /** Every relation the stratum's rules read, including inside aggregate / scoped-rank bodies. */
  readonly deps: ReadonlySet<string>
  /** Reads a host hook builtin: its result can change when `hooks` change even with equal facts. */
  readonly usesHooks: boolean
  /** Maintained by DRed; otherwise recomputed from scratch (still only when dirty). */
  readonly dred: boolean
}

/**
 * Split a stratum plan into one plan per strongly connected component of its head relations (Tarjan,
 * visiting heads in stratum order), in dependency order. Each component is recursive only when a rule
 * reads a head of its own component; it is DRed-maintained when every one of its rules is.
 */
function splitStratumPlan(plan: StratumPlan, dredRules: ReadonlyMap<RuleStmt, unknown>): StratumPlan[] {
  const heads = plan.stratum.relations.filter(r => plan.heads.has(r))
  if (heads.length <= 1) return [plan]
  const rulesOf = new Map<string, Stratum['rules'][number][]>()
  const readsOf = new Map<string, Set<string>>()
  for (const entry of plan.stratum.rules) {
    const h = entry.rule.head.predicate
    let rules = rulesOf.get(h)
    if (rules === undefined) { rules = []; rulesOf.set(h, rules) }
    rules.push(entry)
    let reads = readsOf.get(h)
    if (reads === undefined) { reads = new Set(); readsOf.set(h, reads) }
    collectBodyInputRelations(entry.rule.body, reads)
  }
  const index = new Map<string, number>()
  const low = new Map<string, number>()
  const stack: string[] = []
  const onStack = new Set<string>()
  const components: string[][] = []
  const visit = (v: string): void => {
    index.set(v, index.size)
    low.set(v, index.get(v)!)
    stack.push(v)
    onStack.add(v)
    for (const w of readsOf.get(v) ?? []) {
      if (!plan.heads.has(w)) continue
      if (!index.has(w)) {
        visit(w)
        low.set(v, Math.min(low.get(v)!, low.get(w)!))
      } else if (onStack.has(w)) {
        low.set(v, Math.min(low.get(v)!, index.get(w)!))
      }
    }
    if (low.get(v) === index.get(v)) {
      const component: string[] = []
      let w: string
      do {
        w = stack.pop()!
        onStack.delete(w)
        component.push(w)
      } while (w !== v)
      components.push(component)
    }
  }
  for (const h of heads) if (!index.has(h)) visit(h)

  return components.map(component => {
    const members = new Set(component)
    const rules = plan.stratum.rules.filter(r => members.has(r.rule.head.predicate))
    const deps = new Set<string>()
    for (const h of component) for (const r of readsOf.get(h) ?? []) deps.add(r)
    return {
      stratum: {
        index: plan.stratum.index,
        relations: heads.filter(h => members.has(h)),
        rules,
        recursive: component.some(h => [...(readsOf.get(h) ?? [])].some(r => members.has(r))),
      },
      heads: members,
      deps,
      usesHooks: rules.some(r => bodyUsesHookBuiltin(r.rule.body)),
      dred: rules.every(r => dredRules.has(r.rule)),
    }
  })
}

/** A set of tuples as nested maps by arity, then by each column's raw value (`rawValueKey`). */
type ValueTrie = Map<unknown, unknown>

/**
 * A value's map key without encoding it: equal keys exactly when `valuesEqual` (strings and ints
 * never collide: a string key is a JS string, an int key a bigint). Null: no such key (bytes,
 * floats, records).
 */
function rawValueKey(v: DatalogValue): unknown {
  switch (v.kind) {
    case 'string':
    case 'int':
    case 'bool':
      return v.value
    case 'null':
      return null
    default:
      return undefined
  }
}

function valueTrieOf(tuples: readonly DatalogTuple[]): ValueTrie | null {
  const root: ValueTrie = new Map()
  for (const t of tuples) {
    if (t.length === 0) {
      root.set(0, t)
      continue
    }
    let node = root.get(t.length) as ValueTrie | undefined
    if (node === undefined) { node = new Map(); root.set(t.length, node) }
    for (let i = 0; i < t.length; i += 1) {
      const k = rawValueKey(t[i]!)
      if (k === undefined) return null
      if (i === t.length - 1) {
        if (!node.has(k)) node.set(k, t)
      } else {
        let child = node.get(k) as ValueTrie | undefined
        if (child === undefined) { child = new Map(); node.set(k, child) }
        node = child
      }
    }
  }
  return root
}

/** The tuples of `a` that are not in `b`. */
function valueTrieMinus(a: ValueTrie, b: ValueTrie): DatalogTuple[] {
  const out: DatalogTuple[] = []
  const walk = (x: ValueTrie, y: ValueTrie | undefined, depth: number, arity: number): void => {
    for (const [k, v] of x) {
      const other = y?.get(k)
      if (depth === arity - 1) {
        if (other === undefined) out.push(v as DatalogTuple)
      } else {
        walk(v as ValueTrie, other as ValueTrie | undefined, depth + 1, arity)
      }
    }
  }
  for (const [arity, node] of a) {
    if (arity === 0) {
      if (!b.has(0)) out.push(node as DatalogTuple)
      continue
    }
    walk(node as ValueTrie, b.get(arity) as ValueTrie | undefined, 0, arity as number)
  }
  return out
}

function isVarOrLiteral(e: Expr): boolean {
  return e.kind === 'var' || e.kind === 'literal'
}

function isPatternSimple(e: Expr): boolean {
  return e.kind === 'var' || e.kind === 'wildcard' || e.kind === 'literal'
}

function atomArgs(atom: Atom): readonly Expr[] {
  if (atom.kind === 'imported') return [atom.source, ...atom.args]
  if (atom.kind === 'view') return [atom.domain, ...atom.args]
  return atom.args
}

/**
 * DRed needs (a) heads it can match a candidate tuple against without evaluation order concerns,
 * (b) negated atoms it can turn into positive delta probes, and (c) only monotone-in-positive,
 * hook-free literals. Aggregates, rank and hook builtins are recomputed per dirty stratum instead.
 */
function isDRedRule(rule: RuleStmt): boolean {
  if (!rule.head.args.every(isVarOrLiteral)) return false
  for (const lit of rule.body) {
    switch (lit.kind) {
      case 'atom':
      case 'compare':
      case 'bind':
        break
      case 'not':
        if (!atomArgs(lit.atom).every(isPatternSimple)) return false
        break
      case 'builtin':
        if (lit.name !== 'field') return false
        break
      default:
        return false
    }
  }
  return true
}

/** Variables a body binds outside its negated atoms (used to keep negation-only variables existential). */
function nonNegatedBoundVars(body: readonly BodyLiteral[]): Set<string> {
  const out = new Set<string>()
  for (const lit of body) {
    if (lit.kind === 'atom') for (const a of atomArgs(lit.atom)) collectExprVars(a, out)
    else if (lit.kind === 'bind') out.add(lit.variable)
    else if (lit.kind === 'compare' && lit.op === '==') {
      if (lit.left.kind === 'var') out.add(lit.left.name)
      if (lit.right.kind === 'var') out.add(lit.right.name)
    } else if (lit.kind === 'builtin' && lit.name === 'field' && lit.args[2]?.kind === 'var') out.add(lit.args[2].name)
  }
  return out
}

/** Positive probe for a negated atom; variables bound nowhere else become wildcards (they are existential under `not`). */
function negationProbe(lit: Extract<BodyLiteral, { kind: 'not' }>, bound: ReadonlySet<string>): BodyLiteral {
  const fix = (e: Expr): Expr => (e.kind === 'var' && !bound.has(e.name) ? { kind: 'wildcard', span: e.span } : e)
  const atom: Atom =
    lit.atom.kind === 'rel'
      ? { ...lit.atom, args: lit.atom.args.map(fix) }
      : lit.atom.kind === 'imported'
        ? { ...lit.atom, source: fix(lit.atom.source), args: lit.atom.args.map(fix) }
        : { ...lit.atom, domain: fix(lit.atom.domain), args: lit.atom.args.map(fix) }
  return { kind: 'atom', atom, span: lit.span }
}

interface DRedRule {
  readonly rule: RuleStmt
  readonly head: string
  /** Relation key of each positive atom, by atom ordinal (the reference's delta position). */
  readonly atomRels: readonly string[]
  /** Body with every `not` removed: a superset query used only for over-deletion. */
  readonly overDeleteBody: readonly BodyLiteral[]
  readonly negations: readonly {
    readonly rel: string
    /** `[probe, ...overDeleteBody]`: derivations whose negation a new tuple may now block. */
    readonly overDeleteBody: readonly BodyLiteral[]
    /** `[probe, ...body]`: derivations a retracted tuple may now unblock (the negation is still checked). */
    readonly insertBody: readonly BodyLiteral[]
  }[]
}

function planDRedRule(rule: RuleStmt): DRedRule {
  const atomRels: string[] = []
  for (const lit of rule.body) if (lit.kind === 'atom') atomRels.push(atomRelationKey(lit.atom))
  const overDeleteBody = rule.body.filter(l => l.kind !== 'not')
  const bound = nonNegatedBoundVars(rule.body)
  const negations = rule.body
    .filter((l): l is Extract<BodyLiteral, { kind: 'not' }> => l.kind === 'not')
    .map(lit => {
      const probe = negationProbe(lit, bound)
      return {
        rel: atomRelationKey(lit.atom),
        overDeleteBody: [probe, ...overDeleteBody],
        insertBody: [probe, ...rule.body],
      }
    })
  return { rule, head: rule.head.predicate, atomRels, overDeleteBody, negations }
}

/** Thrown by every mutating call after an unrecoverable failure; the caller must discard and rebuild the engine. */
export class DatalogEnginePoisonedError extends Error {
  readonly code = 'DATALOG_ENGINE_POISONED' as const
  constructor(readonly causeError: unknown) {
    super(`DATALOG_ENGINE_POISONED: a previous applyDelta failed after partially committing Prolly views (${String((causeError as Error)?.message ?? causeError)}); rebuild the engine`)
    this.name = 'DatalogEnginePoisonedError'
  }
}

function sameWindowOverrides(a: EvaluateOptions['windowOverrides'], b: EvaluateOptions['windowOverrides']): boolean {
  if (a === b) return true
  if (a === undefined || b === undefined) return false
  const ka = Object.keys(a).sort()
  const kb = Object.keys(b).sort()
  if (ka.length !== kb.length) return false
  for (let i = 0; i < ka.length; i += 1) {
    if (ka[i] !== kb[i]) return false
    const x = a[ka[i]!]!
    const y = b[kb[i]!]!
    if (x.timeColumnIndex !== y.timeColumnIndex || x.windowMs !== y.windowMs || x.retainBuckets !== y.retainBuckets) return false
  }
  return true
}

/**
 * Portable, zero-SQLite incremental Datalog + Prolly-tree view engine.
 *
 * - Exactly the `reference.ts` semantics: every literal, stratum recomputation and check runs
 *   through the reference evaluator's own functions; `verifyAgainstOracle()` and the
 *   differential property suite pin `IncrementalDatalogViews ≡ evaluateProgram`.
 * - Dirty tracking per stratum over every relation a rule reads (including aggregate and
 *   scoped-rank bodies) plus hook-builtin strata whenever `hooks` change; clean strata are skipped.
 * - Dirty Horn / stratified-negation / comparison strata are maintained by Semi-Naive + DRed;
 *   dirty strata with aggregates, rank or hook builtins are recomputed with `evaluateStratum`.
 * - Window bucket GC, program facts and `imported` / `view` cuts are maintained as inputs.
 * - Every synchronous apply is atomic: an error (including `FuelExhaustedError`) rolls back all
 *   engine state. A failure in the async Prolly-view commit of `applyDelta` poisons the engine
 *   (`DatalogEnginePoisonedError`): the caller must rebuild it.
 * - Fuel: `maxFuel` / `costSchedule` bound each apply. The first apply (a from-scratch
 *   materialization) charges exactly the reference interpreter's `UsageVector`; later applies charge
 *   the incremental work they perform.
 */
export class IncrementalDatalogViews {
  readonly analyzed: AnalyzedProgram
  readonly #cas: ProllyCasStore | null
  readonly #partition: CasPartition
  #evaluateOptions: EvaluateOptions
  readonly #customEvaluator: IncrementalDatalogViewsOptions['customEvaluator']
  readonly #baseRelNames = new Set<string>()
  readonly #headRels = new Set<string>()
  /** Every relation: inputs (base, `imported::*`, `view::*`, after window GC) and derived. */
  #relations = new Map<string, TupleSet>()
  /** Caller-supplied base facts (before window GC). */
  #rawBase = new Map<string, TupleSet>()
  /** Program (inline) facts, evaluated on the first apply. */
  #programFacts: Map<string, TupleSet> | null = null
  /** `imported::*` / `view::*` cuts from `evaluateOptions` (before window GC). */
  #scoped = new Map<string, TupleSet>()
  #scopedSources: readonly [unknown, unknown] = [undefined, undefined]
  readonly #views = new Map<string, RelationRuntimeState>()
  readonly #listeners = new Map<string, Set<RelationDeltaListener>>()
  readonly #savepoints = new Map<number, SavepointState>()
  /** One plan per stratum: the first apply materializes whole strata, exactly as the reference does. */
  readonly #plans: readonly StratumPlan[]
  /**
   * Later applies maintain each stratum per strongly connected component of its rules, in dependency
   * order, so one aggregate, rank or hook rule never forces its whole stratum out of DRed.
   */
  readonly #maintenancePlans: readonly StratumPlan[]
  readonly #dredRules = new Map<RuleStmt, DRedRule>()
  #nextSavepointId = 1
  /** The copy `toReferenceResult` last handed out of each relation set, at the set's version then. */
  readonly #snapshots = new WeakMap<TupleSet, { readonly version: number; readonly copy: TupleSet }>()
  /** Caller base facts as of the last `syncBaseFactsSync`, by raw value (null: rebuild from `#rawBase`). */
  #syncShadow: Map<string, ValueTrie> | null = null
  #viewsInitialized = false
  #initialized = false
  #result: EngineResultState = EMPTY_RESULT_STATE
  #poisoned: unknown = undefined
  #undo: (() => void)[] | null = null
  #stats = { incrementalStrata: 0, skippedStrata: 0, fullFallbackStrata: 0 }

  constructor(
    program: string | DatalogProgram | AnalyzedProgram,
    options: IncrementalDatalogViewsOptions,
  ) {
    const parsed = typeof program === 'string' ? parseProgram(program) : program
    this.analyzed = 'strata' in parsed ? parsed : analyzeProgram(parsed)
    this.#cas = options.cas ?? null
    this.#partition = options.partition ?? 'public'
    this.#evaluateOptions = options.evaluateOptions ?? {}
    this.#customEvaluator = options.customEvaluator

    for (const stratum of this.analyzed.strata) {
      if (stratum.rules.length === 0) continue
      for (const { rule } of stratum.rules) this.#headRels.add(rule.head.predicate)
    }
    for (const [name, info] of this.analyzed.relations) {
      if (info.role === 'base' && !this.#headRels.has(name)) this.#baseRelNames.add(name)
      if (this.#cas !== null) {
        const explicit = options.views?.[name]
        const proofKey = info.proofKey
        if (explicit !== undefined || proofKey !== undefined) {
          const keyMode: ProllyKeyMode = explicit?.keyMode ?? proofKey?.mode ?? 'hash-keyed'
          const keyColumns: readonly number[] = explicit?.keyColumns ?? proofKey?.columnIndices ?? [0]
          const domain = explicit?.domain ?? proofKey?.domainSep ?? `datalog:${name}`
          this.#views.set(name, {
            relation: name,
            keyMode,
            keyColumns,
            domain,
            root: '',
            tuples: new Map(),
            buckets: new Map(),
          })
        }
      }
    }

    this.#plans = this.analyzed.strata.map(stratum => {
      const deps = new Set<string>()
      let usesHooks = false
      let dred = stratum.rules.length > 0
      for (const { rule } of stratum.rules) {
        collectBodyInputRelations(rule.body, deps)
        if (bodyUsesHookBuiltin(rule.body)) usesHooks = true
        if (isDRedRule(rule)) this.#dredRules.set(rule, planDRedRule(rule))
        else dred = false
      }
      return { stratum, heads: new Set(stratum.rules.map(r => r.rule.head.predicate)), deps, usesHooks, dred }
    })
    this.#maintenancePlans = this.#plans.flatMap(plan => splitStratumPlan(plan, this.#dredRules))
  }

  get stats(): IncrementalDatalogStats {
    return { ...this.#stats }
  }

  /** True once a failed async view commit left Prolly views inconsistent; rebuild the engine. */
  get poisoned(): boolean {
    return this.#poisoned !== undefined
  }

  #assertUsable(): void {
    if (this.#poisoned !== undefined) throw new DatalogEnginePoisonedError(this.#poisoned)
  }

  async #ensureViewsInitialized(): Promise<void> {
    if (this.#viewsInitialized) return
    if (this.#cas !== null) {
      for (const view of this.#views.values()) {
        view.root = await createEmptyProllyTree(this.#cas, {
          keyMode: view.keyMode,
          domain: view.domain,
          partition: this.#partition,
        })
      }
    }
    this.#viewsInitialized = true
  }

  // ---- undo-logged primitive mutations (atomic applies) -------------------------------------

  #rel(name: string): TupleSet {
    let s = this.#relations.get(name)
    if (s === undefined) {
      s = new TupleSet()
      this.#replace(this.#relations, name, s)
    }
    return s
  }

  #replace(map: Map<string, TupleSet>, name: string, next: TupleSet): void {
    const prev = map.get(name)
    map.set(name, next)
    this.#undo?.push(() => {
      if (prev === undefined) map.delete(name)
      else map.set(name, prev)
    })
  }

  #add(set: TupleSet, key: string, tuple: DatalogTuple): boolean {
    if (!set.addKeyed(key, tuple)) return false
    this.#undo?.push(() => { set.deleteKey(key) })
    return true
  }

  #delete(set: TupleSet, key: string): boolean {
    const t = set.getKey(key)
    if (t === undefined) return false
    set.deleteKey(key)
    this.#undo?.push(() => { set.addKeyed(key, t) })
    return true
  }

  // ---- inputs --------------------------------------------------------------------------------

  #windows(options: EvaluateOptions): Map<string, ResolvedWindow> | null {
    if (options.currentTime === undefined) return null
    const out = new Map<string, ResolvedWindow>()
    for (const [name, info] of this.analyzed.relations) if (info.window !== undefined) out.set(name, info.window)
    if (options.windowOverrides !== undefined) {
      for (const [name, win] of Object.entries(options.windowOverrides)) out.set(name, win)
    }
    return out
  }

  #wantInput(
    rel: string,
    key: string,
    tuple: DatalogTuple,
    windows: ReadonlyMap<string, ResolvedWindow> | null,
    currentTime: bigint | undefined,
  ): boolean {
    const present =
      (this.#programFacts?.get(rel)?.hasKey(key) ?? false) ||
      (this.#rawBase.get(rel)?.hasKey(key) ?? false) ||
      (this.#scoped.get(rel)?.hasKey(key) ?? false)
    if (!present || windows === null || currentTime === undefined) return present
    const win = windows.get(rel)
    if (win === undefined) return true
    const t = tuple[win.timeColumnIndex]
    if (t?.kind !== 'int') return true
    return computeBucket(t.value, win.windowMs) >= computeBucket(currentTime, win.windowMs) - win.retainBuckets
  }

  /** Evaluate inline program facts exactly as `evaluateProgram` loads them (same charges). */
  #loadProgramFacts(meter: FuelMeter): Map<string, TupleSet> {
    const out = new Map<string, TupleSet>()
    const empty: DatalogBinding = new Map()
    for (const fact of this.analyzed.program.facts) {
      const tuple: DatalogValue[] = []
      for (const arg of fact.args) {
        const val = evaluateExpr(arg, empty, meter)
        if (val === null) throw new Error(`Failed to evaluate ground fact '${fact.predicate}'`)
        tuple.push(val)
      }
      let set = out.get(fact.predicate)
      if (set === undefined) { set = new TupleSet(); out.set(fact.predicate, set) }
      const res = set.add(tuple)
      if (res.added) {
        meter.charge('pageWrites', 1)
        meter.charge('casBytes', res.byteLength)
      }
    }
    return out
  }

  #buildScoped(options: EvaluateOptions): Map<string, TupleSet> {
    const out = new Map<string, TupleSet>()
    const put = (key: string, tuple: DatalogTuple): void => {
      let s = out.get(key)
      if (s === undefined) { s = new TupleSet(); out.set(key, s) }
      s.add(tuple)
    }
    for (const e of options.imported ?? []) put(`imported::${e.predicate}`, [e.source, ...e.tuple])
    for (const e of options.views ?? []) put(`view::${e.predicate}`, [e.domain, ...e.tuple])
    return out
  }

  // ---- apply ---------------------------------------------------------------------------------

  /**
   * Synchronously apply base-relation inserts/retractions through Semi-Naive + DRed stratum
   * maintenance without touching async Prolly CAS storage. Atomic: on any error (including
   * `FuelExhaustedError`) every engine change of this call is rolled back before rethrowing.
   */
  applyDeltaSync(
    delta: ViewDeltaInput,
    optionsOverride?: EvaluateOptions,
  ): {
    readonly relAdded: Map<string, Map<string, DatalogTuple>>
    readonly relRemoved: Map<string, Map<string, DatalogTuple>>
  } {
    this.#assertUsable()
    this.#syncShadow = null
    for (const rel of [...Object.keys(delta.inserts ?? {}), ...Object.keys(delta.retractions ?? {})]) {
      if (!this.#baseRelNames.has(rel)) throw new Error(`DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN:${rel}`)
    }

    const saved = {
      options: this.#evaluateOptions,
      initialized: this.#initialized,
      result: this.#result,
      programFacts: this.#programFacts,
      scoped: this.#scoped,
      scopedSources: this.#scopedSources,
      stats: { ...this.#stats },
    }
    const undo: (() => void)[] = []
    this.#undo = undo
    try {
      const out = this.#applyInner(delta, optionsOverride ?? this.#evaluateOptions)
      return out
    } catch (err) {
      for (let i = undo.length - 1; i >= 0; i -= 1) undo[i]!()
      this.#evaluateOptions = saved.options
      this.#initialized = saved.initialized
      this.#result = saved.result
      this.#programFacts = saved.programFacts
      this.#scoped = saved.scoped
      this.#scopedSources = saved.scopedSources
      this.#stats = saved.stats
      throw err
    } finally {
      this.#undo = null
    }
  }

  #applyInner(
    delta: ViewDeltaInput,
    options: EvaluateOptions,
  ): {
    readonly relAdded: Map<string, Map<string, DatalogTuple>>
    readonly relRemoved: Map<string, Map<string, DatalogTuple>>
  } {
    const prevOptions = this.#evaluateOptions
    const first = !this.#initialized
    const meter = new FuelMeter(options.costSchedule ?? DATALOG_DEFAULT_COST_SCHEDULE, options.maxFuel)
    let usedPredicateProgram = false
    const onPredicateUsed = (): void => { usedPredicateProgram = true }

    // Candidate input changes: rel -> key -> tuple.
    const touched = new Map<string, Map<string, DatalogTuple>>()
    const touch = (rel: string, key: string, tuple: DatalogTuple): void => {
      let m = touched.get(rel)
      if (m === undefined) { m = new Map(); touched.set(rel, m) }
      m.set(key, tuple)
    }
    const touchAll = (sets: ReadonlyMap<string, TupleSet>, only?: ReadonlySet<string>): void => {
      for (const [rel, set] of sets) {
        if (only !== undefined && !only.has(rel)) continue
        for (const [k, t] of set.keyedEntries()) touch(rel, k, t)
      }
    }

    if (first) {
      this.#programFacts = this.#loadProgramFacts(meter)
      touchAll(this.#programFacts)
    }

    // Caller base facts (charged like `evaluateProgram` loading `facts`: once per new distinct tuple).
    for (const [rel, tuples] of Object.entries(delta.retractions ?? {})) {
      const raw = this.#rawBase.get(rel)
      if (raw === undefined) continue
      for (const tuple of tuples) {
        const k = tupleKeyHex(tuple)
        if (this.#delete(raw, k)) touch(rel, k, tuple)
      }
    }
    for (const [rel, tuples] of Object.entries(delta.inserts ?? {})) {
      let raw = this.#rawBase.get(rel)
      if (raw === undefined) { raw = new TupleSet(); this.#replace(this.#rawBase, rel, raw) }
      for (const tuple of tuples) {
        const encoded = encodeTuple(tuple)
        const k = bytesToHex(encoded)
        if (raw.hasKey(k)) continue
        this.#add(raw, k, tuple)
        touch(rel, k, tuple)
        if (!(this.#programFacts?.get(rel)?.hasKey(k) ?? false)) {
          meter.charge('pageWrites', 1)
          meter.charge('casBytes', encoded.length)
        }
      }
    }

    // `imported` / `view` cuts.
    if (first || options.imported !== this.#scopedSources[0] || options.views !== this.#scopedSources[1]) {
      const next = this.#buildScoped(options)
      for (const set of next.values()) {
        for (const t of set.keyedEntries()) {
          meter.charge('pageWrites', 1)
          meter.charge('casBytes', encodeTuple(t[1]).length)
        }
      }
      touchAll(this.#scoped)
      this.#scoped = next
      this.#scopedSources = [options.imported, options.views]
      touchAll(next)
    }

    // Window GC: a changed clock or window set re-examines every windowed input tuple.
    const windows = this.#windows(options)
    const prevWindows = this.#windows(prevOptions)
    if (!first && (options.currentTime !== prevOptions.currentTime || !sameWindowOverrides(options.windowOverrides, prevOptions.windowOverrides))) {
      const rels = new Set<string>([...(windows?.keys() ?? []), ...(prevWindows?.keys() ?? [])])
      if (this.#programFacts !== null) touchAll(this.#programFacts, rels)
      touchAll(this.#rawBase, rels)
      touchAll(this.#scoped, rels)
    }
    this.#evaluateOptions = options

    // Apply input changes.
    const relAdded = new Map<string, TupleSet>()
    const relRemoved = new Map<string, TupleSet>()
    const mark = (m: Map<string, TupleSet>, rel: string, k: string, t: DatalogTuple): void => {
      let s = m.get(rel)
      if (s === undefined) { s = new TupleSet(); m.set(rel, s) }
      s.addKeyed(k, t)
    }
    for (const [rel, entries] of touched) {
      if (this.#headRels.has(rel)) continue // program facts on derived relations seed strata below
      for (const [k, t] of entries) {
        const want = this.#wantInput(rel, k, t, windows, options.currentTime)
        const set = this.#rel(rel)
        if (want && !set.hasKey(k)) {
          this.#add(set, k, t)
          mark(relAdded, rel, k, t)
        } else if (!want && set.hasKey(k)) {
          this.#delete(set, k)
          mark(relRemoved, rel, k, t)
        }
      }
    }

    if (this.#customEvaluator !== undefined) {
      this.#runCustomEvaluator(relAdded, relRemoved)
    } else {
      const hooksChanged = !first && options.hooks !== prevOptions.hooks
      const changed = (rel: string): boolean =>
        (relAdded.get(rel)?.size ?? 0) > 0 || (relRemoved.get(rel)?.size ?? 0) > 0
      for (const plan of first ? this.#plans : this.#maintenancePlans) {
        if (plan.stratum.rules.length === 0) continue
        const dirty = first || (hooksChanged && plan.usesHooks) || [...plan.deps].some(changed)
        if (!dirty) {
          this.#stats.skippedStrata += 1
          continue
        }
        if (!first && plan.dred) {
          this.#stats.incrementalStrata += 1
          this.#maintainStratumDRed(plan, relAdded, relRemoved, meter)
        } else {
          // The first apply is the initial materialization, not a fallback.
          if (!first) this.#stats.fullFallbackStrata += 1
          this.#recomputeStratum(plan, relAdded, relRemoved, meter, onPredicateUsed)
        }
      }
    }

    // Checks are part of every evaluation (and of its fuel).
    const checks = evaluateChecks(this.analyzed, this.#relations, options.hooks ?? {}, meter, onPredicateUsed)
    this.#result = {
      checks,
      usage: meter.snapshot(),
      totalFuel: meter.totalFuel,
      usedPredicateProgram: usedPredicateProgram || (!first && this.#result.usedPredicateProgram),
    }
    this.#initialized = true

    const toMaps = (m: Map<string, TupleSet>): Map<string, Map<string, DatalogTuple>> => {
      const out = new Map<string, Map<string, DatalogTuple>>()
      for (const [rel, s] of m) if (s.size > 0) out.set(rel, new Map(s.keyedEntries()))
      return out
    }
    return { relAdded: toMaps(relAdded), relRemoved: toMaps(relRemoved) }
  }

  /** Inputs of a full evaluation (`evaluateProgram` `facts`): caller base facts before GC. */
  #baseInput(): Record<string, readonly DatalogTuple[]> {
    const baseInput: Record<string, readonly DatalogTuple[]> = {}
    for (const [rel, set] of this.#rawBase) if (set.size > 0) baseInput[rel] = set.sortedTuples()
    return baseInput
  }

  #runCustomEvaluator(relAdded: Map<string, TupleSet>, relRemoved: Map<string, TupleSet>): void {
    this.#stats.fullFallbackStrata += 1
    const evalRes = this.#customEvaluator!(this.analyzed, this.#baseInput(), this.#evaluateOptions)
    for (const rel of this.#headRels) {
      const next = TupleSet.fromTuples(evalRes.query(rel))
      this.#diffInto(rel, this.#relations.get(rel), next, relAdded, relRemoved)
      this.#replace(this.#relations, rel, next)
    }
  }

  #diffInto(
    rel: string,
    before: TupleSet | undefined,
    after: TupleSet,
    relAdded: Map<string, TupleSet>,
    relRemoved: Map<string, TupleSet>,
  ): void {
    const added = new TupleSet()
    const removed = new TupleSet()
    if (before !== undefined) for (const [k, t] of before.keyedEntries()) if (!after.hasKey(k)) removed.addKeyed(k, t)
    for (const [k, t] of after.keyedEntries()) if (before === undefined || !before.hasKey(k)) added.addKeyed(k, t)
    if (added.size > 0) relAdded.set(rel, added)
    if (removed.size > 0) relRemoved.set(rel, removed)
  }

  /** Recompute one stratum from its (already maintained) inputs with the reference's `evaluateStratum`. */
  #recomputeStratum(
    plan: StratumPlan,
    relAdded: Map<string, TupleSet>,
    relRemoved: Map<string, TupleSet>,
    meter: FuelMeter,
    onPredicateUsed: () => void,
  ): void {
    const before = new Map<string, TupleSet | undefined>()
    for (const h of plan.heads) {
      before.set(h, this.#relations.get(h))
      this.#replace(this.#relations, h, this.#programFacts?.get(h)?.clone() ?? new TupleSet())
    }
    // The reference seeds recursive strata with the asserted facts of every relation in the stratum
    // (program facts of heads, loaded base facts of inputs); mirror it so fuel matches exactly.
    const seeds = new Map<string, TupleSet>()
    for (const rel of plan.stratum.relations) {
      const s = plan.heads.has(rel)
        ? this.#programFacts?.get(rel)
        : rel.startsWith('imported::') || rel.startsWith('view::') ? undefined : this.#relations.get(rel)
      if (s !== undefined) seeds.set(rel, s)
    }
    evaluateStratum(plan.stratum, this.#relations, seeds, this.#evaluateOptions.hooks ?? {}, meter, onPredicateUsed)
    for (const h of plan.heads) this.#diffInto(h, before.get(h), this.#relations.get(h)!, relAdded, relRemoved)
  }

  /**
   * DRed (Delete & Rederive) + Semi-Naive maintenance for one Horn / stratified-negation stratum.
   * Every join is `evaluateRuleBody` with one positive atom pinned to a delta (the reference's
   * semi-naive mechanism), so literal semantics are the reference's by construction.
   */
  #maintainStratumDRed(
    plan: StratumPlan,
    relAdded: Map<string, TupleSet>,
    relRemoved: Map<string, TupleSet>,
    meter: FuelMeter,
  ): void {
    const hooks = this.#evaluateOptions.hooks ?? {}
    const noPredicate = (): void => {}
    const rules = plan.stratum.rules.map(r => this.#dredRules.get(r.rule)!)
    const isAxiom = (rel: string, key: string): boolean => this.#programFacts?.get(rel)?.hasKey(key) ?? false

    const project = (rule: RuleStmt, b: DatalogBinding): { key: string; tuple: DatalogTuple } | null => {
      const tuple: DatalogValue[] = []
      for (const arg of rule.head.args) {
        const v = evaluateExpr(arg, b, meter)
        if (v === null) return null
        tuple.push(v)
      }
      return { key: tupleKeyHex(tuple), tuple }
    }
    const pinned = (
      body: readonly BodyLiteral[],
      state: ReadonlyMap<string, TupleSet>,
      position: number,
      rel: string,
      tuples: TupleSet,
    ): DatalogBinding[] =>
      evaluateRuleBody(body, state, new Map([[rel, tuples]]), position, hooks, meter, noPredicate)

    // Old-state superset for over-deletion: current relations plus everything retracted below. The
    // retracted tuples go back into their (lower-stratum, never head) sets for phase 1 only, so the
    // old state costs O(retracted) rather than a copy of each relation.
    const oldState = new Map(this.#relations)
    const reinserted: [TupleSet, string[]][] = []
    for (const dep of plan.deps) {
      const rem = relRemoved.get(dep)
      if (rem === undefined || rem.size === 0) continue
      let set = this.#relations.get(dep)
      if (set === undefined) {
        set = new TupleSet()
        oldState.set(dep, set)
      }
      const keys: string[] = []
      for (const [k, t] of rem.keyedEntries()) if (set.addKeyed(k, t)) keys.push(k)
      reinserted.push([set, keys])
    }

    // Phase 1: over-delete (heads are not mutated until the phase ends, so `oldState` stays old).
    const overDeleted = new Map<string, TupleSet>()
    let frontier = new Map<string, TupleSet>()
    const queueOverDelete = (rel: string, b: DatalogBinding, rule: RuleStmt): void => {
      const p = project(rule, b)
      if (p === null) return
      if (!(this.#relations.get(rel)?.hasKey(p.key) ?? false) || isAxiom(rel, p.key)) return
      let od = overDeleted.get(rel)
      if (od === undefined) { od = new TupleSet(); overDeleted.set(rel, od) }
      if (!od.addKeyed(p.key, p.tuple)) return
      let f = frontier.get(rel)
      if (f === undefined) { f = new TupleSet(); frontier.set(rel, f) }
      f.addKeyed(p.key, p.tuple)
    }
    try {
      for (const r of rules) {
        r.atomRels.forEach((rel, i) => {
          const rem = relRemoved.get(rel)
          if (rem !== undefined && rem.size > 0 && !plan.heads.has(rel)) {
            for (const b of pinned(r.overDeleteBody, oldState, i, rel, rem)) queueOverDelete(r.head, b, r.rule)
          }
        })
        for (const n of r.negations) {
          const add = relAdded.get(n.rel)
          if (add !== undefined && add.size > 0) {
            for (const b of pinned(n.overDeleteBody, oldState, 0, n.rel, add)) queueOverDelete(r.head, b, r.rule)
          }
        }
      }
      while (frontier.size > 0) {
        const wave = frontier
        frontier = new Map()
        for (const r of rules) {
          r.atomRels.forEach((rel, i) => {
            const w = wave.get(rel)
            if (w !== undefined && w.size > 0) {
              for (const b of pinned(r.overDeleteBody, oldState, i, rel, w)) queueOverDelete(r.head, b, r.rule)
            }
          })
        }
      }
    } finally {
      for (const [set, keys] of reinserted) for (const k of keys) set.deleteKey(k)
    }
    for (const [rel, od] of overDeleted) {
      const set = this.#rel(rel)
      for (const [k] of od.keyedEntries()) this.#delete(set, k)
    }

    // Phase 2: rederive over-deleted tuples that still have a proof from surviving facts.
    const inserted = new Map<string, TupleSet>()
    let insertFrontier = new Map<string, TupleSet>()
    const addFact = (rel: string, key: string, tuple: DatalogTuple): void => {
      const set = this.#rel(rel)
      if (set.hasKey(key)) return
      this.#add(set, key, tuple)
      meter.charge('pageWrites', 1)
      meter.charge('casBytes', encodeTuple(tuple).length)
      for (const m of [inserted, insertFrontier]) {
        let s = m.get(rel)
        if (s === undefined) { s = new TupleSet(); m.set(rel, s) }
        s.addKeyed(key, tuple)
      }
    }
    const addBindings = (r: DRedRule, bindings: readonly DatalogBinding[]): void => {
      for (const b of bindings) {
        const p = project(r.rule, b)
        if (p !== null) addFact(r.head, p.key, p.tuple)
      }
    }
    for (const r of rules) {
      const od = overDeleted.get(r.head)
      if (od === undefined) continue
      for (const [k, candidate] of od.keyedEntries()) {
        if (this.#relations.get(r.head)!.hasKey(k)) continue
        const env: DatalogBinding = new Map()
        if (!r.rule.head.args.every((a, i) => matchPattern(a, candidate[i]!, env, meter))) continue
        const proofs = evaluateRuleBody(r.rule.body, this.#relations, null, -1, hooks, meter, noPredicate, [env])
        if (proofs.length > 0) addFact(r.head, k, candidate)
      }
    }

    // Phase 3: semi-naive insertion seeded by lower-stratum inserts and negation retractions.
    for (const r of rules) {
      r.atomRels.forEach((rel, i) => {
        const add = relAdded.get(rel)
        if (add !== undefined && add.size > 0 && !plan.heads.has(rel)) {
          addBindings(r, pinned(r.rule.body, this.#relations, i, rel, add))
        }
      })
      for (const n of r.negations) {
        const rem = relRemoved.get(n.rel)
        if (rem !== undefined && rem.size > 0) addBindings(r, pinned(n.insertBody, this.#relations, 0, n.rel, rem))
      }
    }
    while (insertFrontier.size > 0) {
      const wave = insertFrontier
      insertFrontier = new Map()
      for (const r of rules) {
        r.atomRels.forEach((rel, i) => {
          const w = wave.get(rel)
          if (w !== undefined && w.size > 0) addBindings(r, pinned(r.rule.body, this.#relations, i, rel, w))
        })
      }
    }

    // Exact net deltas for downstream strata and Prolly views.
    for (const h of plan.heads) {
      const after = this.#relations.get(h) ?? new TupleSet()
      const added = new TupleSet()
      const removed = new TupleSet()
      for (const [k, t] of overDeleted.get(h)?.keyedEntries() ?? []) if (!after.hasKey(k)) removed.addKeyed(k, t)
      for (const [k, t] of inserted.get(h)?.keyedEntries() ?? []) if (!(overDeleted.get(h)?.hasKey(k) ?? false)) added.addKeyed(k, t)
      if (added.size > 0) relAdded.set(h, added)
      if (removed.size > 0) relRemoved.set(h, removed)
    }
  }

  /**
   * Synchronously diff a complete base-fact map against current state and apply ONLY
   * the minimal `(inserts, retractions)` delta. Atomic (see `applyDeltaSync`).
   */
  syncBaseFactsSync(
    nextBaseFacts: Readonly<Record<string, readonly DatalogTuple[]>>,
    optionsOverride?: EvaluateOptions,
  ): ReferenceResult {
    this.#assertUsable()
    // Diff by raw values (no canonical encoding): O(input) map probes, encoding only the delta
    const next = new Map<string, ValueTrie>()
    for (const rel of this.#baseRelNames) {
      const trie = valueTrieOf(nextBaseFacts[rel] ?? [])
      if (trie === null) {
        next.clear()
        break
      }
      next.set(rel, trie)
    }
    if (next.size === this.#baseRelNames.size) {
      let prev = this.#syncShadow
      if (prev === null) {
        prev = new Map()
        for (const rel of this.#baseRelNames) {
          const trie = valueTrieOf(this.#rawBase.get(rel)?.sortedTuples() ?? [])
          if (trie === null) break
          prev.set(rel, trie)
        }
      }
      if (prev.size === this.#baseRelNames.size) {
        const inserts: Record<string, DatalogTuple[]> = {}
        const retractions: Record<string, DatalogTuple[]> = {}
        for (const [rel, trie] of next) {
          const before = prev.get(rel)!
          const toInsert = valueTrieMinus(trie, before)
          const toRetract = valueTrieMinus(before, trie)
          if (toInsert.length > 0) inserts[rel] = toInsert
          if (toRetract.length > 0) retractions[rel] = toRetract
        }
        this.applyDeltaSync({ inserts, retractions }, optionsOverride)
        this.#syncShadow = next
        return this.toReferenceResult()
      }
    }
    const inserts: Record<string, DatalogTuple[]> = {}
    const retractions: Record<string, DatalogTuple[]> = {}
    for (const rel of this.#baseRelNames) {
      const cur = this.#rawBase.get(rel)
      const incoming = nextBaseFacts[rel] ?? []
      const nextKeys = new Map<string, DatalogTuple>()
      for (const t of incoming) nextKeys.set(tupleKeyHex(t), t)
      const toRetract: DatalogTuple[] = []
      if (cur !== undefined) for (const [k, t] of cur.keyedEntries()) if (!nextKeys.has(k)) toRetract.push(t)
      const toInsert: DatalogTuple[] = []
      for (const [k, t] of nextKeys) if (!(cur?.hasKey(k) ?? false)) toInsert.push(t)
      if (toRetract.length > 0) retractions[rel] = toRetract
      if (toInsert.length > 0) inserts[rel] = toInsert
    }
    this.applyDeltaSync({ inserts, retractions }, optionsOverride)
    return this.toReferenceResult()
  }

  /**
   * Direct indexed lookup over the engine's live relations (O(1) hash-trie probe, maintaining
   * indexes incrementally across deltas without cloning any `TupleSet`). Valid until the next delta.
   */
  liveLookup(
    relation: string,
    arity: number,
    columns: readonly number[],
    values: readonly DatalogValue[],
  ): readonly DatalogTuple[] {
    this.#assertUsable()
    return this.#relations.get(relation)?.lookup(arity, columns, values).map(e => e[1]) ?? []
  }

  /** Snapshot current incremental relations, check results and last-apply usage as a `ReferenceResult`. */
  toReferenceResult(): ReferenceResult {
    this.#assertUsable()
    const relations = new Map<string, TupleSet>()
    const baseFacts = new Map<string, TupleSet>()
    const importedFacts = new Map<string, TupleSet>()
    const viewFacts = new Map<string, TupleSet>()
    // Results never mutate their sets: each one shares the copy of every relation unchanged since
    // the last snapshot, so a snapshot costs O(changed relations)
    const snap = (set: TupleSet): TupleSet => {
      const cached = this.#snapshots.get(set)
      if (cached !== undefined && cached.version === set.version) return cached.copy
      const copy = set.clone()
      this.#snapshots.set(set, { version: set.version, copy })
      return copy
    }
    for (const [rel, set] of this.#relations) {
      const copy = snap(set)
      relations.set(rel, copy)
      if (this.#headRels.has(rel)) {
        const seeds = this.#programFacts?.get(rel)
        if (seeds !== undefined) baseFacts.set(rel, snap(seeds))
      } else if (rel.startsWith('imported::')) importedFacts.set(rel, copy)
      else if (rel.startsWith('view::')) viewFacts.set(rel, copy)
      else baseFacts.set(rel, copy)
    }
    const schedule = this.#evaluateOptions.costSchedule ?? DATALOG_DEFAULT_COST_SCHEDULE
    return new ReferenceResult({
      analyzed: this.analyzed,
      relations,
      baseFacts,
      importedFacts,
      viewFacts,
      hooks: this.#evaluateOptions.hooks ?? {},
      schedule,
      usage: { ...this.#result.usage },
      totalFuel: this.#result.totalFuel,
      gcStats: { expiredTuples: 0, activeBuckets: {} },
      checks: this.#result.checks,
      usedPredicateProgram: this.#result.usedPredicateProgram,
    })
  }

  /**
   * Apply authorized base-relation inserts/retractions via Semi-Naive + DRed and incremental Prolly
   * commits. The relation maintenance is atomic; if the async Prolly commit then fails, the engine
   * is poisoned (`DatalogEnginePoisonedError` on every later call) and must be rebuilt.
   */
  async applyDelta(delta: ViewDeltaInput): Promise<readonly RelationDelta[]> {
    this.#assertUsable()
    await this.#ensureViewsInitialized()
    const { relAdded, relRemoved } = this.applyDeltaSync(delta)

    const emitted: RelationDelta[] = []
    try {
      // Incrementally update ONLY views whose relations had non-empty deltas (O(changed keys) Prolly commit).
      for (const [relName, view] of this.#views) {
        const addedMap = relAdded.get(relName)
        const removedMap = relRemoved.get(relName)
        const added = addedMap !== undefined ? [...addedMap.values()] : []
        const removed = removedMap !== undefined ? [...removedMap.values()] : []
        if (added.length === 0 && removed.length === 0) continue

        const touchedKeys = new Set<string>()
        for (const t of removed) {
          const tKey = tupleKeyHex(t)
          view.tuples.delete(tKey)
          const { keyHex } = encodeKeyForTuple(t, view.keyColumns)
          touchedKeys.add(keyHex)
          const bucket = view.buckets.get(keyHex)
          if (bucket !== undefined) bucket.byTupleKey.delete(tKey)
        }
        for (const t of added) {
          const tKey = tupleKeyHex(t)
          view.tuples.set(tKey, t)
          const { keyHex, keyBytes } = encodeKeyForTuple(t, view.keyColumns)
          touchedKeys.add(keyHex)
          const bucket = view.buckets.get(keyHex)
          if (bucket === undefined) {
            const byTupleKey = new Map<string, DatalogTuple>([[tKey, t]])
            view.buckets.set(keyHex, { keyBytes, valueBytes: new Uint8Array(0), tuples: [], byTupleKey })
          } else {
            bucket.byTupleKey.set(tKey, t)
          }
        }

        const mutations: ProllyMutation[] = []
        for (const keyHex of touchedKeys) {
          const prevBucket = view.buckets.get(keyHex)
          if (prevBucket === undefined) continue
          if (prevBucket.byTupleKey.size === 0) {
            view.buckets.delete(keyHex)
            mutations.push({ type: 'delete', key: prevBucket.keyBytes })
          } else {
            const nextBucket = finalizeBucket(prevBucket.keyBytes, prevBucket.byTupleKey)
            if (!bytesEqual(prevBucket.valueBytes, nextBucket.valueBytes)) {
              view.buckets.set(keyHex, nextBucket)
              mutations.push({ type: 'set', key: nextBucket.keyBytes, value: nextBucket.valueBytes })
            }
          }
        }

        if (mutations.length > 0 && this.#cas !== null) {
          view.root = await mutateProllyTree(this.#cas, view.root, mutations, { partition: this.#partition })
        }
        emitted.push({ relation: relName, root: view.root, added, removed })
      }
    } catch (err) {
      this.#poisoned = err
      throw err
    }

    // Listeners run after every view is consistent, so a throwing listener cannot tear state.
    for (const relDelta of emitted) {
      const listeners = this.#listeners.get(relDelta.relation)
      if (listeners !== undefined) for (const fn of listeners) fn(relDelta)
    }
    return emitted
  }

  /** Differential verification helper: checks every relation and check result against the `reference.ts` oracle. */
  verifyAgainstOracle(): { readonly ok: boolean; readonly mismatches: readonly string[] } {
    this.#assertUsable()
    const { maxFuel: _maxFuel, ...options } = this.#evaluateOptions
    const oracle = evaluateProgram(this.analyzed, { ...options, facts: this.#baseInput() })
    const mismatches: string[] = []
    const names = new Set<string>([...this.#relations.keys(), ...oracle.relationNames()])
    for (const relName of names) {
      const expected = oracle.query(relName)
      const current = this.#relations.get(relName)
      const expKeys = new Set(expected.map(tupleKeyHex))
      const size = current?.size ?? 0
      if (expKeys.size !== size || (current !== undefined && [...current.keyedEntries()].some(([k]) => !expKeys.has(k)))) {
        mismatches.push(relName)
      }
    }
    if (this.#initialized) {
      const got = this.#result.checks.map(c => c.passed)
      const want = oracle.checks.map(c => c.passed)
      if (got.length !== want.length || got.some((p, i) => p !== want[i])) mismatches.push('#checks')
    }
    return { ok: mismatches.length === 0, mismatches }
  }

  /** Create a lightweight rollback savepoint for staged transaction abort/rewind. */
  savepoint(): number {
    this.#assertUsable()
    const id = this.#nextSavepointId++
    const cloneSets = (m: ReadonlyMap<string, TupleSet>): Map<string, TupleSet> => {
      const out = new Map<string, TupleSet>()
      for (const [k, s] of m) out.set(k, s.clone())
      return out
    }
    const viewClone = new Map<string, { readonly root: string; readonly tuples: Map<string, DatalogTuple>; readonly buckets: Map<string, BucketEntry> }>()
    for (const [rel, view] of this.#views) {
      const bClone = new Map<string, BucketEntry>()
      for (const [k, b] of view.buckets) {
        bClone.set(k, { keyBytes: b.keyBytes, valueBytes: b.valueBytes, tuples: b.tuples.slice(), byTupleKey: new Map(b.byTupleKey) })
      }
      viewClone.set(rel, { root: view.root, tuples: new Map(view.tuples), buckets: bClone })
    }
    this.#savepoints.set(id, {
      relations: cloneSets(this.#relations),
      rawBase: cloneSets(this.#rawBase),
      scoped: cloneSets(this.#scoped),
      scopedSources: this.#scopedSources,
      evaluateOptions: this.#evaluateOptions,
      initialized: this.#initialized,
      result: this.#result,
      views: viewClone,
    })
    return id
  }

  /** Roll back all base, derived, and Prolly-view state to a prior `savepoint()` (also clears poisoning). */
  rollback(savepointId: number): void {
    const sp = this.#savepoints.get(savepointId)
    if (sp === undefined) throw new Error(`DATALOG_UNKNOWN_SAVEPOINT:${savepointId}`)
    const cloneSets = (m: ReadonlyMap<string, TupleSet>): Map<string, TupleSet> => {
      const out = new Map<string, TupleSet>()
      for (const [k, s] of m) out.set(k, s.clone())
      return out
    }
    this.#relations = cloneSets(sp.relations)
    this.#rawBase = cloneSets(sp.rawBase)
    this.#syncShadow = null
    this.#scoped = cloneSets(sp.scoped)
    this.#scopedSources = sp.scopedSources
    this.#evaluateOptions = sp.evaluateOptions
    this.#initialized = sp.initialized
    this.#result = sp.result
    for (const [rel, snap] of sp.views) {
      const view = this.#views.get(rel)
      if (view !== undefined) {
        view.root = snap.root
        view.tuples = new Map(snap.tuples)
        const bClone = new Map<string, BucketEntry>()
        for (const [k, b] of snap.buckets) {
          bClone.set(k, { keyBytes: b.keyBytes, valueBytes: b.valueBytes, tuples: b.tuples.slice(), byTupleKey: new Map(b.byTupleKey) })
        }
        view.buckets = bClone
      }
    }
    this.#poisoned = undefined
    for (const id of [...this.#savepoints.keys()]) {
      if (id >= savepointId) this.#savepoints.delete(id)
    }
  }

  /** Current tuples of a tracked relation (canonical order). */
  query(relation: string): readonly DatalogTuple[] {
    return this.#relations.get(relation)?.sortedTuples() ?? []
  }

  /** Current Prolly tree root for a committed relation view. */
  rootOf(relation: string): string | null {
    const view = this.#views.get(relation)
    return view !== undefined && view.root.length > 0 ? view.root : null
  }

  /** O(1) key bucket lookup in a committed relation view. */
  lookup(relation: string, key: string | Uint8Array): readonly DatalogTuple[] | undefined {
    const view = this.#views.get(relation)
    if (view === undefined) return undefined
    const keyBytes = typeof key === 'string' ? utf8(key) : key
    const bucket = view.buckets.get(bytesToHex(keyBytes))
    return bucket === undefined ? undefined : bucket.tuples
  }

  /** JSON-safe projection of `lookup()` for reducer sandboxes (`ctx.importLocalView`). */
  lookupJson(relation: string, key: string | Uint8Array): readonly (readonly unknown[])[] | undefined {
    const tuples = this.lookup(relation, key)
    if (tuples === undefined) return undefined
    return tuples.map(tuple => tuple.map(datalogValueToJson))
  }

  /** Range / prefix scan over an `order-keyed` Prolly relation view in O(limit + log N). */
  async scanRange(
    relation: string,
    options: {
      readonly prefix?: string | Uint8Array
      readonly start?: Uint8Array
      readonly end?: Uint8Array
      readonly limit?: number
    } = {},
  ): Promise<readonly { readonly key: Uint8Array; readonly value: Uint8Array; readonly valueHash: string }[]> {
    await this.#ensureViewsInitialized()
    const view = this.#views.get(relation)
    if (view === undefined) throw new Error(`DATALOG_UNKNOWN_VIEW:${relation}`)
    if (view.keyMode !== 'order-keyed') {
      throw new Error(`DATALOG_RANGE_REQUIRES_ORDER_KEYED:${relation}`)
    }
    const prefixBytes = options.prefix === undefined
      ? undefined
      : (typeof options.prefix === 'string' ? utf8(options.prefix) : options.prefix)
    const start = options.start ?? prefixBytes
    const end = options.end ?? (prefixBytes !== undefined ? nextPrefixUpperBound(prefixBytes) : undefined)
    const rangeOpts: ProllyRangeOptions = {
      ...(start !== undefined ? { start } : {}),
      ...(end !== undefined ? { end } : {}),
      ...(options.limit !== undefined ? { limit: options.limit } : {}),
      partition: this.#partition,
    }
    if (this.#cas === null) throw new Error('DATALOG_CAS_REQUIRED')
    return rangeProllyEntries(this.#cas, view.root, rangeOpts)
  }

  /** Produce a pure-JS selective-disclosure inclusion or absence proof for `key` against this relation's Prolly root. */
  async proveLookup(relation: string, key: string | Uint8Array): Promise<{ readonly root: string; readonly proof: ProllyProof }> {
    await this.#ensureViewsInitialized()
    const view = this.#views.get(relation)
    if (view === undefined) throw new Error(`DATALOG_UNKNOWN_VIEW:${relation}`)
    const keyBytes = typeof key === 'string' ? utf8(key) : key
    if (this.#cas === null) throw new Error('DATALOG_CAS_REQUIRED')
    const proof = await proveProllyLookup(this.#cas, view.root, keyBytes, { partition: this.#partition })
    return { root: view.root, proof }
  }

  /** Verify a lookup proof produced by `proveLookup` without SQLite or any VM. */
  verifyLookupProof(root: string, proof: ProllyProof, options?: VerifyProllyProofOptions): boolean {
    return verifyProllyProof(root, proof, options).valid
  }

  /** Subscribe to exact incremental `(+added, -removed)` deltas for a tracked relation. */
  subscribe(relation: string, listener: RelationDeltaListener): () => void {
    let set = this.#listeners.get(relation)
    if (set === undefined) {
      set = new Set()
      this.#listeners.set(relation, set)
    }
    set.add(listener)
    return () => { set.delete(listener) }
  }
}
