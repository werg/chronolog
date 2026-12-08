import {
  bytesToHex,
  encodeCanonicalCbor,
  utf8,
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
import type { BodyLiteral, DatalogProgram, Expr, RuleStmt } from './parser.js'
import { parseProgram } from './parser.js'
import {
  evaluateProgram,
  ReferenceResult,
  type EvaluateOptions,
} from './reference.js'
import { analyzeProgram, type AnalyzedProgram, type Stratum } from './stratify.js'
import {
  compareValues,
  encodeTuple,
  tupleKeyHex,
  valueToCbor,
  type DatalogTuple,
  type DatalogValue,
} from './values.js'

function equalValues(a: DatalogValue, b: DatalogValue): boolean {
  return compareValues(a, b) === 0
}
import type { ProllyCasStore } from './prolly-commit.js'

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
      for (const k of keys) out[k] = datalogValueToJson(value.fields.get(k)!)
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
  readonly allRelations: Map<string, Map<string, DatalogTuple>>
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
// True Semi-Naive + DRed (Delete & Rederive) Incremental Stratum Evaluator
// ---------------------------------------------------------------------------

type Env = Map<string, DatalogValue>

function isSimpleExpr(expr: Expr): boolean {
  return expr.kind === 'var' || expr.kind === 'wildcard' || expr.kind === 'literal'
}

function isIncrementalStratum(stratum: Stratum): boolean {
  if (stratum.rules.length === 0) return false
  for (const { rule } of stratum.rules) {
    if (!rule.head.args.every(isSimpleExpr)) return false
    for (const lit of rule.body) {
      if (lit.kind === 'atom') {
        if (lit.atom.kind !== 'rel' || !lit.atom.args.every(isSimpleExpr)) return false
      } else if (lit.kind === 'not') {
        if (lit.atom.kind !== 'rel' || !lit.atom.args.every(isSimpleExpr)) return false
      } else if (lit.kind === 'compare') {
        if (!isSimpleExpr(lit.left) || !isSimpleExpr(lit.right)) return false
      } else {
        return false
      }
    }
  }
  return true
}

function evalSimpleExpr(expr: Expr, env: Env): DatalogValue | null {
  if (expr.kind === 'literal') return expr.value
  if (expr.kind === 'var') return env.get(expr.name) ?? null
  return null
}

function matchTupleToArgs(args: readonly Expr[], tuple: DatalogTuple, env: Env): Env | null {
  if (args.length !== tuple.length) return null
  let next: Env | null = null
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!
    const val = tuple[i]!
    if (arg.kind === 'wildcard') continue
    if (arg.kind === 'literal') {
      if (!equalValues(arg.value, val)) return null
    } else if (arg.kind === 'var') {
      if (arg.name.startsWith('_')) continue
      const existing = (next ?? env).get(arg.name)
      if (existing !== undefined) {
        if (!equalValues(existing, val)) return null
      } else {
        next ??= new Map(env)
        next.set(arg.name, val)
      }
    } else {
      return null
    }
  }
  return next ?? env
}

function evalCompare(op: string, l: DatalogValue, r: DatalogValue): boolean {
  const cmp = compareValues(l, r)
  switch (op) {
    case '==':
    case '=': return equalValues(l, r)
    case '!=': return !equalValues(l, r)
    case '<': return cmp < 0
    case '<=': return cmp <= 0
    case '>': return cmp > 0
    case '>=': return cmp >= 0
    default: return false
  }
}

function checkNegsAndCompares(
  negs: readonly { readonly predicate: string; readonly args: readonly Expr[] }[],
  compares: readonly Extract<BodyLiteral, { kind: 'compare' }>[],
  relState: ReadonlyMap<string, ReadonlyMap<string, DatalogTuple>>,
  env: Env,
): boolean {
  for (const c of compares) {
    const lv = evalSimpleExpr(c.left, env)
    const rv = evalSimpleExpr(c.right, env)
    if (lv === null || rv === null || !evalCompare(c.op, lv, rv)) return false
  }
  for (const neg of negs) {
    const rel = relState.get(neg.predicate)
    if (rel === undefined) continue
    for (const tuple of rel.values()) {
      if (matchTupleToArgs(neg.args, tuple, env) !== null) return false
    }
  }
  return true
}

function buildHeadTuple(rule: RuleStmt, env: Env): DatalogTuple | null {
  const out: DatalogValue[] = []
  for (const arg of rule.head.args) {
    const v = evalSimpleExpr(arg, env)
    if (v === null) return null
    out.push(v)
  }
  return out
}

interface ParsedRule {
  readonly rule: RuleStmt
  readonly pos: readonly { readonly predicate: string; readonly args: readonly Expr[] }[]
  readonly neg: readonly { readonly predicate: string; readonly args: readonly Expr[] }[]
  readonly cmp: readonly Extract<BodyLiteral, { kind: 'compare' }>[]
}

function parseSimpleRule(rule: RuleStmt): ParsedRule {
  const pos: { predicate: string; args: readonly Expr[] }[] = []
  const neg: { predicate: string; args: readonly Expr[] }[] = []
  const cmp: Extract<BodyLiteral, { kind: 'compare' }>[] = []
  for (const lit of rule.body) {
    if (lit.kind === 'atom' && lit.atom.kind === 'rel') pos.push({ predicate: lit.atom.predicate, args: lit.atom.args })
    else if (lit.kind === 'not' && lit.atom.kind === 'rel') neg.push({ predicate: lit.atom.predicate, args: lit.atom.args })
    else if (lit.kind === 'compare') cmp.push(lit)
  }
  return { rule, pos, neg, cmp }
}

/**
 * Evaluate a single rule with one positive atom pinned to `deltaTuples` (semi-naive delta join),
 * or full join when `deltaPosIndex === -1`.
 */
function evalRuleJoin(
  pr: ParsedRule,
  relState: ReadonlyMap<string, ReadonlyMap<string, DatalogTuple>>,
  deltaPosIndex: number,
  deltaTuples: readonly DatalogTuple[] | null,
  initialEnv: Env,
  emit: (tuple: DatalogTuple) => void,
): void {
  const step = (idx: number, env: Env): void => {
    if (idx === pr.pos.length) {
      if (checkNegsAndCompares(pr.neg, pr.cmp, relState, env)) {
        const head = buildHeadTuple(pr.rule, env)
        if (head !== null) emit(head)
      }
      return
    }
    const atom = pr.pos[idx]!
    const source: Iterable<DatalogTuple> = idx === deltaPosIndex && deltaTuples !== null
      ? deltaTuples
      : (relState.get(atom.predicate)?.values() ?? [])
    for (const tuple of source) {
      const nextEnv = matchTupleToArgs(atom.args, tuple, env)
      if (nextEnv !== null) step(idx + 1, nextEnv)
    }
  }
  step(0, initialEnv)
}

/**
 * Portable, zero-SQLite incremental Datalog + Prolly-tree view engine.
 *
 * - Runs **true stratum-by-stratum dirty tracking + Semi-Naive + DRed (Delete & Rederive)**
 *   on standard Horn / stratified-negation / comparison strata (skipping untouched strata completely)
 * - Falls back cleanly to `evaluateProgram` for aggregates/rank/builtins or custom accelerators
 * - Maintains **O(1) key bucket indexes** and updates Prolly trees via O(k log N) `mutateProllyTree`
 * - Enforces strict base-vs-derived write protection (`DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN`)
 * - Supports atomic `savepoint()` / `rollback()`, `order-keyed` prefix scans, and pure-JS proofs
 */
export class IncrementalDatalogViews {
  readonly analyzed: AnalyzedProgram
  readonly #cas: ProllyCasStore | null
  readonly #partition: CasPartition
  #evaluateOptions: EvaluateOptions
  readonly #customEvaluator: IncrementalDatalogViewsOptions['customEvaluator']
  readonly #baseRelNames = new Set<string>()
  readonly #staticBaseFacts: Map<string, Set<string>>
  readonly #allRelations = new Map<string, Map<string, DatalogTuple>>()
  readonly #views = new Map<string, RelationRuntimeState>()
  readonly #listeners = new Map<string, Set<RelationDeltaListener>>()
  readonly #savepoints = new Map<number, SavepointState>()
  readonly #stratumMeta: readonly {
    readonly stratum: Stratum
    readonly incremental: boolean
    readonly parsedRules: readonly ParsedRule[]
    readonly deps: ReadonlySet<string>
    readonly headSet: ReadonlySet<string>
  }[]
  #nextSavepointId = 1
  #initialized = false
  #seededStatic = false
  #stats = { incrementalStrata: 0, skippedStrata: 0, fullFallbackStrata: 0 }

  constructor(
    program: string | DatalogProgram | AnalyzedProgram,
    options: IncrementalDatalogViewsOptions,
  ) {
    const parsed = typeof program === 'string'
      ? parseProgram(program)
      : ('program' in program ? program : program)
    this.analyzed = 'program' in parsed ? parsed : analyzeProgram(parsed)
    this.#cas = options.cas ?? null
    this.#partition = options.partition ?? 'public'
    this.#evaluateOptions = options.evaluateOptions ?? {}
    this.#customEvaluator = options.customEvaluator
    this.#staticBaseFacts = new Map()

    for (const [name, info] of this.analyzed.relations) {
      this.#allRelations.set(name, new Map())
      if (info.role === 'base') {
        this.#baseRelNames.add(name)
      }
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

    // Seed any static ground facts declared directly in the Datalog program
    for (const factStmt of this.analyzed.program.facts) {
      if (factStmt.args.every(a => a.kind === 'literal')) {
        const tuple = factStmt.args.map(a => a.kind === 'literal' ? a.value : ({ kind: 'null' } as const))
        const rel = this.#allRelations.get(factStmt.predicate)
        if (rel !== undefined) {
          const k = tupleKeyHex(tuple)
          rel.set(k, tuple)
          let stat = this.#staticBaseFacts.get(factStmt.predicate)
          if (stat === undefined) { stat = new Set(); this.#staticBaseFacts.set(factStmt.predicate, stat) }
          stat.add(k)
        }
      }
    }

    this.#stratumMeta = this.analyzed.strata.map(stratum => {
      const incremental = isIncrementalStratum(stratum)
      const parsedRules = incremental ? stratum.rules.map(r => parseSimpleRule(r.rule)) : []
      const deps = new Set<string>()
      const headSet = new Set<string>(stratum.relations)
      for (const { rule } of stratum.rules) {
        for (const lit of rule.body) {
          if ((lit.kind === 'atom' || lit.kind === 'not') && lit.atom.kind === 'rel') {
            deps.add(lit.atom.predicate)
          }
        }
      }
      return { stratum, incremental, parsedRules, deps, headSet }
    })
  }

  get stats(): IncrementalDatalogStats {
    return { ...this.#stats }
  }

  async #ensureInitialized(): Promise<void> {
    if (this.#initialized) return
    if (this.#cas !== null) {
      for (const view of this.#views.values()) {
        view.root = await createEmptyProllyTree(this.#cas, {
          keyMode: view.keyMode,
          domain: view.domain,
          partition: this.#partition,
        })
      }
    }
    this.#initialized = true
  }

  /**
   * Synchronously apply base-relation inserts/retractions through true Semi-Naive + DRed
   * stratum maintenance without touching async Prolly CAS storage.
   */
  applyDeltaSync(
    delta: ViewDeltaInput,
    optionsOverride?: EvaluateOptions,
  ): {
    readonly relAdded: Map<string, Map<string, DatalogTuple>>
    readonly relRemoved: Map<string, Map<string, DatalogTuple>>
  } {
    if (optionsOverride !== undefined) {
      this.#evaluateOptions = optionsOverride
    }

    for (const rel of Object.keys(delta.inserts ?? {})) {
      if (!this.#baseRelNames.has(rel)) {
        throw new Error(`DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN:${rel}`)
      }
    }
    for (const rel of Object.keys(delta.retractions ?? {})) {
      if (!this.#baseRelNames.has(rel)) {
        throw new Error(`DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN:${rel}`)
      }
    }

    const relAdded = new Map<string, Map<string, DatalogTuple>>()
    const relRemoved = new Map<string, Map<string, DatalogTuple>>()
    const markAdded = (rel: string, k: string, t: DatalogTuple) => {
      let m = relAdded.get(rel); if (m === undefined) { m = new Map(); relAdded.set(rel, m) }
      m.set(k, t)
    }
    const markRemoved = (rel: string, k: string, t: DatalogTuple) => {
      let m = relRemoved.get(rel); if (m === undefined) { m = new Map(); relRemoved.set(rel, m) }
      m.set(k, t)
    }

    for (const [rel, tuples] of Object.entries(delta.retractions ?? {})) {
      const map = this.#allRelations.get(rel)!
      const stat = this.#staticBaseFacts.get(rel)
      for (const tuple of tuples) {
        const k = tupleKeyHex(tuple)
        if (stat?.has(k)) continue
        if (map.delete(k)) markRemoved(rel, k, tuple)
      }
    }
    for (const [rel, tuples] of Object.entries(delta.inserts ?? {})) {
      const map = this.#allRelations.get(rel)!
      for (const tuple of tuples) {
        const k = tupleKeyHex(tuple)
        const wasRemoved = relRemoved.get(rel)?.delete(k) ?? false
        if (!map.has(k)) {
          map.set(k, tuple)
          if (!wasRemoved) markAdded(rel, k, tuple)
        }
      }
    }

    if (!this.#seededStatic) {
      this.#seededStatic = true
      for (const [rel, keys] of this.#staticBaseFacts) {
        const map = this.#allRelations.get(rel)!
        for (const k of keys) {
          const t = map.get(k)
          if (t !== undefined) markAdded(rel, k, t)
        }
      }
    }

    const runFullFallback = (): void => {
      this.#stats.fullFallbackStrata += 1
      const baseInput: Record<string, readonly DatalogTuple[]> = {}
      for (const rel of this.#baseRelNames) {
        baseInput[rel] = [...this.#allRelations.get(rel)!.values()]
      }
      const evalRes = this.#customEvaluator !== undefined
        ? this.#customEvaluator(this.analyzed, baseInput, this.#evaluateOptions)
        : evaluateProgram(this.analyzed, { ...this.#evaluateOptions, facts: baseInput })

      for (const [relName, currentMap] of this.#allRelations) {
        if (this.#baseRelNames.has(relName)) continue
        const nextTuples = evalRes.query(relName)
        const nextMap = new Map<string, DatalogTuple>()
        for (const t of nextTuples) nextMap.set(tupleKeyHex(t), t)
        for (const [k, t] of currentMap) {
          if (!nextMap.has(k)) markRemoved(relName, k, t)
        }
        for (const [k, t] of nextMap) {
          if (!currentMap.has(k)) markAdded(relName, k, t)
        }
        this.#allRelations.set(relName, nextMap)
      }
    }

    if (this.#customEvaluator !== undefined) {
      runFullFallback()
    } else {
      for (const meta of this.#stratumMeta) {
        if (meta.stratum.rules.length === 0) continue
        const anyDepChanged = [...meta.deps].some(
          d => (relAdded.get(d)?.size ?? 0) > 0 || (relRemoved.get(d)?.size ?? 0) > 0,
        )
        if (!anyDepChanged) {
          this.#stats.skippedStrata += 1
          continue
        }
        if (!meta.incremental) {
          runFullFallback()
          break
        }
        this.#stats.incrementalStrata += 1
        this.#maintainStratumDRed(meta, relAdded, relRemoved)
      }
    }

    return { relAdded, relRemoved }
  }

  /**
   * Synchronously diff a complete base-fact map against current state and apply ONLY
   * the minimal `(inserts, retractions)` delta via DRed.
   */
  syncBaseFactsSync(
    nextBaseFacts: Readonly<Record<string, readonly DatalogTuple[]>>,
    optionsOverride?: EvaluateOptions,
  ): ReferenceResult {
    const inserts: Record<string, DatalogTuple[]> = {}
    const retractions: Record<string, DatalogTuple[]> = {}
    for (const rel of this.#baseRelNames) {
      const cur = this.#allRelations.get(rel)!
      const stat = this.#staticBaseFacts.get(rel)
      const incoming = nextBaseFacts[rel] ?? []
      const nextKeys = new Map<string, DatalogTuple>()
      for (const t of incoming) nextKeys.set(tupleKeyHex(t), t)
      const toRetract: DatalogTuple[] = []
      for (const [k, t] of cur) {
        if (stat?.has(k)) continue
        if (!nextKeys.has(k)) toRetract.push(t)
      }
      const toInsert: DatalogTuple[] = []
      for (const [k, t] of nextKeys) {
        if (!cur.has(k)) toInsert.push(t)
      }
      if (toRetract.length > 0) retractions[rel] = toRetract
      if (toInsert.length > 0) inserts[rel] = toInsert
    }
    this.applyDeltaSync({ inserts, retractions }, optionsOverride)
    return this.toReferenceResult()
  }

  /** Snapshot current incremental relations as a `ReferenceResult`. */
  toReferenceResult(): ReferenceResult {
    return ReferenceResult.fromRelationMaps({
      analyzed: this.analyzed,
      relations: this.#allRelations,
      baseRelationNames: this.#baseRelNames,
      ...(this.#evaluateOptions.hooks !== undefined ? { hooks: this.#evaluateOptions.hooks } : {}),
    })
  }

  /** Apply authorized base-relation inserts/retractions via Semi-Naive + DRed and incremental Prolly commits. */
  async applyDelta(delta: ViewDeltaInput): Promise<readonly RelationDelta[]> {
    await this.#ensureInitialized()
    const { relAdded, relRemoved } = this.applyDeltaSync(delta)

    // Incrementally update ONLY views whose relations had non-empty deltas (O(changed keys) Prolly commit!)
    const emitted: RelationDelta[] = []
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

      const relDelta: RelationDelta = { relation: relName, root: view.root, added, removed }
      emitted.push(relDelta)
      const listeners = this.#listeners.get(relName)
      if (listeners !== undefined) {
        for (const fn of listeners) fn(relDelta)
      }
    }

    return emitted
  }

  /**
   * DRed (Delete & Rederive) + Semi-Naive fixpoint maintenance for one stratum.
   * Handles positive joins, recursive cycles, comparisons, and stratified negation!
   */
  #maintainStratumDRed(
    meta: {
      readonly parsedRules: readonly ParsedRule[]
      readonly headSet: ReadonlySet<string>
    },
    relAdded: Map<string, Map<string, DatalogTuple>>,
    relRemoved: Map<string, Map<string, DatalogTuple>>,
  ): void {
    // Snapshot pre-stratum derived state so we compute exact net deltas at the end
    const beforeStratum = new Map<string, Map<string, DatalogTuple>>()
    for (const h of meta.headSet) {
      beforeStratum.set(h, new Map(this.#allRelations.get(h)))
    }

    // Phase 1 (Over-deletion): find all tuples in this stratum whose derivation depended on a
    // retracted positive fact OR a newly inserted negated fact (stratified negation)!
    const overDeleted = new Map<string, Map<string, DatalogTuple>>()
    const deleteFrontier = new Map<string, Map<string, DatalogTuple>>()
    for (const h of meta.headSet) {
      overDeleted.set(h, new Map())
      deleteFrontier.set(h, new Map())
    }

    const queueOverDelete = (rel: string, tuple: DatalogTuple) => {
      const k = tupleKeyHex(tuple)
      const current = this.#allRelations.get(rel)!
      if (current.delete(k)) {
        overDeleted.get(rel)!.set(k, tuple)
        deleteFrontier.get(rel)!.set(k, tuple)
      }
    }

    // Seed over-deletions from lower-stratum retractions (positive atoms) and lower-stratum inserts (negated atoms)
    // Note: when checking deleted positive atoms, we join against the state including deleted tuples.
    const stateWithDeleted = new Map<string, Map<string, DatalogTuple>>()
    for (const [name, m] of this.#allRelations) {
      const combined = new Map(m)
      const rem = relRemoved.get(name)
      if (rem !== undefined) for (const [k, t] of rem) combined.set(k, t)
      stateWithDeleted.set(name, combined)
    }

    for (const pr of meta.parsedRules) {
      const headRel = pr.rule.head.predicate
      // Retracted positive deps -> over-delete matching head tuples
      for (let i = 0; i < pr.pos.length; i++) {
        const dep = pr.pos[i]!.predicate
        const rem = relRemoved.get(dep)
        if (rem !== undefined && rem.size > 0) {
          evalRuleJoin(pr, stateWithDeleted, i, [...rem.values()], new Map(), t => queueOverDelete(headRel, t))
        }
      }
      // Inserted negated deps -> over-delete head tuples whose negation now fails!
      for (const negAtom of pr.neg) {
        const addedNeg = relAdded.get(negAtom.predicate)
        if (addedNeg !== undefined && addedNeg.size > 0) {
          // Over-delete any currently present head tuple derivable while ignoring the negation
          for (const negTuple of addedNeg.values()) {
            const env0 = matchTupleToArgs(negAtom.args, negTuple, new Map())
            if (env0 !== null) {
              const noNegRule: ParsedRule = { ...pr, neg: [] }
              evalRuleJoin(noNegRule, stateWithDeleted, -1, null, env0, t => queueOverDelete(headRel, t))
            }
          }
        }
      }
    }

    // Propagate over-deletions recursively within this stratum to fixpoint
    for (;;) {
      let anyProp = false
      const wave = new Map<string, DatalogTuple[]>()
      for (const [h, m] of deleteFrontier) {
        if (m.size > 0) {
          wave.set(h, [...m.values()])
          m.clear()
          anyProp = true
        }
      }
      if (!anyProp) break
      for (const pr of meta.parsedRules) {
        const headRel = pr.rule.head.predicate
        for (let i = 0; i < pr.pos.length; i++) {
          const dep = pr.pos[i]!.predicate
          const w = wave.get(dep)
          if (w !== undefined && w.length > 0) {
            evalRuleJoin(pr, stateWithDeleted, i, w, new Map(), t => queueOverDelete(headRel, t))
          }
        }
      }
    }

    // Phase 2 (Rederivation): check every over-deleted tuple for an alternative valid proof
    // using ONLY surviving facts in `this.#allRelations`!
    const insertFrontier = new Map<string, Map<string, DatalogTuple>>()
    for (const h of meta.headSet) insertFrontier.set(h, new Map())

    const addFact = (rel: string, tuple: DatalogTuple) => {
      const k = tupleKeyHex(tuple)
      const current = this.#allRelations.get(rel)!
      if (!current.has(k)) {
        current.set(k, tuple)
        insertFrontier.get(rel)!.set(k, tuple)
      }
    }

    for (const pr of meta.parsedRules) {
      const headRel = pr.rule.head.predicate
      const deletedSet = overDeleted.get(headRel)!
      if (deletedSet.size === 0) continue
      for (const candidate of deletedSet.values()) {
        const env0 = matchTupleToArgs(pr.rule.head.args, candidate, new Map())
        if (env0 === null) continue
        let found = false
        evalRuleJoin(pr, this.#allRelations, -1, null, env0, t => {
          if (!found && tupleKeyHex(t) === tupleKeyHex(candidate)) {
            found = true
            addFact(headRel, candidate)
          }
        })
      }
    }

    // Phase 3 (Semi-Naive Insertion): seed from lower-stratum positive inserts and lower-stratum
    // negated retractions (which may now unblock derivations!), then iterate semi-naive to fixpoint.
    for (const pr of meta.parsedRules) {
      const headRel = pr.rule.head.predicate
      for (let i = 0; i < pr.pos.length; i++) {
        const dep = pr.pos[i]!.predicate
        const ins = relAdded.get(dep)
        if (ins !== undefined && ins.size > 0) {
          evalRuleJoin(pr, this.#allRelations, i, [...ins.values()], new Map(), t => addFact(headRel, t))
        }
      }
      for (const negAtom of pr.neg) {
        const remNeg = relRemoved.get(negAtom.predicate)
        if (remNeg !== undefined && remNeg.size > 0) {
          for (const remTuple of remNeg.values()) {
            const env0 = matchTupleToArgs(negAtom.args, remTuple, new Map())
            if (env0 !== null) {
              evalRuleJoin(pr, this.#allRelations, -1, null, env0, t => addFact(headRel, t))
            }
          }
        }
      }
    }

    // Semi-naive recursive fixpoint over `insertFrontier`
    for (;;) {
      let anyNew = false
      const wave = new Map<string, DatalogTuple[]>()
      for (const [h, m] of insertFrontier) {
        if (m.size > 0) {
          wave.set(h, [...m.values()])
          m.clear()
          anyNew = true
        }
      }
      if (!anyNew) break
      for (const pr of meta.parsedRules) {
        const headRel = pr.rule.head.predicate
        for (let i = 0; i < pr.pos.length; i++) {
          const dep = pr.pos[i]!.predicate
          const w = wave.get(dep)
          if (w !== undefined && w.length > 0) {
            evalRuleJoin(pr, this.#allRelations, i, w, new Map(), t => addFact(headRel, t))
          }
        }
      }
    }

    // Emit exact net deltas (`beforeStratum` -> `this.#allRelations`) for downstream strata & Prolly views
    for (const h of meta.headSet) {
      const before = beforeStratum.get(h)!
      const after = this.#allRelations.get(h)!
      for (const [k, t] of before) {
        if (!after.has(k)) {
          let m = relRemoved.get(h); if (m === undefined) { m = new Map(); relRemoved.set(h, m) }
          m.set(k, t)
        }
      }
      for (const [k, t] of after) {
        if (!before.has(k)) {
          let m = relAdded.get(h); if (m === undefined) { m = new Map(); relAdded.set(h, m) }
          m.set(k, t)
        }
      }
    }
  }

  /** Differential verification helper: checks every tracked relation against the `reference.ts` oracle. */
  verifyAgainstOracle(): { readonly ok: boolean; readonly mismatches: readonly string[] } {
    const baseInput: Record<string, readonly DatalogTuple[]> = {}
    for (const rel of this.#baseRelNames) {
      baseInput[rel] = [...this.#allRelations.get(rel)!.values()]
    }
    const oracle = evaluateProgram(this.analyzed, { ...this.#evaluateOptions, facts: baseInput })
    const mismatches: string[] = []
    for (const [relName, currentMap] of this.#allRelations) {
      const expected = oracle.query(relName)
      const expKeys = new Set(expected.map(tupleKeyHex))
      if (expKeys.size !== currentMap.size || [...currentMap.keys()].some(k => !expKeys.has(k))) {
        mismatches.push(relName)
      }
    }
    return { ok: mismatches.length === 0, mismatches }
  }

  /** Create a lightweight rollback savepoint for staged transaction abort/rewind. */
  savepoint(): number {
    const id = this.#nextSavepointId++
    const allClone = new Map<string, Map<string, DatalogTuple>>()
    for (const [rel, map] of this.#allRelations) allClone.set(rel, new Map(map))
    const viewClone = new Map<string, { readonly root: string; readonly tuples: Map<string, DatalogTuple>; readonly buckets: Map<string, BucketEntry> }>()
    for (const [rel, view] of this.#views) {
      const bClone = new Map<string, BucketEntry>()
      for (const [k, b] of view.buckets) {
        bClone.set(k, { keyBytes: b.keyBytes, valueBytes: b.valueBytes, tuples: b.tuples.slice(), byTupleKey: new Map(b.byTupleKey) })
      }
      viewClone.set(rel, { root: view.root, tuples: new Map(view.tuples), buckets: bClone })
    }
    this.#savepoints.set(id, { allRelations: allClone, views: viewClone })
    return id
  }

  /** Roll back all base, derived, and Prolly-view state to a prior `savepoint()`. */
  rollback(savepointId: number): void {
    const sp = this.#savepoints.get(savepointId)
    if (sp === undefined) throw new Error(`DATALOG_UNKNOWN_SAVEPOINT:${savepointId}`)
    for (const [rel, map] of sp.allRelations) {
      this.#allRelations.set(rel, new Map(map))
    }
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
    for (const id of [...this.#savepoints.keys()]) {
      if (id >= savepointId) this.#savepoints.delete(id)
    }
  }

  /** Current tuples of a tracked relation. */
  query(relation: string): readonly DatalogTuple[] {
    const rel = this.#allRelations.get(relation)
    return rel !== undefined ? [...rel.values()] : []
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
    await this.#ensureInitialized()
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
    await this.#ensureInitialized()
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
