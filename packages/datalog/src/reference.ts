import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'

import type {
  AggregateOp,
  Atom,
  BodyLiteral,
  BuiltinName,
  CheckStmt,
  CompareOp,
  DatalogProgram,
  EnforcementKind,
  Expr,
  ProofKeyMode,
  RuleStmt,
} from './parser.js'
import { atomRelationKey, parseProgram } from './parser.js'
import type { AnalyzedProgram, AnalyzeOptions, RelationInfo, ResolvedWindow, Stratum } from './stratify.js'
import { analyzeProgram, collectExprVars } from './stratify.js'
import type { DatalogTuple, DatalogValue } from './values.js'
import {
  compareOrderedValues,
  compareTuples,
  compareValues,
  computeBucket,
  computeHashKeyHex,
  encodeTuple,
  encodeValue,
  formatValue,
  getRecordField,
  tupleKeyHex,
  vBool,
  vBytes,
  vFloat,
  vInt,
  vRecord,
  vString,
  valuesEqual,
} from './values.js'

/** Fixed logical resource counters (REDESIGN.md §6.5). */
export interface DatalogUsageVector {
  wasmOps: number
  jsTicks: number
  sqlSteps: number
  pageReads: number
  pageWrites: number
  casBytes: number
  bytesHashed: number
  sigVerifies: number
}

export interface DatalogCostSchedule {
  readonly wasmOps: number
  readonly jsTicks: number
  readonly sqlSteps: number
  readonly pageReads: number
  readonly pageWrites: number
  readonly casBytes: number
  readonly bytesHashed: number
  readonly sigVerifies: number
}

export const DATALOG_DEFAULT_COST_SCHEDULE: Readonly<DatalogCostSchedule> = Object.freeze({
  wasmOps: 1,
  jsTicks: 1,
  sqlSteps: 2,
  pageReads: 5,
  pageWrites: 10,
  casBytes: 1,
  bytesHashed: 1,
  sigVerifies: 50,
})

export function createEmptyUsage(): DatalogUsageVector {
  return {
    wasmOps: 0,
    jsTicks: 0,
    sqlSteps: 0,
    pageReads: 0,
    pageWrites: 0,
    casBytes: 0,
    bytesHashed: 0,
    sigVerifies: 0,
  }
}

export function computeDatalogFuel(usage: Readonly<DatalogUsageVector>, schedule: Readonly<DatalogCostSchedule>): number {
  return (
    usage.wasmOps * schedule.wasmOps +
    usage.jsTicks * schedule.jsTicks +
    usage.sqlSteps * schedule.sqlSteps +
    usage.pageReads * schedule.pageReads +
    usage.pageWrites * schedule.pageWrites +
    usage.casBytes * schedule.casBytes +
    usage.bytesHashed * schedule.bytesHashed +
    usage.sigVerifies * schedule.sigVerifies
  )
}

export class FuelExhaustedError extends Error {
  readonly code = 'vm:fuel_exhausted' as const

  constructor(
    readonly usage: Readonly<DatalogUsageVector>,
    readonly fuelUsed: number,
    readonly maxFuel: number,
  ) {
    super(`Datalog fuel exhausted: used ${fuelUsed} > maxFuel ${maxFuel}`)
    this.name = 'FuelExhaustedError'
  }
}

/** Logical `UsageVector` meter shared by every JS evaluator (reference, incremental). */
export class FuelMeter {
  readonly usage: DatalogUsageVector = createEmptyUsage()
  private fuelUsed = 0

  constructor(
    private readonly schedule: Readonly<DatalogCostSchedule>,
    private readonly maxFuel: number | undefined,
  ) {}

  charge(kind: keyof DatalogUsageVector, amount = 1): void {
    if (amount <= 0) return
    this.usage[kind] += amount
    this.fuelUsed += amount * this.schedule[kind]
    if (this.maxFuel !== undefined && this.fuelUsed > this.maxFuel) {
      throw new FuelExhaustedError({ ...this.usage }, this.fuelUsed, this.maxFuel)
    }
  }

  get totalFuel(): number {
    return this.fuelUsed
  }

  snapshot(): DatalogUsageVector {
    return { ...this.usage }
  }
}

export interface EvaluatorHooks {
  readonly attests?: (
    issuer: DatalogValue,
    payload: DatalogValue,
    extraArgs: readonly DatalogValue[],
  ) => boolean
  readonly derives?: (derivation: DatalogValue, output: DatalogValue) => boolean
  readonly suiteCheck?: (suiteHash: DatalogValue, args: readonly DatalogValue[]) => boolean
  readonly predicate?: (
    programHash: DatalogValue,
    inputs: readonly DatalogValue[],
  ) => DatalogValue | boolean
}

export interface ImportedFactInput {
  readonly source: DatalogValue
  readonly predicate: string
  readonly tuple: DatalogTuple
}

export interface ViewFactInput {
  readonly domain: DatalogValue
  readonly predicate: string
  readonly tuple: DatalogTuple
}

export interface EvaluateOptions extends AnalyzeOptions {
  /** Additional base facts injected programmatically (predicate -> tuples). */
  readonly facts?: Readonly<Record<string, readonly DatalogTuple[]>>
  /** Imported relation facts from other logs at committed positions. */
  readonly imported?: readonly ImportedFactInput[]
  /** Lookup view facts exported by domain folds at committed cuts. */
  readonly views?: readonly ViewFactInput[]
  /** Hook implementations for `attests`, `derives`, `suite_check`, `predicate`. */
  readonly hooks?: EvaluatorHooks
  /** Current clock reading (ms) for tumbling-window bucket GC. */
  readonly currentTime?: bigint
  /** Optional window overrides (predicate -> ResolvedWindow). */
  readonly windowOverrides?: Readonly<Record<string, ResolvedWindow>>
  /** Maximum logical fuel budget; throws FuelExhaustedError when exceeded. */
  readonly maxFuel?: number
  /** Custom integer CostSchedule for logical UsageVector counters. */
  readonly costSchedule?: DatalogCostSchedule
}

export interface GcStats {
  readonly expiredTuples: number
  readonly activeBuckets: Readonly<Record<string, bigint>>
}

export interface CheckResult {
  readonly index: number
  readonly mode: 'if' | 'all' | 'reject'
  readonly label?: string
  readonly passed: boolean
}

export interface SupportingFact {
  readonly kind: 'base' | 'imported' | 'view'
  readonly relation: string
  readonly scope?: DatalogValue
  readonly tuple: DatalogTuple
  readonly keyHex: string
}

export interface NegatedAtomObligation {
  readonly relation: string
  readonly keyMode: ProofKeyMode
  readonly keyColumns: readonly number[]
  readonly keyValues: DatalogTuple
  readonly domainSep?: string
  readonly hashedKeyHex?: string
  readonly canonicalKeyHex: string
}

export interface VerifiedHookEvidence {
  readonly name: BuiltinName
  readonly args: DatalogTuple
  readonly negated: boolean
}

export type ProofNode =
  | {
      readonly kind: 'base' | 'imported' | 'view'
      readonly relation: string
      readonly scope?: DatalogValue
      readonly tuple: DatalogTuple
    }
  | {
      readonly kind: 'derived'
      readonly relation: string
      readonly tuple: DatalogTuple
      readonly ruleIndex: number
      readonly children: readonly ProofNode[]
      readonly negated: readonly NegatedAtomObligation[]
      readonly hooks: readonly VerifiedHookEvidence[]
    }

export interface ProvenanceProof {
  readonly goal: { readonly relation: string; readonly tuple: DatalogTuple }
  readonly supportingFacts: readonly SupportingFact[]
  readonly negatedAtoms: readonly NegatedAtomObligation[]
  readonly verifiedHooks: readonly VerifiedHookEvidence[]
  readonly enforcement: EnforcementKind
  readonly usedPredicateProgram: boolean
  readonly tree: ProofNode
}

export interface CanAnswer {
  readonly allowed: boolean
  readonly principal: DatalogValue
  readonly action: DatalogValue
  readonly resource: DatalogValue
  readonly enforcement: EnforcementKind
  readonly provenance: ProvenanceProof | null
  readonly usedPredicateProgram: boolean
}

type Binding = Map<string, DatalogValue>
/** One variable substitution produced by body evaluation. */
export type DatalogBinding = Binding

/** One index bucket: the tuples sharing the probed key columns, with a lazily sorted view. */
interface IndexBucket {
  readonly entries: Map<string, DatalogTuple>
  sorted: (readonly [string, DatalogTuple])[] | null
}

/** A trie level of a hash index: one map for string values (keyed by the string itself), one for the rest. */
interface IndexNode {
  readonly strings: Map<string, IndexNode | IndexBucket>
  readonly others: Map<string, IndexNode | IndexBucket>
}

const newIndexNode = (): IndexNode => ({ strings: new Map(), others: new Map() })

/** Index key of one value: strings by identity of their text, everything else by canonical encoding. */
function indexSlot(node: IndexNode, value: DatalogValue): [Map<string, IndexNode | IndexBucket>, string] {
  return value.kind === 'string' ? [node.strings, value.value] : [node.others, tupleKeyHex([value])]
}

function sortEntries(entries: Iterable<[string, DatalogTuple]>): (readonly [string, DatalogTuple])[] {
  const arr = Array.from(entries)
  arr.sort((a, b) => compareTuples(a[1], b[1]))
  return arr
}

/**
 * Pure canonical tuple set keyed by canonical tuple hex (stores zero provenance metadata), with lazily
 * built hash indexes on the column sets atoms probe (`lookup`). Every iteration is in canonical
 * tuple order, so evaluation never depends on insertion order.
 */
export class TupleSet {
  private readonly entries: Map<string, DatalogTuple>
  /** `arity:columns` -> index trie over those columns, maintained on every mutation once built. */
  private indexes: Map<string, { readonly columns: readonly number[]; readonly arity: number; readonly root: IndexNode }> | null = null
  private sortedAll: (readonly [string, DatalogTuple])[] | null = null
  private mutations = 0

  constructor(entries?: Map<string, DatalogTuple>) {
    this.entries = entries ?? new Map<string, DatalogTuple>()
  }

  get size(): number {
    return this.entries.size
  }

  /** Grows on every insertion or deletion: equal versions mean equal contents. */
  get version(): number {
    return this.mutations
  }


  has(tuple: DatalogTuple): boolean {
    return this.entries.has(tupleKeyHex(tuple))
  }

  hasKey(keyHex: string): boolean {
    return this.entries.has(keyHex)
  }

  add(tuple: DatalogTuple): { readonly added: boolean; readonly byteLength: number } {
    const encoded = encodeTuple(tuple)
    const key = bytesToHex(encoded)
    return { added: this.addKeyed(key, tuple), byteLength: encoded.length }
  }

  addKeyed(key: string, tuple: DatalogTuple): boolean {
    if (this.entries.has(key)) return false
    this.entries.set(key, tuple)
    this.mutations += 1
    this.sortedAll = null
    if (this.indexes !== null) {
      for (const index of this.indexes.values()) {
        if (tuple.length === index.arity) this.indexInsert(index.root, index.columns, key, tuple)
      }
    }
    return true
  }

  deleteKey(key: string): boolean {
    const tuple = this.entries.get(key)
    if (tuple === undefined) return false
    this.entries.delete(key)
    this.mutations += 1
    this.sortedAll = null
    if (this.indexes !== null) {
      for (const index of this.indexes.values()) {
        if (tuple.length !== index.arity) continue
        // Walk to the bucket, then drop it from its trie level once empty
        let node: IndexNode = index.root
        for (let i = 0; i < index.columns.length; i += 1) {
          const [map, k] = indexSlot(node, tuple[index.columns[i]!]!)
          const next = map.get(k)
          if (next === undefined) break
          if (i < index.columns.length - 1) {
            node = next as IndexNode
            continue
          }
          const bucket = next as IndexBucket
          bucket.entries.delete(key)
          bucket.sorted = null
          if (bucket.entries.size === 0) map.delete(k)
        }
      }
    }
    return true
  }

  getKey(key: string): DatalogTuple | undefined {
    return this.entries.get(key)
  }

  /** `(canonicalKeyHex, tuple)` pairs in insertion order. */
  keyedEntries(): IterableIterator<[string, DatalogTuple]> {
    return this.entries.entries()
  }

  /** Deterministic canonical iteration order. */
  sortedTuples(): DatalogTuple[] {
    return this.sortedEntries().map(e => e[1])
  }

  /** `(key, tuple)` pairs in canonical tuple order (a cached array: do not mutate). */
  sortedEntries(): readonly (readonly [string, DatalogTuple])[] {
    if (this.sortedAll === null) this.sortedAll = sortEntries(this.entries.entries())
    return this.sortedAll
  }

  /**
   * The tuples of arity `arity` whose `columns` hold `values` (`columns` ascending, non-empty), in
   * canonical tuple order: one hash-index probe. The index on `columns` is built on first use and
   * maintained from then on.
   */
  lookup(arity: number, columns: readonly number[], values: readonly DatalogValue[]): readonly (readonly [string, DatalogTuple])[] {
    const id = `${arity}:${columns.join(',')}`
    let index = this.indexes?.get(id)
    if (index === undefined) {
      index = { columns, arity, root: newIndexNode() }
      for (const [k, t] of this.entries) if (t.length === arity) this.indexInsert(index.root, columns, k, t)
      ;(this.indexes ??= new Map()).set(id, index)
    }
    let node: IndexNode | IndexBucket = index.root
    for (let i = 0; i < columns.length; i += 1) {
      const [map, k] = indexSlot(node as IndexNode, values[i]!)
      const next = map.get(k)
      if (next === undefined) return []
      node = next
    }
    const bucket = node as IndexBucket
    if (bucket.sorted === null) bucket.sorted = sortEntries(bucket.entries.entries())
    return bucket.sorted
  }

  private indexInsert(root: IndexNode, columns: readonly number[], key: string, tuple: DatalogTuple): void {
    let node: IndexNode = root
    for (let i = 0; i < columns.length; i += 1) {
      const [map, k] = indexSlot(node, tuple[columns[i]!]!)
      let next = map.get(k)
      if (next === undefined) {
        next = i === columns.length - 1 ? { entries: new Map(), sorted: null } : newIndexNode()
        map.set(k, next)
      }
      if (i < columns.length - 1) {
        node = next as IndexNode
        continue
      }
      const bucket = next as IndexBucket
      bucket.entries.set(key, tuple)
      bucket.sorted = null
    }
  }

  static fromTuples(tuples: Iterable<DatalogTuple>): TupleSet {
    const out = new TupleSet()
    for (const t of tuples) out.add(t)
    return out
  }

  clone(): TupleSet {
    const copy = new TupleSet(new Map(this.entries))
    copy.sortedAll = this.sortedAll
    return copy
  }

  subtract(other: TupleSet): TupleSet {
    const out = new TupleSet()
    for (const [k, v] of this.entries.entries()) {
      if (!other.hasKey(k)) out.entries.set(k, v)
    }
    return out
  }
}

function cloneBinding(b: Binding): Binding {
  return new Map(b)
}

function evalExpr(expr: Expr, binding: Binding, meter: FuelMeter): DatalogValue | null {
  meter.charge('jsTicks', 1)
  switch (expr.kind) {
    case 'literal':
      return expr.value
    case 'var':
      return binding.get(expr.name) ?? null
    case 'wildcard':
      return null
    case 'record': {
      const fields = new Map<string, DatalogValue>()
      for (const f of expr.fields) {
        const val = evalExpr(f.value, binding, meter)
        if (val === null) return null
        fields.set(f.key, val)
      }
      return vRecord(fields)
    }
    case 'tuple': {
      // Composite key/order value encoded as a deterministic canonical record `{ "0": e0, "1": e1, ... }`
      const fields = new Map<string, DatalogValue>()
      for (let i = 0; i < expr.elements.length; i += 1) {
        const val = evalExpr(expr.elements[i]!, binding, meter)
        if (val === null) return null
        fields.set(String(i).padStart(4, '0'), val)
      }
      return vRecord(fields)
    }
    case 'field': {
      const target = evalExpr(expr.target, binding, meter)
      if (target === null) return null
      return getRecordField(target, expr.field) ?? null
    }
    case 'bucket': {
      const timeVal = evalExpr(expr.time, binding, meter)
      const winVal = evalExpr(expr.windowMs, binding, meter)
      if (timeVal === null || winVal === null) return null
      if (timeVal.kind !== 'int' || winVal.kind !== 'int' || winVal.value <= 0n) return null
      return vInt(computeBucket(timeVal.value, winVal.value))
    }
    case 'unary': {
      const val = evalExpr(expr.operand, binding, meter)
      if (val === null) return null
      if (val.kind === 'int') return vInt(-val.value)
      if (val.kind === 'float') return vFloat(-val.value)
      return null
    }
    case 'binary': {
      const left = evalExpr(expr.left, binding, meter)
      const right = evalExpr(expr.right, binding, meter)
      if (left === null || right === null) return null
      if (left.kind === 'int' && right.kind === 'int') {
        switch (expr.op) {
          case '+': return vInt(left.value + right.value)
          case '-': return vInt(left.value - right.value)
          case '*': return vInt(left.value * right.value)
          case '/': return right.value === 0n ? null : vInt(left.value / right.value)
          case '%': return right.value === 0n ? null : vInt(left.value % right.value)
        }
      }
      if (left.kind === 'float' && right.kind === 'float') {
        let res: number
        switch (expr.op) {
          case '+': res = left.value + right.value; break
          case '-': res = left.value - right.value; break
          case '*': res = left.value * right.value; break
          case '/': if (right.value === 0) return null; res = left.value / right.value; break
          case '%': if (right.value === 0) return null; res = left.value % right.value; break
        }
        if (!Number.isFinite(res)) return null
        return vFloat(res)
      }
      return null
    }
    case 'call': {
      const args: DatalogValue[] = []
      for (const a of expr.args) {
        const v = evalExpr(a, binding, meter)
        if (v === null) return null
        args.push(v)
      }
      switch (expr.name) {
        case 'min_val': {
          if (args.length !== 2) return null
          const cmp = compareOrderedValues(args[0]!, args[1]!)
          if (cmp === null) return null
          return cmp <= 0 ? args[0]! : args[1]!
        }
        case 'max_val': {
          if (args.length !== 2) return null
          const cmp = compareOrderedValues(args[0]!, args[1]!)
          if (cmp === null) return null
          return cmp >= 0 ? args[0]! : args[1]!
        }
        case 'hash': {
          if (args.length !== 1) return null
          const bytes = encodeValue(args[0]!)
          meter.charge('bytesHashed', bytes.length)
          return vBytes(sha256Sync(bytes))
        }
        case 'len': {
          if (args.length !== 1) return null
          const target = args[0]!
          if (target.kind === 'string') return vInt(utf8(target.value).length)
          if (target.kind === 'bytes') return vInt(target.value.length)
          if (target.kind === 'record') return vInt(target.fields.size)
          return null
        }
        case 'concat': {
          let out = ''
          for (const a of args) {
            if (a.kind !== 'string') return null
            out += a.value
          }
          return vString(out)
        }
      }
    }
  }
}

function evalCompare(op: CompareOp, left: DatalogValue, right: DatalogValue): boolean {
  if (op === '==') return valuesEqual(left, right)
  if (op === '!=') return !valuesEqual(left, right)
  const cmp = compareOrderedValues(left, right)
  if (cmp === null) return false
  switch (op) {
    case '<': return cmp < 0
    case '<=': return cmp <= 0
    case '>': return cmp > 0
    case '>=': return cmp >= 0
  }
}

function matchExpr(
  pattern: Expr,
  value: DatalogValue,
  binding: Binding,
  meter: FuelMeter,
): boolean {
  meter.charge('jsTicks', 1)
  if (pattern.kind === 'wildcard') return true
  if (pattern.kind === 'var') {
    const existing = binding.get(pattern.name)
    if (existing === undefined) {
      binding.set(pattern.name, value)
      return true
    }
    return valuesEqual(existing, value)
  }
  if (pattern.kind === 'record') {
    if (value.kind !== 'record') return false
    if (value.fields.size !== pattern.fields.length) return false
    for (const f of pattern.fields) {
      const actual = value.fields.get(f.key)
      if (actual === undefined) return false
      if (!matchExpr(f.value, actual, binding, meter)) return false
    }
    return true
  }
  const evaluated = evalExpr(pattern, binding, meter)
  if (evaluated === null) return false
  return valuesEqual(evaluated, value)
}

function fullAtomTuple(atom: Atom, binding: Binding, meter: FuelMeter): DatalogTuple | null {
  const out: DatalogValue[] = []
  if (atom.kind === 'imported') {
    const s = evalExpr(atom.source, binding, meter)
    if (s === null) return null
    out.push(s)
  } else if (atom.kind === 'view') {
    const d = evalExpr(atom.domain, binding, meter)
    if (d === null) return null
    out.push(d)
  }
  for (const a of atom.args) {
    const v = evalExpr(a, binding, meter)
    if (v === null) return null
    out.push(v)
  }
  return out
}

/** A pattern argument that never needs another atom's bindings: a variable, wildcard or literal. */
const isPlainPattern = (e: Expr): boolean => e.kind === 'var' || e.kind === 'wildcard' || e.kind === 'literal'

function atomPatternArgs(atom: Atom): readonly Expr[] {
  if (atom.kind === 'imported') return [atom.source, ...atom.args]
  if (atom.kind === 'view') return [atom.domain, ...atom.args]
  return atom.args
}

function isLiteralReady(lit: BodyLiteral, boundVars: ReadonlySet<string>): boolean {
  const allBound = (e: Expr): boolean => {
    const vs = new Set<string>()
    collectExprVars(e, vs)
    for (const v of vs) {
      if (!boundVars.has(v)) return false
    }
    return true
  }

  switch (lit.kind) {
    case 'atom':
      return true
    case 'not':
      return atomPatternArgs(lit.atom).every(allBound)
    case 'bind':
      return allBound(lit.expr)
    case 'compare': {
      if (lit.op === '==') {
        if (lit.left.kind === 'var' && !boundVars.has(lit.left.name) && allBound(lit.right)) return true
        if (lit.right.kind === 'var' && !boundVars.has(lit.right.name) && allBound(lit.left)) return true
      }
      return allBound(lit.left) && allBound(lit.right)
    }
    case 'aggregate': {
      // Ready when all outer-referenced vars are bound (approximated: wait until all positive atoms are evaluated first).
      if (lit.compare !== undefined && !allBound(lit.compare.rhs)) return false
      return true
    }
    case 'rank':
      return true
    case 'builtin': {
      if (!lit.negated && lit.name === 'field' && lit.args.length === 3 && lit.args[2]!.kind === 'var') {
        return allBound(lit.args[0]!) && allBound(lit.args[1]!)
      }
      if (!lit.negated && lit.name === 'predicate' && lit.args.length >= 3) {
        const last = lit.args[lit.args.length - 1]!
        if (last.kind === 'var') {
          return lit.args.slice(0, -1).every(allBound)
        }
      }
      return lit.args.every(allBound)
    }
  }
}

export class ReferenceResult {
  readonly analyzed: AnalyzedProgram
  readonly usage: DatalogUsageVector
  readonly totalFuel: number
  readonly gcStats: GcStats
  readonly checks: readonly CheckResult[]
  readonly allChecksPassed: boolean
  readonly usedPredicateProgram: boolean

  private readonly relations: ReadonlyMap<string, TupleSet>
  private readonly baseFacts: ReadonlyMap<string, TupleSet>
  private readonly importedFacts: ReadonlyMap<string, TupleSet>
  private readonly viewFacts: ReadonlyMap<string, TupleSet>
  private readonly hooks: EvaluatorHooks
  private readonly schedule: Readonly<DatalogCostSchedule>

  constructor(params: {
    analyzed: AnalyzedProgram
    relations: ReadonlyMap<string, TupleSet>
    baseFacts: ReadonlyMap<string, TupleSet>
    importedFacts: ReadonlyMap<string, TupleSet>
    viewFacts: ReadonlyMap<string, TupleSet>
    hooks: EvaluatorHooks
    schedule: Readonly<DatalogCostSchedule>
    usage: DatalogUsageVector
    totalFuel: number
    gcStats: GcStats
    checks: readonly CheckResult[]
    usedPredicateProgram: boolean
  }) {
    this.analyzed = params.analyzed
    this.relations = params.relations
    this.baseFacts = params.baseFacts
    this.importedFacts = params.importedFacts
    this.viewFacts = params.viewFacts
    this.hooks = params.hooks
    this.schedule = params.schedule
    this.usage = params.usage
    this.totalFuel = params.totalFuel
    this.gcStats = params.gcStats
    this.checks = params.checks
    this.allChecksPassed = params.checks.every(c => c.passed)
    this.usedPredicateProgram = params.usedPredicateProgram
  }

  /**
   * Construct a real `ReferenceResult` directly from already-evaluated relation tuple maps (e.g. an
   * incremental DRed engine). The program's `check` / `reject` statements are evaluated against
   * `relations` here, so a maintained result never silently drops a failing check.
   */
  static fromRelationMaps(params: {
    readonly analyzed: AnalyzedProgram
    readonly relations: ReadonlyMap<string, ReadonlyMap<string, DatalogTuple> | TupleSet>
    readonly baseRelationNames: ReadonlySet<string>
    readonly hooks?: EvaluatorHooks
    readonly usage?: DatalogUsageVector
    readonly costSchedule?: DatalogCostSchedule
  }): ReferenceResult {
    const rels = new Map<string, TupleSet>()
    const bases = new Map<string, TupleSet>()
    for (const [name, map] of params.relations) {
      const ts = map instanceof TupleSet ? map.clone() : TupleSet.fromTuples(map.values())
      rels.set(name, ts)
      if (params.baseRelationNames.has(name)) bases.set(name, ts.clone())
    }
    const schedule = params.costSchedule ?? DATALOG_DEFAULT_COST_SCHEDULE
    const hooks = params.hooks ?? {}
    const meter = new FuelMeter(schedule, undefined)
    if (params.usage !== undefined) {
      for (const k of Object.keys(params.usage) as (keyof DatalogUsageVector)[]) meter.charge(k, params.usage[k])
    }
    let usedPredicateProgram = false
    const checks = evaluateChecks(params.analyzed, rels, hooks, meter, () => {
      usedPredicateProgram = true
    })
    return new ReferenceResult({
      analyzed: params.analyzed,
      relations: rels,
      baseFacts: bases,
      importedFacts: new Map(),
      viewFacts: new Map(),
      hooks,
      schedule,
      usage: meter.snapshot(),
      totalFuel: meter.totalFuel,
      gcStats: { expiredTuples: 0, activeBuckets: {} },
      checks,
      usedPredicateProgram,
    })
  }

  /** Returns all tuples in `relation` in deterministic canonical order. */
  query(relation: string): readonly DatalogTuple[] {
    return this.relations.get(relation)?.sortedTuples() ?? []
  }

  /**
   * The tuples of `relation` with `arity` whose `columns` equal `values`, in canonical order. The
   * index over those columns is built on first use and kept with this result.
   */
  lookup(relation: string, arity: number, columns: readonly number[], values: readonly DatalogValue[]): readonly DatalogTuple[] {
    return this.relations.get(relation)?.lookup(arity, columns, values).map(e => e[1]) ?? []
  }

  /** Returns true iff exact tuple is in `relation`. */
  contains(relation: string, tuple: DatalogTuple): boolean {
    return this.relations.get(relation)?.has(tuple) ?? false
  }

  /**
   * The tuples of `relation` this result holds and `previous` does not (`added`), and the reverse
   * (`removed`), each in canonical order. Two snapshots of an incremental evaluation share the set
   * of a relation that did not change: then nothing is compared. Otherwise it costs one membership
   * probe per tuple of each side.
   */
  relationChanges(relation: string, previous: ReferenceResult): { readonly added: DatalogTuple[]; readonly removed: DatalogTuple[] } {
    const now = this.relations.get(relation)
    const before = previous.relations.get(relation)
    if (now === before) return { added: [], removed: [] }
    const diff = (from: TupleSet | undefined, against: TupleSet | undefined): DatalogTuple[] => {
      const out: [string, DatalogTuple][] = []
      for (const [key, tuple] of from?.keyedEntries() ?? []) if (against?.hasKey(key) !== true) out.push([key, tuple])
      return sortEntries(out).map(e => e[1])
    }
    return { added: diff(now, before), removed: diff(before, now) }
  }

  /** Returns all relation names with at least one tuple. */
  relationNames(): readonly string[] {
    return Array.from(this.relations.keys()).sort()
  }

  /**
   * Standard `can(principal, action, resource)` query with enforcement kind
   * and on-demand minimal provenance proof (REDESIGN.md §5.3).
   */
  queryCan(principal: DatalogValue, action: DatalogValue, resource: DatalogValue): CanAnswer {
    const tuple: DatalogTuple = [principal, action, resource]
    const relInfo = this.analyzed.relations.get('can')
    const defaultEnf: EnforcementKind = relInfo?.enforcement ?? 'cryptographic'
    if (!this.contains('can', tuple)) {
      return {
        allowed: false,
        principal,
        action,
        resource,
        enforcement: defaultEnf,
        provenance: null,
        usedPredicateProgram: false,
      }
    }
    const proof = this.prove('can', tuple)
    return {
      allowed: true,
      principal,
      action,
      resource,
      enforcement: proof?.enforcement ?? defaultEnf,
      provenance: proof,
      usedPredicateProgram: proof?.usedPredicateProgram ?? false,
    }
  }

  /**
   * On-demand top-down provenance proof search (REDESIGN.md §5.2 & §5.4).
   * Reconstructs the minimal deterministic supporting base facts + exact-key
   * negated atom obligations directly from materialized relations without
   * storing provenance columns in relation state.
   */
  prove(relation: string, tuple: DatalogTuple): ProvenanceProof | null {
    if (!this.contains(relation, tuple)) return null
    const meter = new FuelMeter(this.schedule, undefined)
    const visiting = new Set<string>()
    const candidate = this.searchProof(relation, tuple, visiting, meter)
    if (candidate === null) return null

    const factsMap = new Map<string, SupportingFact>()
    const negMap = new Map<string, NegatedAtomObligation>()
    const hookMap = new Map<string, VerifiedHookEvidence>()
    let usedPred = false
    let enforcement: EnforcementKind =
      this.analyzed.relations.get(relation)?.enforcement ?? 'cryptographic'

    const collect = (node: ProofNode): void => {
      const info = this.analyzed.relations.get(node.relation)
      if (info?.enforcement === 'service') enforcement = 'service'

      if (node.kind !== 'derived') {
        const fullKey = `${node.kind}:${node.relation}:${tupleKeyHex(node.scope !== undefined ? [node.scope, ...node.tuple] : node.tuple)}`
        if (!factsMap.has(fullKey)) {
          factsMap.set(fullKey, {
            kind: node.kind,
            relation: node.relation,
            tuple: node.tuple,
            keyHex: tupleKeyHex(node.tuple),
            ...(node.scope !== undefined ? { scope: node.scope } : {}),
          })
        }
        return
      }

      const rule = this.analyzed.program.rules[node.ruleIndex]
      if (rule?.enforcement === 'service') enforcement = 'service'

      for (const neg of node.negated) {
        const nk = `${neg.relation}:${neg.keyMode}:${neg.canonicalKeyHex}`
        if (!negMap.has(nk)) negMap.set(nk, neg)
      }
      for (const h of node.hooks) {
        if (h.name === 'predicate') usedPred = true
        const hk = `${h.name}:${h.negated ? '!' : ''}:${tupleKeyHex(h.args)}`
        if (!hookMap.has(hk)) hookMap.set(hk, h)
      }
      for (const child of node.children) collect(child)
    }

    collect(candidate.node)

    const supportingFacts = Array.from(factsMap.entries())
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(e => e[1])

    const negatedAtoms = Array.from(negMap.entries())
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(e => e[1])

    const verifiedHooks = Array.from(hookMap.entries())
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(e => e[1])

    return {
      goal: { relation, tuple },
      supportingFacts,
      negatedAtoms,
      verifiedHooks,
      enforcement,
      usedPredicateProgram: usedPred,
      tree: candidate.node,
    }
  }

  private searchProof(
    relation: string,
    tuple: DatalogTuple,
    visiting: Set<string>,
    meter: FuelMeter,
  ): {
    readonly node: ProofNode
    readonly factKeys: readonly string[]
    readonly depth: number
  } | null {
    const key = `${relation}:${tupleKeyHex(tuple)}`
    if (visiting.has(key)) return null

    // Leaf checks: base, imported, or view fact (smallest possible proof!).
    if (this.baseFacts.get(relation)?.has(tuple)) {
      const fk = `base:${key}`
      return {
        node: { kind: 'base', relation, tuple },
        factKeys: [fk],
        depth: 0,
      }
    }
    if (relation.startsWith('imported::') && this.importedFacts.get(relation)?.has(tuple)) {
      const fk = `imported:${key}`
      const scope = tuple[0]!
      const inner = tuple.slice(1)
      return {
        node: { kind: 'imported', relation: relation.slice('imported::'.length), scope, tuple: inner },
        factKeys: [fk],
        depth: 0,
      }
    }
    if (relation.startsWith('view::') && this.viewFacts.get(relation)?.has(tuple)) {
      const fk = `view:${key}`
      const scope = tuple[0]!
      const inner = tuple.slice(1)
      return {
        node: { kind: 'view', relation: relation.slice('view::'.length), scope, tuple: inner },
        factKeys: [fk],
        depth: 0,
      }
    }

    visiting.add(key)
    let best: {
      readonly node: ProofNode
      readonly factKeys: readonly string[]
      readonly depth: number
    } | null = null

    try {
      for (let ruleIndex = 0; ruleIndex < this.analyzed.program.rules.length; ruleIndex += 1) {
        const rule = this.analyzed.program.rules[ruleIndex]!
        if (rule.head.predicate !== relation) continue
        if (rule.head.args.length !== tuple.length) continue

        const headBinding: Binding = new Map()
        let headMatches = true
        for (let i = 0; i < tuple.length; i += 1) {
          const arg = rule.head.args[i]!
          if (arg.kind === 'var') {
            const existing = headBinding.get(arg.name)
            if (existing !== undefined && !valuesEqual(existing, tuple[i]!)) {
              headMatches = false
              break
            }
            headBinding.set(arg.name, tuple[i]!)
          } else if (arg.kind === 'literal') {
            if (!valuesEqual(arg.value, tuple[i]!)) {
              headMatches = false
              break
            }
          }
          // Complex head expressions (e.g. `foo(X + 1)`) are checked after body evaluation.
        }
        if (!headMatches) continue

        // Find all full body bindings matching this rule and producing `tuple`: seeded with the head's
        // bindings unless the body ranks or aggregates (a seed would narrow those candidate sets).
        const seeded = rule.body.every(l => l.kind === 'atom' || l.kind === 'not' || l.kind === 'compare' || l.kind === 'bind')
        const bodyMatches = evaluateRuleBody(
          rule.body,
          this.relations,
          null,
          -1,
          this.hooks,
          meter,
          () => {},
          seeded ? [headBinding] : undefined,
        )

        for (const binding of bodyMatches) {
          // Verify head evaluates exactly to `tuple`.
          let matchesTuple = true
          for (let i = 0; i < rule.head.args.length; i += 1) {
            const hv = evalExpr(rule.head.args[i]!, binding, meter)
            if (hv === null || !valuesEqual(hv, tuple[i]!)) {
              matchesTuple = false
              break
            }
          }
          if (!matchesTuple) continue

          const witness = this.buildBodyProofWitness(rule.body, binding, visiting, meter)
          if (witness === null) continue

          const node: ProofNode = {
            kind: 'derived',
            relation,
            tuple,
            ruleIndex,
            children: witness.children,
            negated: witness.negated,
            hooks: witness.hooks,
          }
          const cand = {
            node,
            factKeys: witness.factKeys,
            depth: witness.maxDepth + 1,
          }

          if (best === null || isBetterProof(cand, best)) {
            best = cand
          }
        }
      }
    } finally {
      visiting.delete(key)
    }

    return best
  }

  private buildBodyProofWitness(
    body: readonly BodyLiteral[],
    binding: Binding,
    visiting: Set<string>,
    meter: FuelMeter,
  ): {
    readonly children: readonly ProofNode[]
    readonly negated: readonly NegatedAtomObligation[]
    readonly hooks: readonly VerifiedHookEvidence[]
    readonly factKeys: readonly string[]
    readonly maxDepth: number
  } | null {
    const children: ProofNode[] = []
    const negated: NegatedAtomObligation[] = []
    const hooks: VerifiedHookEvidence[] = []
    const factKeySet = new Set<string>()
    let maxDepth = 0

    const recordChild = (p: { readonly node: ProofNode; readonly factKeys: readonly string[]; readonly depth: number }): void => {
      children.push(p.node)
      if (p.depth > maxDepth) maxDepth = p.depth
      for (const fk of p.factKeys) factKeySet.add(fk)
    }

    for (const lit of body) {
      if (lit.kind === 'atom') {
        const relKey = atomRelationKey(lit.atom)
        const tup = fullAtomTuple(lit.atom, binding, meter)
        if (tup === null) {
          // Atom had a wildcard argument; find minimal matching tuple in relation!
          const matching = matchAtomInRelation(lit.atom, this.relations.get(relKey), binding, meter)
          let bestChild: { readonly node: ProofNode; readonly factKeys: readonly string[]; readonly depth: number } | null = null
          for (const m of matching) {
            const p = this.searchProof(relKey, m.tuple, visiting, meter)
            if (p !== null && (bestChild === null || isBetterProof(p, bestChild))) {
              bestChild = p
            }
          }
          if (bestChild === null) return null
          recordChild(bestChild)
        } else {
          const p = this.searchProof(relKey, tup, visiting, meter)
          if (p === null) return null
          recordChild(p)
        }
      } else if (lit.kind === 'not') {
        const ob = this.buildNegatedObligation(lit.atom, binding, meter)
        if (ob !== null) negated.push(ob)
      } else if (lit.kind === 'builtin' && lit.name !== 'field') {
        const args: DatalogValue[] = []
        for (const a of lit.args) {
          const v = evalExpr(a, binding, meter)
          if (v === null) return null
          args.push(v)
        }
        hooks.push({ name: lit.name, args, negated: lit.negated })
      } else if (lit.kind === 'aggregate') {
        // Prove all witness tuples matching the aggregate's subbody under outer `binding`.
        const subMatches = evaluateBodyWithOuter(lit.body, binding, this.relations, this.hooks, meter, () => {})
        for (const subBinding of subMatches) {
          const subWitness = this.buildBodyProofWitness(lit.body, subBinding, visiting, meter)
          if (subWitness === null) return null
          for (const c of subWitness.children) children.push(c)
          for (const n of subWitness.negated) negated.push(n)
          for (const h of subWitness.hooks) hooks.push(h)
          for (const fk of subWitness.factKeys) factKeySet.add(fk)
          if (subWitness.maxDepth > maxDepth) maxDepth = subWitness.maxDepth
        }
      } else if (lit.kind === 'rank' && lit.body !== undefined) {
        const subMatches = evaluateBodyWithOuter(lit.body, binding, this.relations, this.hooks, meter, () => {})
        const myKeyVal = evalExpr(lit.key, binding, meter)
        const myRankVal = binding.get(lit.rankVar)
        if (myKeyVal !== null && myRankVal?.kind === 'int') {
          const partition = subMatches
            .map(b => ({ b, k: evalExpr(lit.key, b, meter), o: evalExpr(lit.order, b, meter) }))
            .filter(x => x.k !== null && x.o !== null && valuesEqual(x.k, myKeyVal))
          partition.sort((a, b) => compareValues(a.o!, b.o!))
          const limit = Number(myRankVal.value)
          for (let i = 0; i < Math.min(limit, partition.length); i += 1) {
            const subWitness = this.buildBodyProofWitness(lit.body, partition[i]!.b, visiting, meter)
            if (subWitness === null) return null
            for (const c of subWitness.children) children.push(c)
            for (const n of subWitness.negated) negated.push(n)
            for (const h of subWitness.hooks) hooks.push(h)
            for (const fk of subWitness.factKeys) factKeySet.add(fk)
            if (subWitness.maxDepth > maxDepth) maxDepth = subWitness.maxDepth
          }
        }
      }
    }

    const factKeys = Array.from(factKeySet).sort()
    return { children, negated, hooks, factKeys, maxDepth }
  }

  private buildNegatedObligation(
    atom: Atom,
    binding: Binding,
    meter: FuelMeter,
  ): NegatedAtomObligation | null {
    const relKey = atomRelationKey(atom)
    const info = this.analyzed.relations.get(relKey)
    const args = atomPatternArgs(atom)

    if (info?.proofKey !== undefined) {
      const offset = atom.kind === 'rel' ? 0 : 1
      const keyValues: DatalogValue[] = []
      if (offset === 1) {
        const scopeVal = evalExpr(args[0]!, binding, meter)
        if (scopeVal === null) return null
        keyValues.push(scopeVal)
      }
      for (const colIdx of info.proofKey.columnIndices) {
        const val = evalExpr(args[colIdx + offset]!, binding, meter)
        if (val === null) return null
        keyValues.push(val)
      }
      const canonicalKeyHex = tupleKeyHex(keyValues)
      const domainSep = info.proofKey.domainSep
      const hashedKeyHex =
        info.proofKey.mode === 'hash-keyed'
          ? computeHashKeyHex(domainSep, keyValues)
          : undefined
      return {
        relation: relKey,
        keyMode: info.proofKey.mode,
        keyColumns: info.proofKey.columnIndices,
        keyValues,
        domainSep,
        canonicalKeyHex,
        ...(hashedKeyHex !== undefined ? { hashedKeyHex } : {}),
      }
    }

    // Full-tuple exact-key obligation when no proof_key was explicitly declared.
    const keyValues: DatalogValue[] = []
    const keyColumns: number[] = []
    for (let i = 0; i < args.length; i += 1) {
      const val = evalExpr(args[i]!, binding, meter)
      if (val === null) return null
      keyValues.push(val)
      keyColumns.push(i)
    }
    const domainSep = `chronolog/prolly/rel/${relKey}/v1`
    return {
      relation: relKey,
      keyMode: 'hash-keyed',
      keyColumns,
      keyValues,
      domainSep,
      hashedKeyHex: computeHashKeyHex(domainSep, keyValues),
      canonicalKeyHex: tupleKeyHex(keyValues),
    }
  }
}

function isBetterProof(
  a: { readonly factKeys: readonly string[]; readonly depth: number },
  b: { readonly factKeys: readonly string[]; readonly depth: number },
): boolean {
  if (a.factKeys.length !== b.factKeys.length) return a.factKeys.length < b.factKeys.length
  if (a.depth !== b.depth) return a.depth < b.depth
  const len = Math.min(a.factKeys.length, b.factKeys.length)
  for (let i = 0; i < len; i += 1) {
    if (a.factKeys[i]! !== b.factKeys[i]!) return a.factKeys[i]! < b.factKeys[i]!
  }
  return false
}

/**
 * Every tuple of `set` (minus the tuples of `minus`, when given) matching `atom` under `binding`.
 * One `pageReads` per probe; one `jsTicks` per non-wildcard argument evaluated to find the ground
 * (fully bound) argument positions; then one hash-index probe on those positions and one `sqlSteps`
 * per tuple of the probed bucket (a fully ground atom probes exactly one tuple; an atom with no
 * ground argument scans the relation). Candidates are visited in canonical tuple order, and only
 * the non-ground arguments are pattern-matched (`jsTicks` per `matchExpr`).
 */
function matchAtomInRelation(
  atom: Atom,
  set: TupleSet | undefined,
  binding: Binding,
  meter: FuelMeter,
  minus?: TupleSet,
): { readonly tuple: DatalogTuple; readonly binding: Binding }[] {
  meter.charge('pageReads', 1)
  if (set === undefined || set.size === 0) return []
  const patterns = atomPatternArgs(atom)
  const results: { readonly tuple: DatalogTuple; readonly binding: Binding }[] = []

  const groundCols: number[] = []
  const groundVals: DatalogValue[] = []
  const openCols: number[] = []
  for (let i = 0; i < patterns.length; i += 1) {
    const p = patterns[i]!
    const v = p.kind === 'wildcard' ? null : evalExpr(p, binding, meter)
    if (v === null) openCols.push(i)
    else {
      groundCols.push(i)
      groundVals.push(v)
    }
  }

  if (openCols.length === 0) {
    meter.charge('sqlSteps', 1)
    const key = tupleKeyHex(groundVals)
    if (set.hasKey(key) && !(minus?.hasKey(key) ?? false)) {
      results.push({ tuple: set.getKey(key)!, binding: cloneBinding(binding) })
    }
    return results
  }

  const candidates = groundCols.length === 0 ? set.sortedEntries() : set.lookup(patterns.length, groundCols, groundVals)
  for (const [key, tuple] of candidates) {
    meter.charge('sqlSteps', 1)
    if (tuple.length !== patterns.length || (minus?.hasKey(key) ?? false)) continue
    const next = cloneBinding(binding)
    let ok = true
    for (const i of openCols) {
      if (!matchExpr(patterns[i]!, tuple[i]!, next, meter)) {
        ok = false
        break
      }
    }
    if (ok) results.push({ tuple, binding: next })
  }
  return results
}

function evalBuiltin(
  lit: Extract<BodyLiteral, { readonly kind: 'builtin' }>,
  binding: Binding,
  hooks: EvaluatorHooks,
  meter: FuelMeter,
  onPredicateUsed: () => void,
): Binding[] {
  if (lit.name === 'field') {
    const rec = evalExpr(lit.args[0]!, binding, meter)
    const key = evalExpr(lit.args[1]!, binding, meter)
    if (rec === null || key === null || key.kind !== 'string') {
      return lit.negated ? [binding] : []
    }
    const fieldVal = getRecordField(rec, key.value)
    if (fieldVal === undefined) {
      return lit.negated ? [binding] : []
    }
    const next = cloneBinding(binding)
    const matched = matchExpr(lit.args[2]!, fieldVal, next, meter)
    if (lit.negated) return matched ? [] : [binding]
    return matched ? [next] : []
  }

  if (lit.name === 'attests') {
    meter.charge('sigVerifies', 1)
    const vals = lit.args.map(a => evalExpr(a, binding, meter))
    if (vals.some(v => v === null)) return []
    const nonNull = vals as DatalogValue[]
    const ok = hooks.attests?.(nonNull[0]!, nonNull[1]!, nonNull.slice(2)) ?? false
    return (lit.negated ? !ok : ok) ? [binding] : []
  }

  if (lit.name === 'derives') {
    meter.charge('sigVerifies', 1)
    const drv = evalExpr(lit.args[0]!, binding, meter)
    const out = evalExpr(lit.args[1]!, binding, meter)
    if (drv === null || out === null) return []
    const ok = hooks.derives?.(drv, out) ?? false
    return (lit.negated ? !ok : ok) ? [binding] : []
  }

  if (lit.name === 'suite_check') {
    meter.charge('sigVerifies', 1)
    const vals = lit.args.map(a => evalExpr(a, binding, meter))
    if (vals.some(v => v === null)) return []
    const nonNull = vals as DatalogValue[]
    const ok = hooks.suiteCheck?.(nonNull[0]!, nonNull.slice(1)) ?? false
    return (lit.negated ? !ok : ok) ? [binding] : []
  }

  // `predicate(ProgHash, Input..., [OutVar])`
  meter.charge('wasmOps', 10)
  onPredicateUsed()
  const progHash = evalExpr(lit.args[0]!, binding, meter)
  if (progHash === null) return []

  const lastArg = lit.args[lit.args.length - 1]
  if (
    lit.args.length >= 3 &&
    !lit.negated &&
    lastArg !== undefined &&
    lastArg.kind === 'var' &&
    !binding.has(lastArg.name)
  ) {
    const inputs = lit.args.slice(1, -1).map(a => evalExpr(a, binding, meter))
    if (inputs.some(v => v === null)) return []
    const result = hooks.predicate?.(progHash, inputs as DatalogValue[])
    if (result === undefined || result === false) return []
    const outVal = typeof result === 'boolean' ? vBool(result) : result
    const next = cloneBinding(binding)
    return matchExpr(lastArg, outVal, next, meter) ? [next] : []
  }

  const inputs = lit.args.slice(1).map(a => evalExpr(a, binding, meter))
  if (inputs.some(v => v === null)) return []
  const result = hooks.predicate?.(progHash, inputs as DatalogValue[])
  const ok = typeof result === 'boolean' ? result : result !== undefined && result.kind === 'bool' && result.value
  return (lit.negated ? !ok : ok) ? [binding] : []
}

function computeAggregateValue(
  op: AggregateOp,
  target: readonly Expr[],
  subMatches: readonly Binding[],
  meter: FuelMeter,
): DatalogValue | null {
  if (op === 'count') {
    const distinctKeys = new Set<string>()
    for (const b of subMatches) {
      meter.charge('sqlSteps', 1)
      const vals: DatalogValue[] = []
      let ok = true
      for (const t of target) {
        const v = evalExpr(t, b, meter)
        if (v === null) {
          ok = false
          break
        }
        vals.push(v)
      }
      if (ok) distinctKeys.add(tupleKeyHex(vals))
    }
    return vInt(distinctKeys.size)
  }

  // For sum/min/max, deduplicate by full local binding tuple so distinct instantiations sum properly.
  const seenBindings = new Set<string>()
  const values: DatalogValue[] = []
  for (const b of subMatches) {
    meter.charge('sqlSteps', 1)
    const sortedEntries = Array.from(b.entries()).sort((a, c) => (a[0] < c[0] ? -1 : a[0] > c[0] ? 1 : 0))
    const bKey = tupleKeyHex(sortedEntries.flatMap(([k, v]) => [vString(k), v]))
    if (seenBindings.has(bKey)) continue
    seenBindings.add(bKey)
    const v = evalExpr(target[0]!, b, meter)
    if (v !== null) values.push(v)
  }

  if (op === 'sum') {
    if (values.length === 0) return vInt(0n)
    const first = values[0]!
    if (first.kind === 'int') {
      let acc = 0n
      for (const v of values) {
        if (v.kind !== 'int') return null
        acc += v.value
      }
      return vInt(acc)
    }
    if (first.kind === 'float') {
      let acc = 0
      for (const v of values) {
        if (v.kind !== 'float') return null
        acc += v.value
      }
      return Number.isFinite(acc) ? vFloat(acc) : null
    }
    return null
  }

  // min / max
  if (values.length === 0) return null
  let best = values[0]!
  for (let i = 1; i < values.length; i += 1) {
    const cmp = compareOrderedValues(values[i]!, best)
    if (cmp === null) return null
    if (op === 'min' ? cmp < 0 : cmp > 0) best = values[i]!
  }
  return best
}

function bindingCanonicalKey(binding: Binding): string {
  const sorted = Array.from(binding.entries()).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
  return tupleKeyHex(sorted.flatMap(([k, v]) => [vString(k), v]))
}

function evaluateBodyWithOuter(
  body: readonly BodyLiteral[],
  outer: Binding,
  relations: ReadonlyMap<string, TupleSet>,
  hooks: EvaluatorHooks,
  meter: FuelMeter,
  onPredicateUsed: () => void,
): Binding[] {
  return evaluateRuleBody(body, relations, null, -1, hooks, meter, onPredicateUsed, [
    cloneBinding(outer),
  ])
}

/**
 * All bindings satisfying `body`. With `deltaRelations` and `deltaAtomPosition >= 0` (the k-th
 * positive atom, counted in body order), this is the semi-naive term: atom k reads only
 * `deltaRelations`, atoms before it read `total \\ delta` and atoms after it read `total`; atom k is
 * joined first when all its arguments are variables, wildcards or literals.
 */
function evaluateRuleBody(
  body: readonly BodyLiteral[],
  totalRelations: ReadonlyMap<string, TupleSet>,
  deltaRelations: ReadonlyMap<string, TupleSet> | null,
  deltaAtomPosition: number,
  hooks: EvaluatorHooks,
  meter: FuelMeter,
  onPredicateUsed: () => void,
  initialBindings: Binding[] = [new Map<string, DatalogValue>()],
): Binding[] {
  // Separate rule-level rank (if any) into pre-rank and post-rank stages.
  const ruleRankIdx = body.findIndex(l => l.kind === 'rank' && l.body === undefined)
  if (ruleRankIdx >= 0) {
    const rankLit = body[ruleRankIdx]! as Extract<BodyLiteral, { readonly kind: 'rank' }>
    const rankVar = rankLit.rankVar
    const preLits: BodyLiteral[] = []
    const postLits: BodyLiteral[] = []

    for (let i = 0; i < body.length; i += 1) {
      if (i === ruleRankIdx) continue
      const lit = body[i]!
      const lVars = new Set<string>()
      collectLiteralVars(lit, lVars)
      if (lVars.has(rankVar)) postLits.push(lit)
      else preLits.push(lit)
    }

    const preBindings = evaluateFlatLiterals(
      preLits,
      totalRelations,
      deltaRelations,
      deltaAtomPosition,
      hooks,
      meter,
      onPredicateUsed,
      initialBindings,
    )

    // Deduplicate candidate bindings before ranking.
    const dedup = new Map<string, Binding>()
    for (const b of preBindings) {
      dedup.set(bindingCanonicalKey(b), b)
    }

    // Partition by Key, sort deterministically by (Order, canonicalBindingKey), assign 1-based RankVar.
    const partitions = new Map<
      string,
      { readonly binding: Binding; readonly orderVal: DatalogValue; readonly tieKey: string }[]
    >()
    for (const [tieKey, b] of dedup.entries()) {
      const kVal = evalExpr(rankLit.key, b, meter)
      const oVal = evalExpr(rankLit.order, b, meter)
      if (kVal === null || oVal === null) continue
      const pKey = tupleKeyHex([kVal])
      const list = partitions.get(pKey) ?? []
      list.push({ binding: b, orderVal: oVal, tieKey })
      partitions.set(pKey, list)
    }

    const rankedBindings: Binding[] = []
    const sortedPartKeys = Array.from(partitions.keys()).sort()
    for (const pKey of sortedPartKeys) {
      const group = partitions.get(pKey)!
      group.sort((a, b) => {
        const cmp = compareValues(a.orderVal, b.orderVal)
        if (cmp !== 0) return cmp
        return a.tieKey < b.tieKey ? -1 : a.tieKey > b.tieKey ? 1 : 0
      })
      for (let i = 0; i < group.length; i += 1) {
        meter.charge('sqlSteps', 1)
        const next = cloneBinding(group[i]!.binding)
        const rankVal = vInt(i + 1)
        const existing = next.get(rankVar)
        if (existing === undefined || valuesEqual(existing, rankVal)) {
          next.set(rankVar, rankVal)
          rankedBindings.push(next)
        }
      }
    }

    if (postLits.length === 0) return rankedBindings
    return evaluateFlatLiterals(
      postLits,
      totalRelations,
      null,
      -1,
      hooks,
      meter,
      onPredicateUsed,
      rankedBindings,
    )
  }

  return evaluateFlatLiterals(
    body,
    totalRelations,
    deltaRelations,
    deltaAtomPosition,
    hooks,
    meter,
    onPredicateUsed,
    initialBindings,
  )
}

function collectLiteralVars(lit: BodyLiteral, out: Set<string>): void {
  switch (lit.kind) {
    case 'atom':
    case 'not':
      for (const a of atomPatternArgs(lit.atom)) collectExprVars(a, out)
      return
    case 'compare':
      collectExprVars(lit.left, out)
      collectExprVars(lit.right, out)
      return
    case 'bind':
      out.add(lit.variable)
      collectExprVars(lit.expr, out)
      return
    case 'aggregate':
      if (lit.bindVar !== undefined) out.add(lit.bindVar)
      if (lit.compare !== undefined) collectExprVars(lit.compare.rhs, out)
      for (const t of lit.target) collectExprVars(t, out)
      for (const sub of lit.body) collectLiteralVars(sub, out)
      return
    case 'rank':
      collectExprVars(lit.key, out)
      collectExprVars(lit.order, out)
      out.add(lit.rankVar)
      if (lit.body !== undefined) {
        for (const sub of lit.body) collectLiteralVars(sub, out)
      }
      return
    case 'builtin':
      for (const a of lit.args) collectExprVars(a, out)
      return
  }
}

function evaluateFlatLiterals(
  body: readonly BodyLiteral[],
  totalRelations: ReadonlyMap<string, TupleSet>,
  deltaRelations: ReadonlyMap<string, TupleSet> | null,
  deltaAtomPosition: number,
  hooks: EvaluatorHooks,
  meter: FuelMeter,
  onPredicateUsed: () => void,
  initialBindings: Binding[],
): Binding[] {
  // Schedule literals so positive atoms run first, followed by bindings/builtins/filters/negations/aggregates as their vars become ready.
  const remaining = body.map((lit, idx) => ({ lit, origIdx: idx }))
  const ordered: { readonly lit: BodyLiteral; readonly origIdx: number }[] = []
  const knownBound = new Set<string>(initialBindings[0]?.keys() ?? [])

  // Pass 1: positive atoms first (keeping original order for determinism), each tagged with its
  // position among the positive atoms; a semi-naive delta atom with plain arguments joins first.
  const atomOrdinal = new Map<number, number>()
  const deltaIndex = deltaRelations !== null && deltaAtomPosition >= 0 ? deltaAtomPosition : -1
  for (let i = 0; i < remaining.length; i += 1) {
    const item = remaining[i]!
    if (item.lit.kind === 'atom') {
      const ordinal = atomOrdinal.size
      atomOrdinal.set(item.origIdx, ordinal)
      if (ordinal === deltaIndex && ordered.length > 0 && atomPatternArgs(item.lit.atom).every(isPlainPattern)) ordered.unshift(item)
      else ordered.push(item)
      for (const a of atomPatternArgs(item.lit.atom)) collectExprVars(a, knownBound)
      remaining.splice(i, 1)
      i -= 1
    }
  }

  // Pass 2: iteratively pick ready non-aggregate literals, then aggregates/scoped rank.
  while (remaining.length > 0) {
    let picked = false
    // Prefer bindings, field, compare, builtins, negations before aggregates
    for (const passKind of ['non-agg', 'agg'] as const) {
      for (let i = 0; i < remaining.length; i += 1) {
        const item = remaining[i]!
        const isAgg = item.lit.kind === 'aggregate' || item.lit.kind === 'rank'
        if ((passKind === 'non-agg') === isAgg) continue
        if (isLiteralReady(item.lit, knownBound)) {
          ordered.push(item)
          if (item.lit.kind === 'bind') knownBound.add(item.lit.variable)
          else if (item.lit.kind === 'compare' && item.lit.op === '==') {
            if (item.lit.left.kind === 'var') knownBound.add(item.lit.left.name)
            if (item.lit.right.kind === 'var') knownBound.add(item.lit.right.name)
          } else if (item.lit.kind === 'builtin' && item.lit.name === 'field' && item.lit.args[2]?.kind === 'var') {
            knownBound.add(item.lit.args[2].name)
          } else if (item.lit.kind === 'builtin' && item.lit.name === 'predicate' && item.lit.args.length >= 3) {
            const last = item.lit.args[item.lit.args.length - 1]!
            if (last.kind === 'var') knownBound.add(last.name)
          } else if (item.lit.kind === 'aggregate' && item.lit.bindVar !== undefined) {
            knownBound.add(item.lit.bindVar)
          } else if (item.lit.kind === 'rank') {
            knownBound.add(item.lit.rankVar)
            collectExprVars(item.lit.key, knownBound)
            collectExprVars(item.lit.order, knownBound)
          }
          remaining.splice(i, 1)
          picked = true
          break
        }
      }
      if (picked) break
    }
    if (!picked) {
      // Fallback: push next remaining item (safety check already guaranteed schedulability).
      ordered.push(remaining.shift()!)
    }
  }

  // A positive atom over an empty relation matches nothing, so neither does the body: one probe
  // (`pageReads`) finds it empty and no literal runs
  for (const { lit, origIdx } of ordered) {
    if (lit.kind !== 'atom') continue
    const relKey = atomRelationKey(lit.atom)
    const set = atomOrdinal.get(origIdx) === deltaIndex ? deltaRelations!.get(relKey) : totalRelations.get(relKey)
    if (set === undefined || set.size === 0) {
      meter.charge('pageReads', 1)
      return []
    }
  }

  let bindings = initialBindings

  for (const { lit, origIdx } of ordered) {
    if (bindings.length === 0) return []
    const nextBindings: Binding[] = []

    if (lit.kind === 'atom') {
      const relKey = atomRelationKey(lit.atom)
      const ordinal = atomOrdinal.get(origIdx)!
      let relSet = totalRelations.get(relKey)
      let minus: TupleSet | undefined
      if (deltaIndex >= 0) {
        if (ordinal === deltaIndex) relSet = deltaRelations!.get(relKey)
        else if (ordinal < deltaIndex) minus = deltaRelations!.get(relKey)
      }

      for (const b of bindings) {
        const matches = matchAtomInRelation(lit.atom, relSet, b, meter, minus)
        for (const m of matches) nextBindings.push(m.binding)
      }
    } else if (lit.kind === 'not') {
      const relKey = atomRelationKey(lit.atom)
      const relSet = totalRelations.get(relKey)
      for (const b of bindings) {
        const matches = matchAtomInRelation(lit.atom, relSet, b, meter)
        if (matches.length === 0) nextBindings.push(b)
      }
    } else if (lit.kind === 'bind') {
      for (const b of bindings) {
        const val = evalExpr(lit.expr, b, meter)
        if (val === null) continue
        const existing = b.get(lit.variable)
        if (existing === undefined) {
          const next = cloneBinding(b)
          next.set(lit.variable, val)
          nextBindings.push(next)
        } else if (valuesEqual(existing, val)) {
          nextBindings.push(b)
        }
      }
    } else if (lit.kind === 'compare') {
      for (const b of bindings) {
        if (lit.op === '==' && lit.left.kind === 'var' && !b.has(lit.left.name)) {
          const rVal = evalExpr(lit.right, b, meter)
          if (rVal !== null) {
            const next = cloneBinding(b)
            next.set(lit.left.name, rVal)
            nextBindings.push(next)
          }
          continue
        }
        if (lit.op === '==' && lit.right.kind === 'var' && !b.has(lit.right.name)) {
          const lVal = evalExpr(lit.left, b, meter)
          if (lVal !== null) {
            const next = cloneBinding(b)
            next.set(lit.right.name, lVal)
            nextBindings.push(next)
          }
          continue
        }
        const lVal = evalExpr(lit.left, b, meter)
        const rVal = evalExpr(lit.right, b, meter)
        if (lVal !== null && rVal !== null && evalCompare(lit.op, lVal, rVal)) {
          nextBindings.push(b)
        }
      }
    } else if (lit.kind === 'builtin') {
      for (const b of bindings) {
        const out = evalBuiltin(lit, b, hooks, meter, onPredicateUsed)
        for (const nb of out) nextBindings.push(nb)
      }
    } else if (lit.kind === 'aggregate') {
      for (const b of bindings) {
        const subMatches = evaluateBodyWithOuter(
          lit.body,
          b,
          totalRelations,
          hooks,
          meter,
          onPredicateUsed,
        )
        const aggVal = computeAggregateValue(lit.op, lit.target, subMatches, meter)
        if (aggVal === null) continue
        if (lit.bindVar !== undefined) {
          const existing = b.get(lit.bindVar)
          if (existing === undefined) {
            const next = cloneBinding(b)
            next.set(lit.bindVar, aggVal)
            nextBindings.push(next)
          } else if (valuesEqual(existing, aggVal)) {
            nextBindings.push(b)
          }
        } else if (lit.compare !== undefined) {
          const rhsVal = evalExpr(lit.compare.rhs, b, meter)
          if (rhsVal !== null && evalCompare(lit.compare.op, aggVal, rhsVal)) {
            nextBindings.push(b)
          }
        }
      }
    } else if (lit.kind === 'rank' && lit.body !== undefined) {
      for (const b of bindings) {
        const subMatches = evaluateBodyWithOuter(
          lit.body,
          b,
          totalRelations,
          hooks,
          meter,
          onPredicateUsed,
        )
        const partitions = new Map<
          string,
          { readonly binding: Binding; readonly orderVal: DatalogValue; readonly tieKey: string }[]
        >()
        for (const sb of subMatches) {
          const kVal = evalExpr(lit.key, sb, meter)
          const oVal = evalExpr(lit.order, sb, meter)
          if (kVal === null || oVal === null) continue
          const pKey = tupleKeyHex([kVal])
          const list = partitions.get(pKey) ?? []
          list.push({ binding: sb, orderVal: oVal, tieKey: bindingCanonicalKey(sb) })
          partitions.set(pKey, list)
        }
        const sortedPartKeys = Array.from(partitions.keys()).sort()
        for (const pKey of sortedPartKeys) {
          const group = partitions.get(pKey)!
          group.sort((a, c) => {
            const cmp = compareValues(a.orderVal, c.orderVal)
            if (cmp !== 0) return cmp
            return a.tieKey < c.tieKey ? -1 : a.tieKey > c.tieKey ? 1 : 0
          })
          for (let i = 0; i < group.length; i += 1) {
            const next = cloneBinding(group[i]!.binding)
            const rankVal = vInt(i + 1)
            const existing = next.get(lit.rankVar)
            if (existing === undefined || valuesEqual(existing, rankVal)) {
              next.set(lit.rankVar, rankVal)
              nextBindings.push(next)
            }
          }
        }
      }
    }

    bindings = nextBindings
  }

  return bindings
}

function evaluateCheck(
  chk: CheckStmt,
  relations: ReadonlyMap<string, TupleSet>,
  hooks: EvaluatorHooks,
  meter: FuelMeter,
  onPredicateUsed: () => void,
): boolean {
  if (chk.mode === 'if') {
    return (
      evaluateRuleBody(chk.body, relations, null, -1, hooks, meter, onPredicateUsed).length > 0
    )
  }
  if (chk.mode === 'reject') {
    return (
      evaluateRuleBody(chk.body, relations, null, -1, hooks, meter, onPredicateUsed).length === 0
    )
  }

  // `check all`: every binding of positive atoms must satisfy all remaining constraints.
  const premises = chk.body.filter(l => l.kind === 'atom')
  const constraints = chk.body.filter(l => l.kind !== 'atom')
  if (premises.length === 0) {
    return (
      evaluateRuleBody(constraints, relations, null, -1, hooks, meter, onPredicateUsed)
        .length > 0
    )
  }
  const premiseBindings = evaluateRuleBody(
    premises,
    relations,
    null,
    -1,
    hooks,
    meter,
    onPredicateUsed,
  )
  for (const b of premiseBindings) {
    const ok = evaluateBodyWithOuter(constraints, b, relations, hooks, meter, onPredicateUsed)
    if (ok.length === 0) return false
  }
  return true
}

function fireRule(
  rule: RuleStmt,
  totalRelations: Map<string, TupleSet>,
  deltaRelations: ReadonlyMap<string, TupleSet> | null,
  stratumRelations: ReadonlySet<string>,
  hooks: EvaluatorHooks,
  meter: FuelMeter,
  onPredicateUsed: () => void,
  outDelta: Map<string, TupleSet>,
): void {
  const headPred = rule.head.predicate
  let headTotal = totalRelations.get(headPred)
  if (headTotal === undefined) {
    headTotal = new TupleSet()
    totalRelations.set(headPred, headTotal)
  }
  let headDelta = outDelta.get(headPred)
  if (headDelta === undefined) {
    headDelta = new TupleSet()
    outDelta.set(headPred, headDelta)
  }

  const targetTotal = headTotal
  const targetDelta = headDelta

  const collectMatches = (bindings: readonly Binding[]): void => {
    for (const b of bindings) {
      const tuple: DatalogValue[] = []
      let ok = true
      for (const arg of rule.head.args) {
        const val = evalExpr(arg, b, meter)
        if (val === null) {
          ok = false
          break
        }
        tuple.push(val)
      }
      if (!ok) continue
      const encoded = encodeTuple(tuple)
      const keyHex = bytesToHex(encoded)
      if (!targetTotal.hasKey(keyHex) && !targetDelta.hasKey(keyHex)) {
        meter.charge('pageWrites', 1)
        meter.charge('casBytes', encoded.length)
        targetDelta.addKeyed(keyHex, tuple)
      }
    }
  }

  if (deltaRelations === null) {
    const bindings = evaluateRuleBody(
      rule.body,
      totalRelations,
      null,
      -1,
      hooks,
      meter,
      onPredicateUsed,
    )
    collectMatches(bindings)
    return
  }

  // Semi-naive firing: once per positive body atom belonging to this recursive stratum that has non-empty delta.
  let atomSeq = 0
  for (const lit of rule.body) {
    if (lit.kind !== 'atom') continue
    const relKey = atomRelationKey(lit.atom)
    const pos = atomSeq
    atomSeq += 1
    if (!stratumRelations.has(relKey)) continue
    const relDelta = deltaRelations.get(relKey)
    if (relDelta === undefined || relDelta.size === 0) continue

    const bindings = evaluateRuleBody(
      rule.body,
      totalRelations,
      deltaRelations,
      pos,
      hooks,
      meter,
      onPredicateUsed,
    )
    collectMatches(bindings)
  }
}

/**
 * Semi-naive least fixpoint of one stratum over `relations` (mutated in place: the stratum's head
 * relations grow). `baseFacts` seeds recursive strata whose relations also carry asserted facts.
 * Every evaluator that recomputes a stratum (reference, incremental) runs this one function.
 */
export function evaluateStratum(
  stratum: Stratum,
  relations: Map<string, TupleSet>,
  baseFacts: ReadonlyMap<string, TupleSet>,
  hooks: EvaluatorHooks,
  meter: FuelMeter,
  onPredicateUsed: () => void,
): void {
  if (stratum.rules.length === 0) return
  const ensureSet = (map: Map<string, TupleSet>, name: string): TupleSet => {
    let s = map.get(name)
    if (s === undefined) {
      s = new TupleSet()
      map.set(name, s)
    }
    return s
  }

  const stratumRelSet = new Set<string>(stratum.relations)

  // Pass 0 (initial derivation for stratum).
  const initialDelta = new Map<string, TupleSet>()
  for (const { rule } of stratum.rules) {
    fireRule(rule, relations, null, stratumRelSet, hooks, meter, onPredicateUsed, initialDelta)
  }

  // Merge initialDelta into total relations.
  let hasNew = false
  for (const [rel, deltaSet] of initialDelta.entries()) {
    if (deltaSet.size === 0) continue
    hasNew = true
    const total = ensureSet(relations, rel)
    for (const tuple of deltaSet.sortedTuples()) total.add(tuple)
  }

  // Also seed delta with any pre-existing base facts in stratum relations when stratum is recursive.
  let currentDelta = initialDelta
  if (stratum.recursive) {
    for (const rel of stratum.relations) {
      const base = baseFacts.get(rel)
      if (base !== undefined && base.size > 0) {
        const d = ensureSet(currentDelta, rel)
        for (const t of base.sortedTuples()) d.add(t)
        hasNew = true
      }
    }
  }

  // Semi-naive fixpoint loop (runs for recursive strata AND multi-hop non-recursive chains within the same stratum).
  // Atoms before the delta atom read `total \\ delta` through the delta itself (no snapshot copy).
  while (hasNew) {
    const nextDelta = new Map<string, TupleSet>()
    for (const { rule } of stratum.rules) {
      fireRule(rule, relations, currentDelta, stratumRelSet, hooks, meter, onPredicateUsed, nextDelta)
    }

    hasNew = false
    for (const [rel, deltaSet] of nextDelta.entries()) {
      if (deltaSet.size === 0) continue
      hasNew = true
      const total = ensureSet(relations, rel)
      for (const tuple of deltaSet.sortedTuples()) total.add(tuple)
    }
    currentDelta = nextDelta
  }
}

/** Evaluate every Biscuit-style `check` / `reject` statement against final relations `relations`. */
export function evaluateChecks(
  analyzed: AnalyzedProgram,
  relations: ReadonlyMap<string, TupleSet>,
  hooks: EvaluatorHooks,
  meter: FuelMeter,
  onPredicateUsed: () => void,
): CheckResult[] {
  const checks: CheckResult[] = []
  for (let i = 0; i < analyzed.program.checks.length; i += 1) {
    const chk = analyzed.program.checks[i]!
    const passed = evaluateCheck(chk, relations, hooks, meter, onPredicateUsed)
    checks.push({
      index: i,
      mode: chk.mode,
      passed,
      ...(chk.label !== undefined ? { label: chk.label } : {}),
    })
  }
  return checks
}

/**
 * Evaluates a Datalog program (source string, AST, or pre-analyzed program)
 * using the exact Cedar-style Reference Interpreter semantics.
 */
export function evaluateProgram(
  input: string | DatalogProgram | AnalyzedProgram,
  options: EvaluateOptions = {},
): ReferenceResult {
  const analyzed: AnalyzedProgram =
    typeof input === 'string'
      ? analyzeProgram(parseProgram(input), options)
      : 'strata' in input
        ? input
        : analyzeProgram(input, options)

  const schedule = options.costSchedule ?? DATALOG_DEFAULT_COST_SCHEDULE
  const meter = new FuelMeter(schedule, options.maxFuel)
  const hooks = options.hooks ?? {}

  const relations = new Map<string, TupleSet>()
  const baseFacts = new Map<string, TupleSet>()
  const importedFacts = new Map<string, TupleSet>()
  const viewFacts = new Map<string, TupleSet>()

  const ensureSet = (map: Map<string, TupleSet>, name: string): TupleSet => {
    let s = map.get(name)
    if (s === undefined) {
      s = new TupleSet()
      map.set(name, s)
    }
    return s
  }

  const addBase = (pred: string, tuple: DatalogTuple): void => {
    const res = ensureSet(baseFacts, pred).add(tuple)
    ensureSet(relations, pred).add(tuple)
    if (res.added) {
      meter.charge('pageWrites', 1)
      meter.charge('casBytes', res.byteLength)
    }
  }

  // 1. Load inline program facts.
  const emptyBinding: Binding = new Map()
  for (const fact of analyzed.program.facts) {
    const tuple: DatalogValue[] = []
    for (const arg of fact.args) {
      const val = evalExpr(arg, emptyBinding, meter)
      if (val === null) {
        throw new Error(`Failed to evaluate ground fact '${fact.predicate}'`)
      }
      tuple.push(val)
    }
    addBase(fact.predicate, tuple)
  }

  // 2. Load programmatically supplied base facts.
  if (options.facts !== undefined) {
    for (const [pred, tuples] of Object.entries(options.facts)) {
      for (const tuple of tuples) addBase(pred, tuple)
    }
  }

  // 3. Load imported relations and domain views.
  if (options.imported !== undefined) {
    for (const entry of options.imported) {
      const relKey = `imported::${entry.predicate}`
      const fullTuple: DatalogTuple = [entry.source, ...entry.tuple]
      const res = ensureSet(importedFacts, relKey).add(fullTuple)
      ensureSet(relations, relKey).add(fullTuple)
      if (res.added) {
        meter.charge('pageWrites', 1)
        meter.charge('casBytes', res.byteLength)
      }
    }
  }

  if (options.views !== undefined) {
    for (const entry of options.views) {
      const relKey = `view::${entry.predicate}`
      const fullTuple: DatalogTuple = [entry.domain, ...entry.tuple]
      const res = ensureSet(viewFacts, relKey).add(fullTuple)
      ensureSet(relations, relKey).add(fullTuple)
      if (res.added) {
        meter.charge('pageWrites', 1)
        meter.charge('casBytes', res.byteLength)
      }
    }
  }

  // 4. Tumbling-window bucket GC (REDESIGN.md §5.1).
  let expiredTuples = 0
  const activeBuckets: Record<string, bigint> = {}

  if (options.currentTime !== undefined) {
    const windowMap = new Map<string, ResolvedWindow>()
    for (const [name, info] of analyzed.relations.entries()) {
      if (info.window !== undefined) windowMap.set(name, info.window)
    }
    if (options.windowOverrides !== undefined) {
      for (const [name, win] of Object.entries(options.windowOverrides)) {
        windowMap.set(name, win)
      }
    }

    for (const [relName, win] of windowMap.entries()) {
      const currentBucket = computeBucket(options.currentTime, win.windowMs)
      const minRetainedBucket = currentBucket - win.retainBuckets
      activeBuckets[relName] = currentBucket

      const relSet = relations.get(relName)
      const baseSet = baseFacts.get(relName)
      if (relSet === undefined) continue

      for (const tuple of relSet.sortedTuples()) {
        const tVal = tuple[win.timeColumnIndex]
        if (tVal?.kind !== 'int') continue
        const b = computeBucket(tVal.value, win.windowMs)
        if (b < minRetainedBucket) {
          const key = tupleKeyHex(tuple)
          relSet.deleteKey(key)
          baseSet?.deleteKey(key)
          expiredTuples += 1
        }
      }
    }
  }

  let usedPredicateProgram = false
  const onPredicateUsed = (): void => {
    usedPredicateProgram = true
  }

  // 5. Evaluate strata in topological order (0 .. maxStratum).
  for (const stratum of analyzed.strata) {
    evaluateStratum(stratum, relations, baseFacts, hooks, meter, onPredicateUsed)
  }

  // 6. Evaluate Biscuit-style `check` / `reject` constraints.
  const checks = evaluateChecks(analyzed, relations, hooks, meter, onPredicateUsed)

  return new ReferenceResult({
    analyzed,
    relations,
    baseFacts,
    importedFacts,
    viewFacts,
    hooks,
    schedule,
    usage: meter.snapshot(),
    totalFuel: meter.totalFuel,
    gcStats: { expiredTuples, activeBuckets },
    checks,
    usedPredicateProgram,
  })
}

export function formatRelationInfo(info: RelationInfo): string {
  const parts = [`${info.name}(${info.columns.join(', ')})`]
  if (info.proofKey) parts.push(`proof_key(${info.proofKey.mode}: ${info.proofKey.columnIndices.join(',')})`)
  if (info.ingress) parts.push('ingress')
  if (info.enforcement === 'service') parts.push('enforcement(service)')
  return parts.join(' ')
}

export function formatTuple(tuple: DatalogTuple): string {
  return `(${tuple.map(formatValue).join(', ')})`
}

// Literal-level evaluation shared by every JS evaluator: the incremental engine reuses these
// exact functions (never a private matcher), so comparison typing, `==` binding, named `_X`
// variables, builtins and aggregates mean the same thing everywhere.
export { evalExpr as evaluateExpr, matchExpr as matchPattern, evaluateRuleBody }
