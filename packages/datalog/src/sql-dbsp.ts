import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'

import type {
  AggregateOp,
  Atom,
  BodyLiteral,
  CompareOp,
  DatalogProgram,
  EnforcementKind,
  Expr,
  RuleStmt,
} from './parser.js'
import { atomRelationKey, parseProgram } from './parser.js'
import type {
  CanAnswer,
  CheckResult,
  DatalogCostSchedule,
  EvaluateOptions,
  EvaluatorHooks,
  GcStats,
  NegatedAtomObligation,
  ProofNode,
  ProvenanceProof,
  SupportingFact,
  DatalogUsageVector,
  VerifiedHookEvidence,
} from './reference.js'
import {
  DEFAULT_COST_SCHEDULE,
  FuelExhaustedError,
  createEmptyUsage,
} from './reference.js'
import type { AnalyzedProgram, AnalyzeOptions, ResolvedWindow } from './stratify.js'
import { analyzeProgram, collectExprVars } from './stratify.js'
import type { DatalogTuple, DatalogValue } from './values.js'
import {
  compareOrderedValues,
  compareTuples,
  compareValues,
  computeBucket,
  computeHashKeyHex,
  decodeTuple,
  decodeValue,
  encodeTuple,
  encodeValue,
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

/** Alias for a stratified, safety-checked Datalog program. */
export type StratifiedProgram = AnalyzedProgram

export type SqliteParam = string | number | bigint | Uint8Array | null
export type SqliteRow = Readonly<Record<string, unknown>>

/**
 * Minimal synchronous SQLite driver interface matching Node's `node:sqlite`,
 * SQLite-CAS (`chronolog-db`), and Cloudflare Durable Object SQLite.
 */
export interface SqliteDriver {
  exec(sql: string): void
  query(sql: string, params?: readonly SqliteParam[]): readonly SqliteRow[]
  run(sql: string, params?: readonly SqliteParam[]): { readonly changes: number }
  close?(): void
}

interface NodeSqliteStatementLike {
  all(...params: readonly SqliteParam[]): readonly SqliteRow[]
  run(...params: readonly SqliteParam[]): { readonly changes: number | bigint }
}

interface NodeSqliteDatabaseLike {
  exec(sql: string): void
  prepare(sql: string): NodeSqliteStatementLike
  close(): void
}

/**
 * Creates a `SqliteDriver` backed by Node's built-in `node:sqlite` (`DatabaseSync`),
 * resolved dynamically via `process.getBuiltinModule` so this module stays 100% portable
 * across Cloudflare Workers, browsers, and Node 22.15+.
 */
export function createNodeSqliteDriver(filename = ':memory:'): SqliteDriver {
  const proc = (globalThis as { process?: { getBuiltinModule?(name: string): unknown } }).process
  const mod = proc?.getBuiltinModule?.('node:sqlite') as
    | { readonly DatabaseSync?: new (path: string) => NodeSqliteDatabaseLike }
    | undefined
  if (!mod?.DatabaseSync) {
    throw new Error('NODE_SQLITE_UNAVAILABLE: inject a SqliteDriver (SQLite-CAS or Cloudflare DO SQLite) on non-Node runtimes')
  }
  const db = new mod.DatabaseSync(filename)
  if (filename === ':memory:') {
    db.exec('PRAGMA synchronous = OFF; PRAGMA temp_store = MEMORY;')
  }
  const stmtCache = new Map<string, NodeSqliteStatementLike>()

  const getStmt = (sql: string): NodeSqliteStatementLike => {
    let stmt = stmtCache.get(sql)
    if (stmt === undefined) {
      stmt = db.prepare(sql)
      stmtCache.set(sql, stmt)
    }
    return stmt
  }

  return {
    exec(sql: string): void {
      db.exec(sql)
    },
    query(sql: string, params: readonly SqliteParam[] = []): readonly SqliteRow[] {
      const stmt = getStmt(sql)
      return stmt.all(...params)
    },
    run(sql: string, params: readonly SqliteParam[] = []): { readonly changes: number } {
      const stmt = getStmt(sql)
      const res = stmt.run(...params)
      return { changes: Number(res.changes) }
    },
    close(): void {
      stmtCache.clear()
      db.close()
    },
  }
}

export interface CompiledRelationSchema {
  readonly relation: string
  readonly tableName: string
  readonly deltaTableName: string
  readonly delTableName: string
  readonly candTableName: string
  readonly arity: number
  readonly columns: readonly string[]
  readonly ddl: readonly string[]
}

export interface CompiledSqlRule {
  readonly ruleIndex: number
  readonly stratumIndex: number
  readonly headPredicate: string
  readonly sql: string
  readonly deltaSqls: readonly string[]
  readonly hasNegation: boolean
  readonly hasAggregate: boolean
  readonly hasRank: boolean
  readonly usesResidualFilter: boolean
}

export interface CompiledSqlProgram {
  readonly analyzed: AnalyzedProgram
  readonly schemas: ReadonlyMap<string, CompiledRelationSchema>
  readonly ddl: readonly string[]
  readonly rules: readonly CompiledSqlRule[]
}

export interface FactDelta {
  readonly kind?: 'base' | 'imported' | 'view'
  readonly relation: string
  readonly scope?: DatalogValue
  readonly tuple: DatalogTuple
  readonly weight: 1 | -1
}

export interface ApplyDeltaOptions {
  /** Override max fuel budget for this incremental step. */
  readonly maxFuel?: number
  /** Optional watermark id to fall back to when retractions exceed `recomputeThresholdRatio`. */
  readonly watermarkId?: string
  /** Ratio of retracted base facts vs window facts above which watermark recompute is chosen (default 0.5). */
  readonly recomputeThresholdRatio?: number
}

export interface DeltaApplyResult {
  readonly strategy: 'incremental-dred' | 'watermark-recompute'
  readonly inserted: Readonly<Record<string, number>>
  readonly deleted: Readonly<Record<string, number>>
  readonly affectedTuples: number
  readonly usage: DatalogUsageVector
  readonly totalFuel: number
}

export interface WatermarkSnapshot {
  readonly id: string
  readonly relationCounts: Readonly<Record<string, number>>
  readonly totalTuples: number
}

export interface SqlDbspOptions extends EvaluateOptions {
  /** Custom SQLite driver (SQLite-CAS / DO SQLite / `node:sqlite`). Defaults to in-memory `node:sqlite`. */
  readonly driver?: SqliteDriver
  /** Default recompute threshold ratio for watermark-assisted rewind (default 0.5). */
  readonly recomputeThresholdRatio?: number
}

// ---------------------------------------------------------------------------
// Internal fuel metering (matches reference.ts CostSchedule & FuelExhaustedError)
// ---------------------------------------------------------------------------

class SqlFuelMeter {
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

type Binding = Map<string, DatalogValue>

function cloneBinding(b: Binding): Binding {
  return new Map(b)
}

function atomPatternArgs(atom: Atom): readonly Expr[] {
  if (atom.kind === 'imported') return [atom.source, ...atom.args]
  if (atom.kind === 'view') return [atom.domain, ...atom.args]
  return atom.args
}

function storedArityForRelation(relName: string, declaredArity: number): number {
  return relName.startsWith('imported::') || relName.startsWith('view::')
    ? declaredArity + 1
    : declaredArity
}

function sanitizeIdent(relName: string, idx: number): string {
  const safe = relName.replace(/[^a-zA-Z0-9_]/g, '_')
  return `r${idx}_${safe}`
}

function valueToHex(val: DatalogValue): string {
  return bytesToHex(encodeValue(val))
}

function tupleColHexes(tuple: DatalogTuple): readonly string[] {
  const out = new Array<string>(tuple.length)
  for (let i = 0; i < tuple.length; i += 1) {
    out[i] = valueToHex(tuple[i]!)
  }
  return out
}

function evalExpr(expr: Expr, binding: Binding, meter: SqlFuelMeter): DatalogValue | null {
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
  meter: SqlFuelMeter,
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

function bindingCanonicalKey(binding: Binding): string {
  const sorted = Array.from(binding.entries()).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
  return tupleKeyHex(sorted.flatMap(([k, v]) => [vString(k), v]))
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

// ---------------------------------------------------------------------------
// Datalog-to-SQL Compiler (DDL + Join / NOT EXISTS / Delta SQLite statements)
// ---------------------------------------------------------------------------

interface SqlJoinPlan {
  readonly sql: string
  readonly params: readonly SqliteParam[]
  readonly selectedVars: readonly { readonly varName: string; readonly colAlias: string }[]
  readonly selectedComplex: readonly { readonly atomIdx: number; readonly colIdx: number; readonly expr: Expr; readonly colAlias: string }[]
  readonly pushedNotIndices: ReadonlySet<number>
  readonly pushedCompareIndices: ReadonlySet<number>
}

interface TableSourceSpec {
  readonly mode: 'main' | 'delta' | 'del' | 'main_plus_del'
}

function tableExprFor(schema: CompiledRelationSchema, spec: TableSourceSpec, alias: string): {
  readonly fromClause: string
  readonly activeCond: string | null
} {
  if (spec.mode === 'delta') {
    return { fromClause: `"${schema.deltaTableName}" AS ${alias}`, activeCond: null }
  }
  if (spec.mode === 'del') {
    return { fromClause: `"${schema.delTableName}" AS ${alias}`, activeCond: null }
  }
  if (spec.mode === 'main_plus_del') {
    const colList = Array.from({ length: schema.arity }, (_, c) => `c${c}`).join(', ')
    const cols = colList.length > 0 ? `, ${colList}` : ''
    return {
      fromClause: `(SELECT tuple_key${cols} FROM "${schema.tableName}" WHERE weight > 0 UNION ALL SELECT tuple_key${cols} FROM "${schema.delTableName}") AS ${alias}`,
      activeCond: null,
    }
  }
  return { fromClause: `"${schema.tableName}" AS ${alias}`, activeCond: `${alias}.weight > 0` }
}

function buildPositiveJoinSql(
  posAtoms: readonly { readonly atom: Atom; readonly origIdx: number }[],
  body: readonly BodyLiteral[],
  schemas: ReadonlyMap<string, CompiledRelationSchema>,
  sourceSpecs: readonly TableSourceSpec[],
  fixedBindings: ReadonlyMap<string, DatalogValue>,
  allowNotPushdown: boolean,
  headFilter?: { readonly headArgs: readonly Expr[]; readonly candTableName: string },
): SqlJoinPlan | null {
  if (posAtoms.length === 0) return null

  const fromParts: string[] = []
  const whereParts: string[] = []
  const params: SqliteParam[] = []
  const varRef = new Map<string, string>() // varName -> SQL column ref like `t0.c1`
  const selectedVars: { readonly varName: string; readonly colAlias: string }[] = []
  const selectedComplex: { readonly atomIdx: number; readonly colIdx: number; readonly expr: Expr; readonly colAlias: string }[] = []
  const pushedNotIndices = new Set<number>()
  const pushedCompareIndices = new Set<number>()

  if (headFilter !== undefined) {
    fromParts.push(`"${headFilter.candTableName}" AS hc`)
    for (let h = 0; h < headFilter.headArgs.length; h += 1) {
      const ha = headFilter.headArgs[h]!
      if (ha.kind === 'var') {
        const existing = varRef.get(ha.name)
        if (existing === undefined) {
          varRef.set(ha.name, `hc.c${h}`)
          selectedVars.push({ varName: ha.name, colAlias: `v_${selectedVars.length}` })
        } else {
          whereParts.push(`hc.c${h} = ${existing}`)
        }
      } else if (ha.kind === 'literal') {
        whereParts.push(`hc.c${h} = ?`)
        params.push(valueToHex(ha.value))
      }
    }
  }

  for (let i = 0; i < posAtoms.length; i += 1) {
    const atom = posAtoms[i]!.atom
    const relKey = atomRelationKey(atom)
    const schema = schemas.get(relKey)
    if (schema === undefined) return null
    const alias = `t${i}`
    const spec = sourceSpecs[i] ?? { mode: 'main' as const }
    const tbl = tableExprFor(schema, spec, alias)
    fromParts.push(tbl.fromClause)
    if (tbl.activeCond !== null) whereParts.push(tbl.activeCond)

    const patterns = atomPatternArgs(atom)
    for (let col = 0; col < patterns.length; col += 1) {
      const pat = patterns[col]!
      const colRef = `${alias}.c${col}`
      if (pat.kind === 'wildcard') continue
      if (pat.kind === 'literal') {
        whereParts.push(`${colRef} = ?`)
        params.push(valueToHex(pat.value))
      } else if (pat.kind === 'var') {
        const fixed = fixedBindings.get(pat.name)
        if (fixed !== undefined) {
          whereParts.push(`${colRef} = ?`)
          params.push(valueToHex(fixed))
        } else {
          const prevRef = varRef.get(pat.name)
          if (prevRef === undefined) {
            varRef.set(pat.name, colRef)
            selectedVars.push({ varName: pat.name, colAlias: `v_${selectedVars.length}` })
          } else {
            whereParts.push(`${colRef} = ${prevRef}`)
          }
        }
      } else {
        selectedComplex.push({
          atomIdx: i,
          colIdx: col,
          expr: pat,
          colAlias: `x_${i}_${col}`,
        })
      }
    }
  }

  // Push down simple `==` and `!=` comparisons over already-bound variables / literals.
  for (let idx = 0; idx < body.length; idx += 1) {
    const lit = body[idx]!
    if (lit.kind !== 'compare') continue
    if (lit.op !== '==' && lit.op !== '!=') continue
    const sqlOp = lit.op === '==' ? '=' : '!='
    const resolveSide = (e: Expr): { readonly exprSql: string; readonly param?: SqliteParam } | null => {
      if (e.kind === 'literal') return { exprSql: '?', param: valueToHex(e.value) }
      if (e.kind === 'var') {
        const fixed = fixedBindings.get(e.name)
        if (fixed !== undefined) return { exprSql: '?', param: valueToHex(fixed) }
        const ref = varRef.get(e.name)
        if (ref !== undefined) return { exprSql: ref }
      }
      return null
    }
    const lhs = resolveSide(lit.left)
    const rhs = resolveSide(lit.right)
    if (lhs !== null && rhs !== null) {
      whereParts.push(`${lhs.exprSql} ${sqlOp} ${rhs.exprSql}`)
      if (lhs.param !== undefined) params.push(lhs.param)
      if (rhs.param !== undefined) params.push(rhs.param)
      pushedCompareIndices.add(idx)
    }
  }

  // Push down exact-key / simple `NOT EXISTS` negated atoms into SQLite WHERE clause.
  if (allowNotPushdown) {
    let negSeq = 0
    for (let idx = 0; idx < body.length; idx += 1) {
      const lit = body[idx]!
      if (lit.kind !== 'not') continue
      const negRelKey = atomRelationKey(lit.atom)
      const negSchema = schemas.get(negRelKey)
      if (negSchema === undefined) continue
      const patterns = atomPatternArgs(lit.atom)
      const negAlias = `n${negSeq}`
      const subConds: string[] = [`${negAlias}.weight > 0`]
      const subParams: SqliteParam[] = []
      let canPush = true
      for (let col = 0; col < patterns.length; col += 1) {
        const pat = patterns[col]!
        if (pat.kind === 'wildcard') continue
        if (pat.kind === 'literal') {
          subConds.push(`${negAlias}.c${col} = ?`)
          subParams.push(valueToHex(pat.value))
        } else if (pat.kind === 'var') {
          const fixed = fixedBindings.get(pat.name)
          if (fixed !== undefined) {
            subConds.push(`${negAlias}.c${col} = ?`)
            subParams.push(valueToHex(fixed))
          } else {
            const ref = varRef.get(pat.name)
            if (ref === undefined) {
              canPush = false
              break
            }
            subConds.push(`${negAlias}.c${col} = ${ref}`)
          }
        } else {
          canPush = false
          break
        }
      }
      if (canPush) {
        whereParts.push(
          `NOT EXISTS (SELECT 1 FROM "${negSchema.tableName}" AS ${negAlias} WHERE ${subConds.join(' AND ')})`,
        )
        params.push(...subParams)
        pushedNotIndices.add(idx)
        negSeq += 1
      }
    }
  }

  const selectCols: string[] = []
  for (const sv of selectedVars) {
    selectCols.push(`${varRef.get(sv.varName)!} AS "${sv.colAlias}"`)
  }
  for (const sc of selectedComplex) {
    selectCols.push(`t${sc.atomIdx}.c${sc.colIdx} AS "${sc.colAlias}"`)
  }
  if (selectCols.length === 0) selectCols.push('1 AS "_one"')

  const whereSql = whereParts.length > 0 ? ` WHERE ${whereParts.join(' AND ')}` : ''

  // Drive joins from the smallest selective table (`hc` candidate table, or `delta`/`del` tables)
  // using SQLite's `CROSS JOIN` ordering hint so SQLite never scans a 10k-row main table as outer loop!
  let fromSql: string
  if (headFilter !== undefined && fromParts.length > 1) {
    // `fromParts[0]` is `"candTable" AS hc`. Place `hc` first with `CROSS JOIN` so every main table
    // sees all `hc` columns bound and uses its multi-column index!
    fromSql = `${fromParts[0]!} CROSS JOIN ${fromParts.slice(1).join(' JOIN ')}`
  } else if (headFilter === undefined && fromParts.length > 1) {
    let deltaIdx = -1
    for (let i = 0; i < sourceSpecs.length; i += 1) {
      const m = sourceSpecs[i]?.mode
      if (m === 'delta' || m === 'del') {
        deltaIdx = i
        break
      }
    }
    if (deltaIdx >= 0) {
      const rest: string[] = []
      for (let i = 0; i < fromParts.length; i += 1) {
        if (i !== deltaIdx) rest.push(fromParts[i]!)
      }
      fromSql = `${fromParts[deltaIdx]!} CROSS JOIN ${rest.join(' JOIN ')}`
    } else {
      fromSql = fromParts.join(' JOIN ')
    }
  } else {
    fromSql = fromParts.join(' JOIN ')
  }

  const sql = `SELECT ${selectCols.join(', ')} FROM ${fromSql}${whereSql}`

  return {
    sql,
    params,
    selectedVars,
    selectedComplex,
    pushedNotIndices,
    pushedCompareIndices,
  }
}

/**
 * Compiles a stratified Datalog program into SQLite DDL (Z-set tables, delta tables,
 * watermark snapshot store, column indexes) and parameterized SQLite SELECT / NOT EXISTS /
 * DBSP delta statements.
 */
export function compileProgramToSql(
  input: string | DatalogProgram | AnalyzedProgram,
  options: AnalyzeOptions = {},
): CompiledSqlProgram {
  const analyzed: AnalyzedProgram =
    typeof input === 'string'
      ? analyzeProgram(parseProgram(input), options)
      : 'strata' in input
        ? input
        : analyzeProgram(input, options)

  const schemas = new Map<string, CompiledRelationSchema>()
  const ddl: string[] = [
    `CREATE TABLE IF NOT EXISTS "__watermarks" (watermark_id TEXT NOT NULL, relation TEXT NOT NULL, tuple_key TEXT NOT NULL, tuple_cbor BLOB NOT NULL, weight INTEGER NOT NULL, is_base INTEGER NOT NULL, PRIMARY KEY (watermark_id, relation, tuple_key));`,
  ]

  const relNames = Array.from(analyzed.relations.keys()).sort()
  for (let idx = 0; idx < relNames.length; idx += 1) {
    const relName = relNames[idx]!
    const info = analyzed.relations.get(relName)!
    const arity = storedArityForRelation(relName, info.arity)
    const baseName = sanitizeIdent(relName, idx)
    const tableName = baseName
    const deltaTableName = `${baseName}__delta`
    const delTableName = `${baseName}__del`
    const candTableName = `${baseName}__cand`

    const colDefs = Array.from({ length: arity }, (_, c) => `c${c} TEXT`).join(', ')
    const extraCols = colDefs.length > 0 ? `, ${colDefs}` : ''

    const relDdl: string[] = [
      `CREATE TABLE IF NOT EXISTS "${tableName}" (tuple_key TEXT PRIMARY KEY, tuple_cbor BLOB NOT NULL, weight INTEGER NOT NULL DEFAULT 1${extraCols});`,
      `CREATE TABLE IF NOT EXISTS "${deltaTableName}" (tuple_key TEXT PRIMARY KEY, tuple_cbor BLOB NOT NULL${extraCols});`,
      `CREATE TABLE IF NOT EXISTS "${delTableName}" (tuple_key TEXT PRIMARY KEY, tuple_cbor BLOB NOT NULL${extraCols});`,
      `CREATE TABLE IF NOT EXISTS "${candTableName}" (tuple_key TEXT PRIMARY KEY, tuple_cbor BLOB NOT NULL${extraCols});`,
    ]
    for (let c = 0; c < arity; c += 1) {
      relDdl.push(`CREATE INDEX IF NOT EXISTS "idx_${tableName}_c${c}" ON "${tableName}"(c${c});`)
    }
    if (arity >= 2) {
      relDdl.push(`CREATE INDEX IF NOT EXISTS "idx_${tableName}_c0_c1" ON "${tableName}"(c0, c1);`)
    }
    if (arity >= 3) {
      relDdl.push(`CREATE INDEX IF NOT EXISTS "idx_${tableName}_c0_c1_c2" ON "${tableName}"(c0, c1, c2);`)
      relDdl.push(`CREATE INDEX IF NOT EXISTS "idx_${tableName}_c1_c2" ON "${tableName}"(c1, c2);`)
    }
    if (arity >= 5) {
      relDdl.push(`CREATE INDEX IF NOT EXISTS "idx_${tableName}_c2_c3_c4" ON "${tableName}"(c2, c3, c4);`)
    }

    schemas.set(relName, {
      relation: relName,
      tableName,
      deltaTableName,
      delTableName,
      candTableName,
      arity,
      columns: info.columns,
      ddl: relDdl,
    })
    ddl.push(...relDdl)
  }

  const rules: CompiledSqlRule[] = []
  for (const stratum of analyzed.strata) {
    for (const { ruleIndex, rule } of stratum.rules) {
      const posAtoms: { readonly atom: Atom; readonly origIdx: number }[] = []
      let hasNegation = false
      let hasAggregate = false
      let hasRank = false
      for (let i = 0; i < rule.body.length; i += 1) {
        const lit = rule.body[i]!
        if (lit.kind === 'atom') posAtoms.push({ atom: lit.atom, origIdx: i })
        else if (lit.kind === 'not') hasNegation = true
        else if (lit.kind === 'aggregate') hasAggregate = true
        else if (lit.kind === 'rank') hasRank = true
      }

      const fullPlan = buildPositiveJoinSql(
        posAtoms,
        rule.body,
        schemas,
        posAtoms.map(() => ({ mode: 'main' as const })),
        new Map(),
        true,
      )
      const deltaSqls: string[] = []
      for (let d = 0; d < posAtoms.length; d += 1) {
        const specs = posAtoms.map((_, idx) => ({ mode: idx === d ? ('delta' as const) : ('main' as const) }))
        const dp = buildPositiveJoinSql(posAtoms, rule.body, schemas, specs, new Map(), true)
        if (dp !== null) deltaSqls.push(dp.sql)
      }

      const usesResidualFilter =
        fullPlan === null ||
        fullPlan.selectedComplex.length > 0 ||
        rule.body.some(
          (l, idx) =>
            l.kind === 'bind' ||
            l.kind === 'builtin' ||
            l.kind === 'aggregate' ||
            l.kind === 'rank' ||
            (l.kind === 'compare' && !fullPlan.pushedCompareIndices.has(idx)) ||
            (l.kind === 'not' && !fullPlan.pushedNotIndices.has(idx)),
        )

      rules.push({
        ruleIndex,
        stratumIndex: stratum.index,
        headPredicate: rule.head.predicate,
        sql: fullPlan?.sql ?? 'SELECT 1 AS "_one"',
        deltaSqls,
        hasNegation,
        hasAggregate,
        hasRank,
        usesResidualFilter,
      })
    }
  }

  return { analyzed, schemas, ddl, rules }
}

// ---------------------------------------------------------------------------
// Incremental DBSP Z-set + DRed SQLite Evaluator
// ---------------------------------------------------------------------------

interface StratumDepIndex {
  readonly positiveInputs: ReadonlySet<string>
  readonly negativeInputs: ReadonlySet<string>
  readonly nonMonotoneInputs: ReadonlySet<string>
  readonly hasNonMonotoneRule: boolean
  readonly nonMonotoneRels: readonly string[]
  readonly nonMonotoneRules: AnalyzedProgram['strata'][number]['rules']
  readonly nonMonotoneRuleInputs: ReadonlySet<string>
  readonly monotoneRels: readonly string[]
  readonly monotoneRules: AnalyzedProgram['strata'][number]['rules']
  readonly monotoneInputs: ReadonlySet<string>
}

interface SchemaSqlCache {
  readonly upsertMainSql: string
  readonly deleteMainKeySql: string
  readonly clearMainSql: string
  readonly auxInsertSql: ReadonlyMap<string, string>
}

function buildSchemaSqlCache(schemas: ReadonlyMap<string, CompiledRelationSchema>): Map<string, SchemaSqlCache> {
  const out = new Map<string, SchemaSqlCache>()
  for (const [rel, schema] of schemas.entries()) {
    const colNames = Array.from({ length: schema.arity }, (_, c) => `c${c}`)
    const mainCols = ['tuple_key', 'tuple_cbor', 'weight', ...colNames]
    const mainPlaceholders = mainCols.map(() => '?').join(', ')
    const auxCols = ['tuple_key', 'tuple_cbor', ...colNames]
    const auxPlaceholders = auxCols.map(() => '?').join(', ')
    const auxInsertSql = new Map<string, string>([
      [schema.deltaTableName, `INSERT OR REPLACE INTO "${schema.deltaTableName}" (${auxCols.join(', ')}) VALUES (${auxPlaceholders})`],
      [schema.delTableName, `INSERT OR REPLACE INTO "${schema.delTableName}" (${auxCols.join(', ')}) VALUES (${auxPlaceholders})`],
      [schema.candTableName, `INSERT OR REPLACE INTO "${schema.candTableName}" (${auxCols.join(', ')}) VALUES (${auxPlaceholders})`],
    ])
    out.set(rel, {
      upsertMainSql: `INSERT OR REPLACE INTO "${schema.tableName}" (${mainCols.join(', ')}) VALUES (${mainPlaceholders})`,
      deleteMainKeySql: `DELETE FROM "${schema.tableName}" WHERE tuple_key = ?`,
      clearMainSql: `DELETE FROM "${schema.tableName}"`,
      auxInsertSql,
    })
  }
  return out
}

function ruleHasNonMonotone(rule: RuleStmt): boolean {
  for (const lit of rule.body) {
    if (lit.kind === 'aggregate' || lit.kind === 'rank') return true
  }
  return false
}

function collectRuleInputRels(rule: RuleStmt, out: Set<string>): void {
  const scan = (lits: readonly BodyLiteral[]): void => {
    for (const lit of lits) {
      if (lit.kind === 'atom' || lit.kind === 'not') {
        out.add(atomRelationKey(lit.atom))
      } else if (lit.kind === 'aggregate') {
        scan(lit.body)
      } else if (lit.kind === 'rank' && lit.body !== undefined) {
        scan(lit.body)
      }
    }
  }
  scan(rule.body)
}

function buildStratumDepIndices(analyzed: AnalyzedProgram): readonly StratumDepIndex[] {
  return analyzed.strata.map(stratum => {
    const pos = new Set<string>()
    const neg = new Set<string>()
    const nonMono = new Set<string>()
    let hasNonMonotoneRule = false

    const nonMonoRelSet = new Set<string>()
    for (const { rule } of stratum.rules) {
      if (ruleHasNonMonotone(rule)) {
        hasNonMonotoneRule = true
        nonMonoRelSet.add(rule.head.predicate)
      }
    }

    const nonMonotoneRules: AnalyzedProgram['strata'][number]['rules'][number][] = []
    const monotoneRules: AnalyzedProgram['strata'][number]['rules'][number][] = []
    const nonMonotoneRuleInputs = new Set<string>()
    const monotoneInputs = new Set<string>()

    for (const entry of stratum.rules) {
      const { rule } = entry
      const scanBody = (lits: readonly BodyLiteral[], inAggOrRank: boolean): void => {
        for (const lit of lits) {
          if (lit.kind === 'atom') {
            const k = atomRelationKey(lit.atom)
            if (inAggOrRank) nonMono.add(k)
            else pos.add(k)
          } else if (lit.kind === 'not') {
            const k = atomRelationKey(lit.atom)
            if (inAggOrRank) nonMono.add(k)
            else neg.add(k)
          } else if (lit.kind === 'aggregate') {
            hasNonMonotoneRule = true
            scanBody(lit.body, true)
          } else if (lit.kind === 'rank') {
            hasNonMonotoneRule = true
            if (lit.body !== undefined) scanBody(lit.body, true)
          }
        }
      }
      const hasRuleRank = rule.body.some(l => l.kind === 'rank' && l.body === undefined)
      if (hasRuleRank) hasNonMonotoneRule = true
      scanBody(rule.body, hasRuleRank)

      if (nonMonoRelSet.has(rule.head.predicate)) {
        nonMonotoneRules.push(entry)
        collectRuleInputRels(rule, nonMonotoneRuleInputs)
      } else {
        monotoneRules.push(entry)
        collectRuleInputRels(rule, monotoneInputs)
      }
    }

    const nonMonotoneRels = stratum.relations.filter(r => nonMonoRelSet.has(r))
    const monotoneRels = stratum.relations.filter(r => !nonMonoRelSet.has(r))

    return {
      positiveInputs: pos,
      negativeInputs: neg,
      nonMonotoneInputs: nonMono,
      hasNonMonotoneRule,
      nonMonotoneRels,
      nonMonotoneRules,
      nonMonotoneRuleInputs,
      monotoneRels,
      monotoneRules,
      monotoneInputs,
    }
  })
}

export class SqlDbspEvaluator {
  readonly compiled: CompiledSqlProgram
  readonly analyzed: AnalyzedProgram

  private readonly driver: SqliteDriver
  private readonly ownsDriver: boolean
  private readonly hooks: EvaluatorHooks
  private readonly schedule: Readonly<DatalogCostSchedule>
  private readonly defaultRecomputeThresholdRatio: number
  private readonly stratumDeps: readonly StratumDepIndex[]
  private readonly schemaSql: ReadonlyMap<string, SchemaSqlCache>

  // Fast decode cache: canonical CBOR value hex -> DatalogValue
  private readonly valueDecodeCache = new Map<string, DatalogValue>()

  // In-memory active key set per relation (strictly synchronized with SQLite `weight > 0` rows)
  private readonly activeKeys = new Map<string, Set<string>>()

  // Authoritative base/imported/view Z-set weights (keyed by relation -> tupleKeyHex -> { weight, tuple })
  private readonly baseZSets = new Map<string, Map<string, { weight: number; tuple: DatalogTuple }>>()
  private readonly importedFacts = new Map<string, Map<string, DatalogTuple>>()
  private readonly viewFacts = new Map<string, Map<string, DatalogTuple>>()

  // Watermark snapshots (in-memory mirror of base Z-sets + window delta count for cost-cutoff decisions)
  private readonly watermarkMeta = new Map<
    string,
    {
      readonly baseZSets: Map<string, Map<string, { weight: number; tuple: DatalogTuple }>>
      readonly importedFacts: Map<string, Map<string, DatalogTuple>>
      readonly viewFacts: Map<string, Map<string, DatalogTuple>>
      readonly windowDeltas: FactDelta[]
    }
  >()
  private latestWatermarkId: string | null = null

  private _usage: DatalogUsageVector = createEmptyUsage()
  private _totalFuel = 0
  private _gcStats: GcStats = { expiredTuples: 0, activeBuckets: {} }
  private _checks: readonly CheckResult[] = []
  private _usedPredicateProgram = false
  private savepointSeq = 0

  constructor(
    input: string | DatalogProgram | AnalyzedProgram,
    options: SqlDbspOptions = {},
  ) {
    this.compiled = compileProgramToSql(input, options)
    this.analyzed = this.compiled.analyzed
    this.driver = options.driver ?? createNodeSqliteDriver(':memory:')
    this.ownsDriver = options.driver === undefined
    this.hooks = options.hooks ?? {}
    this.schedule = options.costSchedule ?? DEFAULT_COST_SCHEDULE
    this.defaultRecomputeThresholdRatio = options.recomputeThresholdRatio ?? 0.5
    this.stratumDeps = buildStratumDepIndices(this.analyzed)
    this.schemaSql = buildSchemaSqlCache(this.compiled.schemas)
    for (const rel of this.compiled.schemas.keys()) {
      this.activeKeys.set(rel, new Set())
    }

    // Initialize SQLite schema
    for (const stmt of this.compiled.ddl) {
      this.driver.exec(stmt)
    }

    const meter = new SqlFuelMeter(this.schedule, options.maxFuel)

    const initSp = `sp_dbsp_init_${++this.savepointSeq}`
    this.driver.exec(`SAVEPOINT ${initSp}`)
    try {
      // 1. Load inline ground facts
      const emptyBinding: Binding = new Map()
      for (const fact of this.analyzed.program.facts) {
        const tuple: DatalogValue[] = []
        for (const arg of fact.args) {
          const val = evalExpr(arg, emptyBinding, meter)
          if (val === null) {
            throw new Error(`Failed to evaluate ground fact '${fact.predicate}'`)
          }
          tuple.push(val)
        }
        this.insertInitialBase('base', fact.predicate, tuple, meter)
      }

      // 2. Load programmatic base facts
      if (options.facts !== undefined) {
        for (const [pred, tuples] of Object.entries(options.facts)) {
          for (const tuple of tuples) {
            this.insertInitialBase('base', pred, tuple, meter)
          }
        }
      }

      // 3. Load imported relations & domain views
      if (options.imported !== undefined) {
        for (const entry of options.imported) {
          const relKey = `imported::${entry.predicate}`
          this.insertInitialBase('imported', relKey, [entry.source, ...entry.tuple], meter)
        }
      }
      if (options.views !== undefined) {
        for (const entry of options.views) {
          const relKey = `view::${entry.predicate}`
          this.insertInitialBase('view', relKey, [entry.domain, ...entry.tuple], meter)
        }
      }

      // 4. Tumbling-window bucket GC
      this._gcStats = this.runWindowGc(options.currentTime, options.windowOverrides)

      // 5. Full stratified semi-naive evaluation over SQLite tables
      this.evaluateAllStrataFromScratch(meter)

      // 6. Evaluate checks
      this._checks = this.runChecks(meter)
      this._usage = meter.snapshot()
      this._totalFuel = meter.totalFuel
      this.driver.exec(`RELEASE SAVEPOINT ${initSp}`)
    } catch (err: unknown) {
      this.driver.exec(`ROLLBACK TO SAVEPOINT ${initSp}`)
      this.driver.exec(`RELEASE SAVEPOINT ${initSp}`)
      throw err
    }
  }

  get usage(): DatalogUsageVector {
    return { ...this._usage }
  }

  get totalFuel(): number {
    return this._totalFuel
  }

  get gcStats(): GcStats {
    return this._gcStats
  }

  get checks(): readonly CheckResult[] {
    return this._checks
  }

  get allChecksPassed(): boolean {
    return this._checks.every(c => c.passed)
  }

  get usedPredicateProgram(): boolean {
    return this._usedPredicateProgram
  }

  close(): void {
    if (this.ownsDriver) {
      this.driver.close?.()
    }
  }

  /** Returns all tuples in `relation` in deterministic canonical order. */
  query(relation: string): readonly DatalogTuple[] {
    const schema = this.compiled.schemas.get(relation)
    if (schema === undefined) return []
    const rows = this.driver.query(
      `SELECT tuple_cbor FROM "${schema.tableName}" WHERE weight > 0`,
    )
    const tuples: DatalogTuple[] = rows.map(r => decodeTuple(r.tuple_cbor as Uint8Array))
    tuples.sort(compareTuples)
    return tuples
  }

  /** Returns true iff exact tuple is in `relation`. */
  contains(relation: string, tuple: DatalogTuple): boolean {
    const keys = this.activeKeys.get(relation)
    if (keys === undefined) return false
    return keys.has(tupleKeyHex(tuple))
  }

  /** Returns all relation names currently holding at least one tuple. */
  relationNames(): readonly string[] {
    const names: string[] = []
    for (const [relName, keys] of this.activeKeys.entries()) {
      if (keys.size > 0) names.push(relName)
    }
    names.sort()
    return names
  }

  /** Standard `can(principal, action, resource)` query with enforcement kind and on-demand provenance. */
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
   * Re-runs all `check` / `reject` constraints against the current SQLite relation state.
   */
  evaluateChecks(maxFuel?: number): readonly CheckResult[] {
    const meter = new SqlFuelMeter(this.schedule, maxFuel)
    this._checks = this.runChecks(meter)
    return this._checks
  }

  /**
   * Saves a canonical snapshot of all current base & derived SQLite relations at `watermarkId`.
   * Subsequent retractions above this watermark can either run incremental DRed or recompute
   * from the watermark snapshot when cheaper.
   */
  snapshotWatermark(watermarkId: string): WatermarkSnapshot {
    this.driver.run('DELETE FROM "__watermarks" WHERE watermark_id = ?', [watermarkId])
    const relationCounts: Record<string, number> = {}
    let totalTuples = 0

    for (const [relName, schema] of this.compiled.schemas.entries()) {
      const rows = this.driver.query(
        `SELECT tuple_key, tuple_cbor, weight FROM "${schema.tableName}" WHERE weight > 0`,
      )
      const baseMap = this.baseZSets.get(relName)
      for (const r of rows) {
        const key = r.tuple_key as string
        const isBase = baseMap !== undefined && (baseMap.get(key)?.weight ?? 0) > 0 ? 1 : 0
        this.driver.run(
          `INSERT INTO "__watermarks" (watermark_id, relation, tuple_key, tuple_cbor, weight, is_base) VALUES (?, ?, ?, ?, ?, ?)`,
          [watermarkId, relName, key, r.tuple_cbor as Uint8Array, Number(r.weight), isBase],
        )
      }
      if (rows.length > 0) {
        relationCounts[relName] = rows.length
        totalTuples += rows.length
      }
    }

    const cloneZSets = new Map<string, Map<string, { weight: number; tuple: DatalogTuple }>>()
    for (const [rel, m] of this.baseZSets.entries()) {
      const inner = new Map<string, { weight: number; tuple: DatalogTuple }>()
      for (const [k, v] of m.entries()) inner.set(k, { weight: v.weight, tuple: v.tuple })
      cloneZSets.set(rel, inner)
    }
    const cloneImported = new Map<string, Map<string, DatalogTuple>>()
    for (const [rel, m] of this.importedFacts.entries()) cloneImported.set(rel, new Map(m))
    const cloneViews = new Map<string, Map<string, DatalogTuple>>()
    for (const [rel, m] of this.viewFacts.entries()) cloneViews.set(rel, new Map(m))

    this.watermarkMeta.set(watermarkId, {
      baseZSets: cloneZSets,
      importedFacts: cloneImported,
      viewFacts: cloneViews,
      windowDeltas: [],
    })
    this.latestWatermarkId = watermarkId

    return { id: watermarkId, relationCounts, totalTuples }
  }

  /**
   * Restores the exact SQLite relation state captured at `watermarkId` and optionally replays
   * `replayDeltas` forward from that watermark.
   */
  rewindToWatermark(
    watermarkId: string,
    replayDeltas: readonly FactDelta[] = [],
    options: { readonly maxFuel?: number } = {},
  ): DeltaApplyResult {
    const meta = this.watermarkMeta.get(watermarkId)
    if (meta === undefined) {
      throw new Error(`Unknown watermark snapshot '${watermarkId}'`)
    }

    const meter = new SqlFuelMeter(this.schedule, options.maxFuel)
    const beforeCounts = new Map<string, Map<string, DatalogTuple>>()
    for (const relName of this.compiled.schemas.keys()) {
      const cur = new Map<string, DatalogTuple>()
      for (const t of this.query(relName)) cur.set(tupleKeyHex(t), t)
      beforeCounts.set(relName, cur)
    }

    // Restore SQLite tables from __watermarks
    for (const schema of this.compiled.schemas.values()) {
      this.clearMainTable(schema)
    }
    const snapRows = this.driver.query(
      `SELECT relation, tuple_key, tuple_cbor, weight FROM "__watermarks" WHERE watermark_id = ?`,
      [watermarkId],
    )
    for (const r of snapRows) {
      const rel = r.relation as string
      const schema = this.compiled.schemas.get(rel)
      if (schema === undefined) continue
      const cbor = r.tuple_cbor as Uint8Array
      const tuple = decodeTuple(cbor)
      this.upsertMainRow(schema, r.tuple_key as string, cbor, tuple, Number(r.weight))
      meter.charge('pageWrites', 1)
      meter.charge('casBytes', cbor.length)
    }

    // Restore in-memory Z-sets
    this.baseZSets.clear()
    for (const [rel, m] of meta.baseZSets.entries()) {
      const inner = new Map<string, { weight: number; tuple: DatalogTuple }>()
      for (const [k, v] of m.entries()) inner.set(k, { weight: v.weight, tuple: v.tuple })
      this.baseZSets.set(rel, inner)
    }
    this.importedFacts.clear()
    for (const [rel, m] of meta.importedFacts.entries()) this.importedFacts.set(rel, new Map(m))
    this.viewFacts.clear()
    for (const [rel, m] of meta.viewFacts.entries()) this.viewFacts.set(rel, new Map(m))
    meta.windowDeltas.length = 0

    if (replayDeltas.length > 0) {
      const replayRes = this.applyDeltasIncremental(replayDeltas, meter)
      for (const d of replayDeltas) meta.windowDeltas.push(d)
      this._checks = this.runChecks(meter)
      this._usage = meter.snapshot()
      this._totalFuel = meter.totalFuel
      return {
        ...replayRes,
        strategy: 'watermark-recompute',
        usage: meter.snapshot(),
        totalFuel: meter.totalFuel,
      }
    }

    const inserted: Record<string, number> = {}
    const deleted: Record<string, number> = {}
    let affected = 0
    for (const relName of this.compiled.schemas.keys()) {
      const prev = beforeCounts.get(relName) ?? new Map<string, DatalogTuple>()
      const nowTuples = this.query(relName)
      const nowKeys = new Set<string>()
      let ins = 0
      for (const t of nowTuples) {
        const k = tupleKeyHex(t)
        nowKeys.add(k)
        if (!prev.has(k)) ins += 1
      }
      let del = 0
      for (const k of prev.keys()) {
        if (!nowKeys.has(k)) del += 1
      }
      if (ins > 0) inserted[relName] = ins
      if (del > 0) deleted[relName] = del
      affected += ins + del
    }

    this._checks = this.runChecks(meter)
    this._usage = meter.snapshot()
    this._totalFuel = meter.totalFuel
    return {
      strategy: 'watermark-recompute',
      inserted,
      deleted,
      affectedTuples: affected,
      usage: meter.snapshot(),
      totalFuel: meter.totalFuel,
    }
  }

  /**
   * Applies weighted DBSP Z-set deltas (`weight: +1 | -1`) to base/imported/view relations
   * and incrementally maintains all strata using DBSP + DRed (Delete-and-Rederive).
   * Automatically rolls back atomically on `FuelExhaustedError`.
   */
  applyDeltas(
    deltas: readonly FactDelta[],
    options: ApplyDeltaOptions = {},
  ): DeltaApplyResult {
    const watermarkId = options.watermarkId ?? this.latestWatermarkId
    const thresholdRatio = options.recomputeThresholdRatio ?? this.defaultRecomputeThresholdRatio

    // Cost cutoff: if we have a watermark snapshot with a recorded window above it and
    // this batch retracts more than `thresholdRatio` of the window facts, recomputing from
    // the watermark snapshot is cheaper than heavy incremental retraction!
    if (watermarkId !== null) {
      const meta = this.watermarkMeta.get(watermarkId)
      if (meta !== undefined && meta.windowDeltas.length > 0) {
        const retractions = deltas.filter(d => d.weight < 0)
        if (retractions.length > 0 && retractions.length / meta.windowDeltas.length >= thresholdRatio) {
          // Compute net surviving window deltas above the watermark
          const surviving = coalesceWindowDeltas([...meta.windowDeltas, ...deltas])
          return this.rewindToWatermark(watermarkId, surviving, {
            ...(options.maxFuel !== undefined ? { maxFuel: options.maxFuel } : {}),
          })
        }
      }
    }

    const meter = new SqlFuelMeter(this.schedule, options.maxFuel)
    const sp = `sp_dbsp_${++this.savepointSeq}`
    const undoBase: Array<{
      readonly relKey: string
      readonly keyHex: string
      readonly prev: { weight: number; tuple: DatalogTuple } | undefined
    }> = []
    const undoImp: Array<{ readonly relKey: string; readonly keyHex: string; readonly prev: DatalogTuple | undefined }> = []
    const undoView: Array<{ readonly relKey: string; readonly keyHex: string; readonly prev: DatalogTuple | undefined }> = []

    this.driver.exec(`SAVEPOINT ${sp}`)
    try {
      const result = this.applyDeltasIncremental(deltas, meter, undoBase, undoImp, undoView)
      this._checks = this.runChecks(meter)
      this.driver.exec(`RELEASE SAVEPOINT ${sp}`)

      if (this.latestWatermarkId !== null) {
        const meta = this.watermarkMeta.get(this.latestWatermarkId)
        if (meta !== undefined) {
          for (const d of deltas) meta.windowDeltas.push(d)
        }
      }

      this._usage = meter.snapshot()
      this._totalFuel = meter.totalFuel
      return {
        ...result,
        usage: meter.snapshot(),
        totalFuel: meter.totalFuel,
      }
    } catch (err: unknown) {
      this.driver.exec(`ROLLBACK TO SAVEPOINT ${sp}`)
      this.driver.exec(`RELEASE SAVEPOINT ${sp}`)
      for (let i = undoBase.length - 1; i >= 0; i -= 1) {
        const u = undoBase[i]!
        const m = this.baseZSets.get(u.relKey)
        if (m !== undefined) {
          if (u.prev === undefined) m.delete(u.keyHex)
          else m.set(u.keyHex, u.prev)
        }
      }
      for (let i = undoImp.length - 1; i >= 0; i -= 1) {
        const u = undoImp[i]!
        const m = this.importedFacts.get(u.relKey)
        if (m !== undefined) {
          if (u.prev === undefined) m.delete(u.keyHex)
          else m.set(u.keyHex, u.prev)
        }
      }
      for (let i = undoView.length - 1; i >= 0; i -= 1) {
        const u = undoView[i]!
        const m = this.viewFacts.get(u.relKey)
        if (m !== undefined) {
          if (u.prev === undefined) m.delete(u.keyHex)
          else m.set(u.keyHex, u.prev)
        }
      }
      this.rebuildActiveKeysFromSqlite()
      throw err
    }
  }

  // -------------------------------------------------------------------------
  // Core DBSP Z-set + DRed incremental maintenance engine
  // -------------------------------------------------------------------------

  private applyDeltasIncremental(
    deltas: readonly FactDelta[],
    meter: SqlFuelMeter,
    undoBase?: Array<{ readonly relKey: string; readonly keyHex: string; readonly prev: { weight: number; tuple: DatalogTuple } | undefined }>,
    undoImp?: Array<{ readonly relKey: string; readonly keyHex: string; readonly prev: DatalogTuple | undefined }>,
    undoView?: Array<{ readonly relKey: string; readonly keyHex: string; readonly prev: DatalogTuple | undefined }>,
  ): Omit<DeltaApplyResult, 'usage' | 'totalFuel'> {
    const globalIns = new Map<string, Map<string, DatalogTuple>>()
    const globalDel = new Map<string, Map<string, DatalogTuple>>()

    const ensureDeltaMap = (
      outer: Map<string, Map<string, DatalogTuple>>,
      rel: string,
    ): Map<string, DatalogTuple> => {
      let m = outer.get(rel)
      if (m === undefined) {
        m = new Map()
        outer.set(rel, m)
      }
      return m
    }

    // Step 1: Apply weighted Z-set deltas to base/imported/view relations.
    for (const d of deltas) {
      const kind = d.kind ?? 'base'
      const relKey =
        kind === 'imported'
          ? `imported::${d.relation}`
          : kind === 'view'
            ? `view::${d.relation}`
            : d.relation
      const schema = this.compiled.schemas.get(relKey)
      if (schema === undefined) continue

      const fullTuple: DatalogTuple =
        kind === 'base'
          ? d.tuple
          : d.scope !== undefined
            ? [d.scope, ...d.tuple]
            : d.tuple
      const encoded = encodeTuple(fullTuple)
      const keyHex = bytesToHex(encoded)

      let relZSet = this.baseZSets.get(relKey)
      if (relZSet === undefined) {
        relZSet = new Map()
        this.baseZSets.set(relKey, relZSet)
      }
      const prevEntry = relZSet.get(keyHex)
      undoBase?.push({
        relKey,
        keyHex,
        prev: prevEntry === undefined ? undefined : { weight: prevEntry.weight, tuple: prevEntry.tuple },
      })
      const prevWeight = prevEntry?.weight ?? 0
      const nextWeight = prevWeight + d.weight

      if (nextWeight <= 0) {
        relZSet.delete(keyHex)
      } else {
        relZSet.set(keyHex, { weight: nextWeight, tuple: fullTuple })
      }

      // Maintain imported/view lookup mirrors for provenance
      if (kind === 'imported') {
        let m = this.importedFacts.get(relKey)
        if (m === undefined) { m = new Map(); this.importedFacts.set(relKey, m) }
        undoImp?.push({ relKey, keyHex, prev: m.get(keyHex) })
        if (nextWeight > 0) m.set(keyHex, fullTuple)
        else m.delete(keyHex)
      } else if (kind === 'view') {
        let m = this.viewFacts.get(relKey)
        if (m === undefined) { m = new Map(); this.viewFacts.set(relKey, m) }
        undoView?.push({ relKey, keyHex, prev: m.get(keyHex) })
        if (nextWeight > 0) m.set(keyHex, fullTuple)
        else m.delete(keyHex)
      }

      // DBSP distinct operator: set transition 0->1 or 1->0
      const wasPresent = prevWeight > 0
      const nowPresent = nextWeight > 0
      if (!wasPresent && nowPresent) {
        this.upsertMainRow(schema, keyHex, encoded, fullTuple, nextWeight)
        meter.charge('pageWrites', 1)
        meter.charge('casBytes', encoded.length)
        ensureDeltaMap(globalIns, relKey).set(keyHex, fullTuple)
        globalDel.get(relKey)?.delete(keyHex)
      } else if (wasPresent && !nowPresent) {
        this.deleteMainRow(schema, keyHex)
        meter.charge('pageWrites', 1)
        ensureDeltaMap(globalDel, relKey).set(keyHex, fullTuple)
        globalIns.get(relKey)?.delete(keyHex)
      } else if (nowPresent) {
        this.driver.run(`UPDATE "${schema.tableName}" SET weight = ? WHERE tuple_key = ?`, [
          nextWeight,
          keyHex,
        ])
      }
    }

    // Step 2: Populate SQLite `__del` tables for base deletions so lower-stratum pre-image joins work.
    for (const [rel, delMap] of globalDel.entries()) {
      const schema = this.compiled.schemas.get(rel)
      if (schema !== undefined) this.replaceAuxTable(schema, schema.delTableName, delMap)
    }

    const hasChangeIn = (rels: ReadonlySet<string>): boolean => {
      for (const r of rels) {
        if ((globalIns.get(r)?.size ?? 0) > 0 || (globalDel.get(r)?.size ?? 0) > 0) return true
      }
      return false
    }

    // Step 3: Propagate deltas across strata in topological order (0 .. maxStratum).
    for (let sIdx = 0; sIdx < this.analyzed.strata.length; sIdx += 1) {
      const stratum = this.analyzed.strata[sIdx]!
      if (stratum.rules.length === 0) continue

      const deps = this.stratumDeps[sIdx]!

      // Step 3a: Monotone / recursive rules first so aggregates/ranks in the same stratum see
      // same-stratum monotone deltas.
      if (deps.monotoneRules.length > 0 && hasChangeIn(deps.monotoneInputs)) {
        const monoStratum: AnalyzedProgram['strata'][number] =
          deps.nonMonotoneRules.length === 0
            ? stratum
            : {
                index: stratum.index,
                recursive: stratum.recursive,
                relations: deps.monotoneRels,
                rules: deps.monotoneRules,
              }
        this.maintainStratumDred(monoStratum, globalIns, globalDel, meter)
      }

      // Step 3b: Non-monotone head relations (aggregates / ranks) in this stratum are never
      // recursive by stratification; recompute ONLY those specific relations when THEIR inputs change.
      let nonMonoChanged = false
      if (deps.nonMonotoneRules.length > 0 && hasChangeIn(deps.nonMonotoneRuleInputs)) {
        const subStratum: AnalyzedProgram['strata'][number] = {
          index: stratum.index,
          recursive: false,
          relations: deps.nonMonotoneRels,
          rules: deps.nonMonotoneRules,
        }
        const beforeCount = deps.nonMonotoneRels.reduce(
          (acc, r) => acc + (globalIns.get(r)?.size ?? 0) + (globalDel.get(r)?.size ?? 0),
          0,
        )
        this.recomputeNonRecursiveStratum(subStratum, globalIns, globalDel, meter)
        const afterCount = deps.nonMonotoneRels.reduce(
          (acc, r) => acc + (globalIns.get(r)?.size ?? 0) + (globalDel.get(r)?.size ?? 0),
          0,
        )
        nonMonoChanged = afterCount !== beforeCount
      }

      // Step 3c: If non-monotone rules emitted new deltas consumed by monotone rules in the same
      // stratum, propagate them via incremental DRed.
      if (nonMonoChanged && deps.monotoneRules.length > 0 && hasChangeIn(deps.monotoneInputs)) {
        const monoStratum: AnalyzedProgram['strata'][number] = {
          index: stratum.index,
          recursive: stratum.recursive,
          relations: deps.monotoneRels,
          rules: deps.monotoneRules,
        }
        this.maintainStratumDred(monoStratum, globalIns, globalDel, meter)
      }
    }

    // Clean up auxiliary `__del` tables
    for (const rel of globalDel.keys()) {
      const schema = this.compiled.schemas.get(rel)
      if (schema !== undefined) this.driver.run(`DELETE FROM "${schema.delTableName}"`)
    }

    const inserted: Record<string, number> = {}
    const deleted: Record<string, number> = {}
    let affectedTuples = 0
    for (const [rel, m] of globalIns.entries()) {
      if (m.size > 0) {
        inserted[rel] = m.size
        affectedTuples += m.size
      }
    }
    for (const [rel, m] of globalDel.entries()) {
      if (m.size > 0) {
        deleted[rel] = m.size
        affectedTuples += m.size
      }
    }

    return { strategy: 'incremental-dred', inserted, deleted, affectedTuples }
  }

  private recomputeNonRecursiveStratum(
    stratum: AnalyzedProgram['strata'][number],
    globalIns: Map<string, Map<string, DatalogTuple>>,
    globalDel: Map<string, Map<string, DatalogTuple>>,
    meter: SqlFuelMeter,
  ): void {
    // Snapshot previous tuples for derived relations in this stratum
    const prevByRel = new Map<string, Map<string, DatalogTuple>>()
    const nextByRel = new Map<string, Map<string, DatalogTuple>>()

    for (const rel of stratum.relations) {
      const schema = this.compiled.schemas.get(rel)
      if (schema === undefined) continue
      const prev = new Map<string, DatalogTuple>()
      const rows = this.driver.query(`SELECT tuple_key, tuple_cbor FROM "${schema.tableName}" WHERE weight > 0`)
      for (const r of rows) prev.set(r.tuple_key as string, decodeTuple(r.tuple_cbor as Uint8Array))
      prevByRel.set(rel, prev)

      // Seed next with any surviving base facts in `rel`
      const next = new Map<string, DatalogTuple>()
      const baseMap = this.baseZSets.get(rel)
      if (baseMap !== undefined) {
        for (const [k, v] of baseMap.entries()) {
          if (v.weight > 0) next.set(k, v.tuple)
        }
      }
      nextByRel.set(rel, next)
    }

    // Evaluate all rules in this stratum against current SQLite state
    // (Run to local fixpoint in case of multi-hop non-recursive rules within same stratum.)
    // First reset stratum tables to base facts so stale derivations don't feed sibling rules.
    for (const rel of stratum.relations) {
      const schema = this.compiled.schemas.get(rel)
      if (schema === undefined) continue
      this.clearMainTable(schema)
      const relNext = nextByRel.get(rel) ?? new Map<string, DatalogTuple>()
      for (const [k, t] of relNext.entries()) {
        const cbor = encodeTuple(t)
        this.upsertMainRow(schema, k, cbor, t, 1)
      }
    }

    let changed = true
    while (changed) {
      changed = false
      for (const { rule } of stratum.rules) {
        const produced = this.evaluateRuleFull(rule, meter)
        const headRel = rule.head.predicate
        const schema = this.compiled.schemas.get(headRel)!
        const target = nextByRel.get(headRel)!
        for (const [k, t] of produced.entries()) {
          if (!target.has(k)) {
            target.set(k, t)
            const cbor = encodeTuple(t)
            this.upsertMainRow(schema, k, cbor, t, 1)
            meter.charge('pageWrites', 1)
            meter.charge('casBytes', cbor.length)
            changed = true
          }
        }
      }
    }

    // Compute exact net Δ+ and Δ- for downstream strata
    for (const rel of stratum.relations) {
      const prev = prevByRel.get(rel) ?? new Map<string, DatalogTuple>()
      const next = nextByRel.get(rel) ?? new Map<string, DatalogTuple>()
      const insMap = new Map<string, DatalogTuple>()
      const delMap = new Map<string, DatalogTuple>()
      for (const [k, t] of next.entries()) {
        if (!prev.has(k)) insMap.set(k, t)
      }
      for (const [k, t] of prev.entries()) {
        if (!next.has(k)) delMap.set(k, t)
      }
      if (insMap.size > 0) globalIns.set(rel, insMap)
      if (delMap.size > 0) {
        globalDel.set(rel, delMap)
        const schema = this.compiled.schemas.get(rel)
        if (schema !== undefined) this.replaceAuxTable(schema, schema.delTableName, delMap)
      }
    }
  }

  /**
   * Implements Delete-and-Rederive (DRed) inside stratum `stratum` using indexed SQLite delta joins:
   *  1. Over-delete: propagate lower-stratum `Δ-` (positive) & `Δ+` (negated) and recursive `waveDelete`
   *     to fixpoint against pre-deletion tables, then provisionally remove over-deleted derived tuples.
   *  2. Rederive seed: check every over-deleted tuple for alternative support in the surviving tables.
   *  3. Semi-naive insert/rederive fixpoint: propagate rederived tuples + new lower-stratum `Δ+` (positive)
   *     and `Δ-` (negated) to fixpoint.
   */
  private maintainStratumDred(
    stratum: AnalyzedProgram['strata'][number],
    globalIns: Map<string, Map<string, DatalogTuple>>,
    globalDel: Map<string, Map<string, DatalogTuple>>,
    meter: SqlFuelMeter,
  ): void {
    const stratumRelSet = new Set<string>(stratum.relations)

    const totalDeleted = new Map<string, Map<string, DatalogTuple>>()
    let waveDelete = new Map<string, Map<string, DatalogTuple>>()

    const addToMap = (
      outer: Map<string, Map<string, DatalogTuple>>,
      rel: string,
      key: string,
      tuple: DatalogTuple,
    ): boolean => {
      let m = outer.get(rel)
      if (m === undefined) {
        m = new Map()
        outer.set(rel, m)
      }
      if (m.has(key)) return false
      m.set(key, tuple)
      return true
    }

    // Any base deletion directly on a relation in this stratum seeds `waveDelete`.
    for (const rel of stratum.relations) {
      const baseDel = globalDel.get(rel)
      if (baseDel !== undefined && baseDel.size > 0) {
        for (const [k, t] of baseDel.entries()) {
          addToMap(totalDeleted, rel, k, t)
          addToMap(waveDelete, rel, k, t)
        }
      }
    }

    // -----------------------------------------------------------------------
    // DRed Phase 1a: Seed over-deletions from lower-stratum Δ- (positive) and Δ+ (negated).
    // -----------------------------------------------------------------------
    for (const { rule } of stratum.rules) {
      const headRel = rule.head.predicate
      const headSchema = this.compiled.schemas.get(headRel)!
      const posAtoms = rule.body
        .map((lit, origIdx) => ({ lit, origIdx }))
        .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
      const negAtoms = rule.body
        .map((lit, origIdx) => ({ lit, origIdx }))
        .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'not' }>; readonly origIdx: number } => x.lit.kind === 'not')

      // Positive body atom with lower-stratum Δ-
      for (let posIdx = 0; posIdx < posAtoms.length; posIdx += 1) {
        const relKey = atomRelationKey(posAtoms[posIdx]!.lit.atom)
        if (stratumRelSet.has(relKey)) continue
        const lowerDel = globalDel.get(relKey)
        if (lowerDel === undefined || lowerDel.size === 0) continue

        const specs: TableSourceSpec[] = posAtoms.map((pa, idx) => {
          if (idx === posIdx) return { mode: 'del' as const }
          const rk = atomRelationKey(pa.lit.atom)
          if (!stratumRelSet.has(rk) && (globalDel.get(rk)?.size ?? 0) > 0) {
            return { mode: 'main_plus_del' as const }
          }
          return { mode: 'main' as const }
        })
        const cands = this.evaluateRuleWithSources(rule, posAtoms, specs, false, meter)
        for (const [k, t] of cands.entries()) {
          if (this.tableHasKey(headSchema, k) && addToMap(totalDeleted, headRel, k, t)) {
            addToMap(waveDelete, headRel, k, t)
          }
        }
      }

      // Negated body atom with lower-stratum Δ+ (e.g., inserting `revoke(GrantHash)` retracts `active_grant`!)
      for (const negEntry of negAtoms) {
        const negRelKey = atomRelationKey(negEntry.lit.atom)
        const negIns = globalIns.get(negRelKey)
        if (negIns === undefined || negIns.size === 0) continue
        const negSchema = this.compiled.schemas.get(negRelKey)
        if (negSchema === undefined) continue
        this.replaceAuxTable(negSchema, negSchema.deltaTableName, negIns)

        // Treat the newly inserted negated atom as a POSITIVE delta join!
        const augmentedPos: { readonly atom: Atom; readonly origIdx: number }[] = [
          ...posAtoms.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
          { atom: negEntry.lit.atom, origIdx: negEntry.origIdx },
        ]
        const specs: TableSourceSpec[] = [
          ...posAtoms.map(pa => {
            const rk = atomRelationKey(pa.lit.atom)
            if (!stratumRelSet.has(rk) && (globalDel.get(rk)?.size ?? 0) > 0) {
              return { mode: 'main_plus_del' as const }
            }
            return { mode: 'main' as const }
          }),
          { mode: 'delta' as const },
        ]
        const cands = this.evaluateRuleOverAugmentedPos(rule, augmentedPos, specs, negEntry.origIdx, meter)
        this.driver.run(`DELETE FROM "${negSchema.deltaTableName}"`)
        for (const [k, t] of cands.entries()) {
          if (this.tableHasKey(headSchema, k) && addToMap(totalDeleted, headRel, k, t)) {
            addToMap(waveDelete, headRel, k, t)
          }
        }
      }
    }

    // -----------------------------------------------------------------------
    // DRed Phase 1b: Propagate over-deletions transitively within the stratum to fixpoint.
    // -----------------------------------------------------------------------
    while (hasNonEmptyEntry(waveDelete)) {
      const nextWave = new Map<string, Map<string, DatalogTuple>>()

      // Load current wave into `__delta` tables for SQLite indexed joins
      for (const [rel, m] of waveDelete.entries()) {
        if (m.size === 0) continue
        const schema = this.compiled.schemas.get(rel)!
        this.replaceAuxTable(schema, schema.deltaTableName, m)
      }

      for (const { rule } of stratum.rules) {
        const headRel = rule.head.predicate
        const headSchema = this.compiled.schemas.get(headRel)!
        const posAtoms = rule.body
          .map((lit, origIdx) => ({ lit, origIdx }))
          .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')

        for (let posIdx = 0; posIdx < posAtoms.length; posIdx += 1) {
          const relKey = atomRelationKey(posAtoms[posIdx]!.lit.atom)
          if (!stratumRelSet.has(relKey)) continue
          const w = waveDelete.get(relKey)
          if (w === undefined || w.size === 0) continue

          const specs: TableSourceSpec[] = posAtoms.map((pa, idx) => {
            if (idx === posIdx) return { mode: 'delta' as const }
            const rk = atomRelationKey(pa.lit.atom)
            if (!stratumRelSet.has(rk) && (globalDel.get(rk)?.size ?? 0) > 0) {
              return { mode: 'main_plus_del' as const }
            }
            return { mode: 'main' as const }
          })
          const cands = this.evaluateRuleWithSources(rule, posAtoms, specs, false, meter)
          for (const [k, t] of cands.entries()) {
            if (this.tableHasKey(headSchema, k) && addToMap(totalDeleted, headRel, k, t)) {
              addToMap(nextWave, headRel, k, t)
            }
          }
        }
      }

      for (const rel of waveDelete.keys()) {
        const schema = this.compiled.schemas.get(rel)!
        this.driver.run(`DELETE FROM "${schema.deltaTableName}"`)
      }
      waveDelete = nextWave
    }

    // Provisionally delete all over-deleted tuples from SQLite tables (preserving any surviving base facts!).
    for (const [rel, delMap] of totalDeleted.entries()) {
      if (delMap.size === 0) continue
      const schema = this.compiled.schemas.get(rel)!
      const baseMap = this.baseZSets.get(rel)
      for (const k of delMap.keys()) {
        if (baseMap !== undefined && (baseMap.get(k)?.weight ?? 0) > 0) continue
        this.deleteMainRow(schema, k)
        meter.charge('pageWrites', 1)
      }
    }

    // -----------------------------------------------------------------------
    // DRed Phase 2: One-step rederivation of over-deleted tuples from surviving tables.
    // -----------------------------------------------------------------------
    let currentInsertDelta = new Map<string, Map<string, DatalogTuple>>()

    // Base facts directly inserted into stratum relations seed Phase 3.
    for (const rel of stratum.relations) {
      const baseIns = globalIns.get(rel)
      if (baseIns !== undefined && baseIns.size > 0) {
        for (const [k, t] of baseIns.entries()) {
          addToMap(currentInsertDelta, rel, k, t)
        }
      }
    }

    for (const [rel, delMap] of totalDeleted.entries()) {
      if (delMap.size === 0) continue
      const schema = this.compiled.schemas.get(rel)!
      const baseMap = this.baseZSets.get(rel)

      // Check base survival first
      const toCheck = new Map<string, DatalogTuple>()
      for (const [k, t] of delMap.entries()) {
        if (baseMap !== undefined && (baseMap.get(k)?.weight ?? 0) > 0) {
          addToMap(currentInsertDelta, rel, k, t)
        } else {
          toCheck.set(k, t)
        }
      }
      if (toCheck.size === 0) continue

      // Load provisionally deleted candidates into `__cand` and test each rule for `rel` against surviving tables!
      this.replaceAuxTable(schema, schema.candTableName, toCheck)
      for (const { rule } of stratum.rules) {
        if (rule.head.predicate !== rel) continue
        const rederived = this.evaluateRuleForCandidates(rule, schema.candTableName, meter)
        for (const [k, t] of rederived.entries()) {
          if (!toCheck.has(k)) continue
          if (!this.tableHasKey(schema, k)) {
            const cbor = encodeTuple(t)
            this.upsertMainRow(schema, k, cbor, t, 1)
            meter.charge('pageWrites', 1)
            meter.charge('casBytes', cbor.length)
            addToMap(currentInsertDelta, rel, k, t)
          }
        }
      }
      this.driver.run(`DELETE FROM "${schema.candTableName}"`)
    }

    // -----------------------------------------------------------------------
    // DRed Phase 3a: Seed new insertions from lower-stratum Δ+ (positive) and Δ- (negated).
    // -----------------------------------------------------------------------
    for (const { rule } of stratum.rules) {
      const headRel = rule.head.predicate
      const headSchema = this.compiled.schemas.get(headRel)!
      const posAtoms = rule.body
        .map((lit, origIdx) => ({ lit, origIdx }))
        .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
      const negAtoms = rule.body
        .map((lit, origIdx) => ({ lit, origIdx }))
        .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'not' }>; readonly origIdx: number } => x.lit.kind === 'not')

      // Positive lower-stratum Δ+
      for (let posIdx = 0; posIdx < posAtoms.length; posIdx += 1) {
        const relKey = atomRelationKey(posAtoms[posIdx]!.lit.atom)
        if (stratumRelSet.has(relKey)) continue
        const lowerIns = globalIns.get(relKey)
        if (lowerIns === undefined || lowerIns.size === 0) continue
        const inSchema = this.compiled.schemas.get(relKey)!
        this.replaceAuxTable(inSchema, inSchema.deltaTableName, lowerIns)

        const specs: TableSourceSpec[] = posAtoms.map((_, idx) => ({
          mode: idx === posIdx ? ('delta' as const) : ('main' as const),
        }))
        const cands = this.evaluateRuleWithSources(rule, posAtoms, specs, true, meter)
        this.driver.run(`DELETE FROM "${inSchema.deltaTableName}"`)
        for (const [k, t] of cands.entries()) {
          if (!this.tableHasKey(headSchema, k)) {
            const cbor = encodeTuple(t)
            this.upsertMainRow(headSchema, k, cbor, t, 1)
            meter.charge('pageWrites', 1)
            meter.charge('casBytes', cbor.length)
            addToMap(currentInsertDelta, headRel, k, t)
          }
        }
      }

      // Negated lower-stratum Δ- (e.g., retracting a `revoke` fact restores `active_grant`!)
      for (const negEntry of negAtoms) {
        const negRelKey = atomRelationKey(negEntry.lit.atom)
        const negDel = globalDel.get(negRelKey)
        if (negDel === undefined || negDel.size === 0) continue
        // Join with the retracted negation keys (stored in `delTableName`) while checking current `NOT EXISTS`!
        const augmentedPos: { readonly atom: Atom; readonly origIdx: number }[] = [
          ...posAtoms.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
          { atom: negEntry.lit.atom, origIdx: negEntry.origIdx },
        ]
        const specs: TableSourceSpec[] = [
          ...posAtoms.map(() => ({ mode: 'main' as const })),
          { mode: 'del' as const },
        ]
        const cands = this.evaluateRuleOverAugmentedPos(rule, augmentedPos, specs, -1, meter)
        for (const [k, t] of cands.entries()) {
          if (!this.tableHasKey(headSchema, k)) {
            const cbor = encodeTuple(t)
            this.upsertMainRow(headSchema, k, cbor, t, 1)
            meter.charge('pageWrites', 1)
            meter.charge('casBytes', cbor.length)
            addToMap(currentInsertDelta, headRel, k, t)
          }
        }
      }
    }

    // -----------------------------------------------------------------------
    // DRed Phase 3b: Semi-naive fixpoint propagation inside the stratum.
    // -----------------------------------------------------------------------
    const allInsertedInPhase3 = new Map<string, Map<string, DatalogTuple>>()
    for (const [rel, m] of currentInsertDelta.entries()) {
      for (const [k, t] of m.entries()) addToMap(allInsertedInPhase3, rel, k, t)
    }

    while (hasNonEmptyEntry(currentInsertDelta)) {
      const nextDelta = new Map<string, Map<string, DatalogTuple>>()

      for (const [rel, m] of currentInsertDelta.entries()) {
        if (m.size === 0) continue
        const schema = this.compiled.schemas.get(rel)!
        this.replaceAuxTable(schema, schema.deltaTableName, m)
      }

      for (const { rule } of stratum.rules) {
        const headRel = rule.head.predicate
        const headSchema = this.compiled.schemas.get(headRel)!
        const posAtoms = rule.body
          .map((lit, origIdx) => ({ lit, origIdx }))
          .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')

        for (let posIdx = 0; posIdx < posAtoms.length; posIdx += 1) {
          const relKey = atomRelationKey(posAtoms[posIdx]!.lit.atom)
          if (!stratumRelSet.has(relKey)) continue
          const d = currentInsertDelta.get(relKey)
          if (d === undefined || d.size === 0) continue

          const specs: TableSourceSpec[] = posAtoms.map((_, idx) => ({
            mode: idx === posIdx ? ('delta' as const) : ('main' as const),
          }))
          const cands = this.evaluateRuleWithSources(rule, posAtoms, specs, true, meter)
          for (const [k, t] of cands.entries()) {
            if (!this.tableHasKey(headSchema, k)) {
              const cbor = encodeTuple(t)
              this.upsertMainRow(headSchema, k, cbor, t, 1)
              meter.charge('pageWrites', 1)
              meter.charge('casBytes', cbor.length)
              addToMap(nextDelta, headRel, k, t)
              addToMap(allInsertedInPhase3, headRel, k, t)
            }
          }
        }
      }

      for (const rel of currentInsertDelta.keys()) {
        const schema = this.compiled.schemas.get(rel)!
        this.driver.run(`DELETE FROM "${schema.deltaTableName}"`)
      }
      currentInsertDelta = nextDelta
    }

    // -----------------------------------------------------------------------
    // Compute net stratum output Δ- and Δ+ for higher strata.
    // -----------------------------------------------------------------------
    for (const rel of stratum.relations) {
      const schema = this.compiled.schemas.get(rel)!
      const delSet = totalDeleted.get(rel)
      const insSet = allInsertedInPhase3.get(rel)

      const netDel = new Map<string, DatalogTuple>()
      if (delSet !== undefined) {
        for (const [k, t] of delSet.entries()) {
          if (!this.tableHasKey(schema, k)) netDel.set(k, t)
        }
      }

      const netIns = new Map<string, DatalogTuple>()
      if (insSet !== undefined) {
        for (const [k, t] of insSet.entries()) {
          if (delSet === undefined || !delSet.has(k)) netIns.set(k, t)
        }
      }

      if (netDel.size > 0) {
        let existingDel = globalDel.get(rel)
        if (existingDel === undefined) {
          existingDel = new Map()
          globalDel.set(rel, existingDel)
        }
        for (const [k, t] of netDel.entries()) existingDel.set(k, t)
        this.replaceAuxTable(schema, schema.delTableName, existingDel)
      }
      if (netIns.size > 0) {
        let existingIns = globalIns.get(rel)
        if (existingIns === undefined) {
          existingIns = new Map()
          globalIns.set(rel, existingIns)
        }
        for (const [k, t] of netIns.entries()) existingIns.set(k, t)
      }
    }
  }

  // -------------------------------------------------------------------------
  // Initial full stratified semi-naive evaluation over SQLite tables
  // -------------------------------------------------------------------------

  private evaluateAllStrataFromScratch(meter: SqlFuelMeter): void {
    for (const stratum of this.analyzed.strata) {
      if (stratum.rules.length === 0) continue
      const stratumRelSet = new Set<string>(stratum.relations)

      // Pass 0: full evaluation of stratum rules
      let currentDelta = new Map<string, Map<string, DatalogTuple>>()
      const addDelta = (rel: string, k: string, t: DatalogTuple): void => {
        let m = currentDelta.get(rel)
        if (m === undefined) { m = new Map(); currentDelta.set(rel, m) }
        m.set(k, t)
      }

      const initialBatch = new Map<string, Map<string, DatalogTuple>>()
      for (const { rule } of stratum.rules) {
        const produced = this.evaluateRuleFull(rule, meter)
        const headRel = rule.head.predicate
        const headSchema = this.compiled.schemas.get(headRel)!
        for (const [k, t] of produced.entries()) {
          if (!this.tableHasKey(headSchema, k)) {
            let m = initialBatch.get(headRel)
            if (m === undefined) { m = new Map(); initialBatch.set(headRel, m) }
            if (!m.has(k)) {
              const cbor = encodeTuple(t)
              meter.charge('pageWrites', 1)
              meter.charge('casBytes', cbor.length)
              m.set(k, t)
            }
          }
        }
      }

      for (const [rel, m] of initialBatch.entries()) {
        const schema = this.compiled.schemas.get(rel)!
        for (const [k, t] of m.entries()) {
          this.upsertMainRow(schema, k, encodeTuple(t), t, 1)
          addDelta(rel, k, t)
        }
      }

      // Seed recursive delta with pre-existing base facts in stratum relations
      if (stratum.recursive) {
        for (const rel of stratum.relations) {
          const base = this.baseZSets.get(rel)
          if (base !== undefined) {
            for (const [k, v] of base.entries()) {
              if (v.weight > 0) addDelta(rel, k, v.tuple)
            }
          }
        }
      }

      // Semi-naive fixpoint loop using SQLite delta tables
      while (hasNonEmptyEntry(currentDelta)) {
        for (const [rel, m] of currentDelta.entries()) {
          if (m.size === 0) continue
          const schema = this.compiled.schemas.get(rel)!
          this.replaceAuxTable(schema, schema.deltaTableName, m)
        }

        const nextDelta = new Map<string, Map<string, DatalogTuple>>()
        for (const { rule } of stratum.rules) {
          const headRel = rule.head.predicate
          const headSchema = this.compiled.schemas.get(headRel)!
          const posAtoms = rule.body
            .map((lit, origIdx) => ({ lit, origIdx }))
            .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')

          for (let posIdx = 0; posIdx < posAtoms.length; posIdx += 1) {
            const relKey = atomRelationKey(posAtoms[posIdx]!.lit.atom)
            if (!stratumRelSet.has(relKey)) continue
            const d = currentDelta.get(relKey)
            if (d === undefined || d.size === 0) continue

            const specs: TableSourceSpec[] = posAtoms.map((_, idx) => ({
              mode: idx === posIdx ? ('delta' as const) : ('main' as const),
            }))
            const produced = this.evaluateRuleWithSources(rule, posAtoms, specs, true, meter)
            for (const [k, t] of produced.entries()) {
              if (!this.tableHasKey(headSchema, k)) {
                let nm = nextDelta.get(headRel)
                if (nm === undefined) { nm = new Map(); nextDelta.set(headRel, nm) }
                if (!nm.has(k)) {
                  const cbor = encodeTuple(t)
                  meter.charge('pageWrites', 1)
                  meter.charge('casBytes', cbor.length)
                  nm.set(k, t)
                }
              }
            }
          }
        }

        for (const rel of currentDelta.keys()) {
          const schema = this.compiled.schemas.get(rel)!
          this.driver.run(`DELETE FROM "${schema.deltaTableName}"`)
        }

        for (const [rel, m] of nextDelta.entries()) {
          const schema = this.compiled.schemas.get(rel)!
          for (const [k, t] of m.entries()) {
            this.upsertMainRow(schema, k, encodeTuple(t), t, 1)
          }
        }
        currentDelta = nextDelta
      }
    }
  }

  // -------------------------------------------------------------------------
  // SQLite-backed rule evaluation helpers
  // -------------------------------------------------------------------------

  private evaluateRuleFull(rule: RuleStmt, meter: SqlFuelMeter): Map<string, DatalogTuple> {
    const posAtoms = rule.body
      .map((lit, origIdx) => ({ lit, origIdx }))
      .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
    const specs: TableSourceSpec[] = posAtoms.map(() => ({ mode: 'main' as const }))
    return this.evaluateRuleWithSources(rule, posAtoms, specs, true, meter)
  }

  private evaluateRuleForCandidates(
    rule: RuleStmt,
    candTableName: string,
    meter: SqlFuelMeter,
  ): Map<string, DatalogTuple> {
    const posAtoms = rule.body
      .map((lit, origIdx) => ({ lit, origIdx }))
      .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
    // Order atoms that bind head column 0 (primary entity/subject key) first so SQLite uses
    // the most selective index probe from `hc` before joining broader recursive tables.
    const headCol0 = rule.head.args[0]
    const headCol0Var = headCol0?.kind === 'var' ? headCol0.name : null
    if (headCol0Var !== null && posAtoms.length > 1) {
      const atomHasVar = (a: Atom): boolean =>
        atomPatternArgs(a).some(e => e.kind === 'var' && e.name === headCol0Var)
      posAtoms.sort((a, b) => (atomHasVar(a.lit.atom) ? 0 : 1) - (atomHasVar(b.lit.atom) ? 0 : 1))
    }
    const specs: TableSourceSpec[] = posAtoms.map(() => ({ mode: 'main' as const }))
    return this.evaluateRuleWithSources(
      rule,
      posAtoms,
      specs,
      true,
      meter,
      { headArgs: rule.head.args, candTableName },
    )
  }

  private evaluateRuleWithSources(
    rule: RuleStmt,
    posAtoms: readonly { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number }[],
    specs: readonly TableSourceSpec[],
    allowNotPushdown: boolean,
    meter: SqlFuelMeter,
    headFilter?: { readonly headArgs: readonly Expr[]; readonly candTableName: string },
  ): Map<string, DatalogTuple> {
    // O(1) empty-relation short-circuit: a conjunctive positive join over an empty `main` table is empty.
    for (let i = 0; i < posAtoms.length; i += 1) {
      const spec = specs[i]
      if (spec === undefined || spec.mode === 'main') {
        const relKey = atomRelationKey(posAtoms[i]!.lit.atom)
        if ((this.activeKeys.get(relKey)?.size ?? 0) === 0) {
          return new Map()
        }
      }
    }
    const bindings = this.evaluateBodyOverSqlite(
      rule.body,
      posAtoms.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
      specs,
      allowNotPushdown,
      -1,
      new Map(),
      meter,
      headFilter,
    )
    return this.projectHead(rule, bindings, meter)
  }

  private evaluateRuleOverAugmentedPos(
    rule: RuleStmt,
    augmentedPos: readonly { readonly atom: Atom; readonly origIdx: number }[],
    specs: readonly TableSourceSpec[],
    skipNotOrigIdx: number,
    meter: SqlFuelMeter,
  ): Map<string, DatalogTuple> {
    const bindings = this.evaluateBodyOverSqlite(
      rule.body,
      augmentedPos,
      specs,
      skipNotOrigIdx < 0,
      skipNotOrigIdx,
      new Map(),
      meter,
    )
    return this.projectHead(rule, bindings, meter)
  }

  private projectHead(
    rule: RuleStmt,
    bindings: readonly Binding[],
    meter: SqlFuelMeter,
  ): Map<string, DatalogTuple> {
    const out = new Map<string, DatalogTuple>()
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
      const key = tupleKeyHex(tuple)
      if (!out.has(key)) out.set(key, tuple)
    }
    return out
  }

  private evaluateBodyOverSqlite(
    body: readonly BodyLiteral[],
    posAtoms: readonly { readonly atom: Atom; readonly origIdx: number }[],
    specs: readonly TableSourceSpec[],
    allowNotPushdown: boolean,
    skipNotOrigIdx: number,
    outerBinding: Binding,
    meter: SqlFuelMeter,
    headFilter?: { readonly headArgs: readonly Expr[]; readonly candTableName: string },
  ): Binding[] {
    // Handle rule-level `rank(Key, Order, RankVar)` identically to reference.ts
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
      const prePos = preLits
        .map((lit, origIdx) => ({ lit, origIdx }))
        .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
      const preBindings = this.evaluateFlatBodyOverSqlite(
        preLits,
        prePos.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
        prePos.map(() => ({ mode: 'main' as const })),
        allowNotPushdown,
        -1,
        outerBinding,
        meter,
      )
      const dedup = new Map<string, Binding>()
      for (const b of preBindings) dedup.set(bindingCanonicalKey(b), b)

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
      for (const pKey of Array.from(partitions.keys()).sort()) {
        const group = partitions.get(pKey)!
        group.sort((a, c) => {
          const cmp = compareValues(a.orderVal, c.orderVal)
          if (cmp !== 0) return cmp
          return a.tieKey < c.tieKey ? -1 : a.tieKey > c.tieKey ? 1 : 0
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
      return this.evaluateResidualLiterals(postLits, new Set(), new Set(), -1, rankedBindings, meter)
    }

    return this.evaluateFlatBodyOverSqlite(
      body,
      posAtoms,
      specs,
      allowNotPushdown,
      skipNotOrigIdx,
      outerBinding,
      meter,
      headFilter,
    )
  }

  private evaluateFlatBodyOverSqlite(
    body: readonly BodyLiteral[],
    posAtoms: readonly { readonly atom: Atom; readonly origIdx: number }[],
    specs: readonly TableSourceSpec[],
    allowNotPushdown: boolean,
    skipNotOrigIdx: number,
    outerBinding: Binding,
    meter: SqlFuelMeter,
    headFilter?: { readonly headArgs: readonly Expr[]; readonly candTableName: string },
  ): Binding[] {
    let bindings: Binding[]
    let pushedNot = new Set<number>()
    let pushedCompare = new Set<number>()

    if (posAtoms.length > 0) {
      const plan = buildPositiveJoinSql(
        posAtoms,
        body,
        this.compiled.schemas,
        specs,
        outerBinding,
        allowNotPushdown,
        headFilter,
      )
      if (plan === null) return []
      pushedNot = new Set(plan.pushedNotIndices)
      pushedCompare = new Set(plan.pushedCompareIndices)

      meter.charge('pageReads', posAtoms.length)
      const rows = this.driver.query(plan.sql, plan.params)
      meter.charge('sqlSteps', Math.max(1, rows.length))

      bindings = []
      for (const row of rows) {
        const b = cloneBinding(outerBinding)
        for (const sv of plan.selectedVars) {
          const hex = row[sv.colAlias] as string
          b.set(sv.varName, this.decodeValueCached(hex))
        }
        let complexOk = true
        for (const sc of plan.selectedComplex) {
          const hex = row[sc.colAlias] as string
          const val = this.decodeValueCached(hex)
          if (!matchExpr(sc.expr, val, b, meter)) {
            complexOk = false
            break
          }
        }
        if (complexOk) bindings.push(b)
      }
    } else {
      bindings = [cloneBinding(outerBinding)]
    }

    if (bindings.length === 0) return []

    const residualLits: { readonly lit: BodyLiteral; readonly origIdx: number }[] = []
    for (let idx = 0; idx < body.length; idx += 1) {
      const lit = body[idx]!
      if (lit.kind === 'atom') continue
      if (lit.kind === 'not' && (!allowNotPushdown || pushedNot.has(idx) || idx === skipNotOrigIdx)) continue
      if (lit.kind === 'compare' && pushedCompare.has(idx)) continue
      residualLits.push({ lit, origIdx: idx })
    }

    if (residualLits.length === 0) return bindings
    return this.evaluateResidualLiterals(
      residualLits.map(r => r.lit),
      new Set(),
      new Set(),
      -1,
      bindings,
      meter,
    )
  }

  private evaluateResidualLiterals(
    lits: readonly BodyLiteral[],
    skipNot: ReadonlySet<number>,
    skipCompare: ReadonlySet<number>,
    skipNotOrigIdx: number,
    initialBindings: Binding[],
    meter: SqlFuelMeter,
  ): Binding[] {
    const remaining = lits.map((lit, idx) => ({ lit, origIdx: idx }))
    const ordered: { readonly lit: BodyLiteral; readonly origIdx: number }[] = []
    const knownBound = new Set<string>(initialBindings[0]?.keys() ?? [])

    while (remaining.length > 0) {
      let picked = false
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
      if (!picked) ordered.push(remaining.shift()!)
    }

    let bindings = initialBindings
    for (const { lit, origIdx } of ordered) {
      if (bindings.length === 0) return []
      if (lit.kind === 'not' && (skipNot.has(origIdx) || origIdx === skipNotOrigIdx)) continue
      if (lit.kind === 'compare' && skipCompare.has(origIdx)) continue

      const nextBindings: Binding[] = []
      if (lit.kind === 'atom') {
        for (const b of bindings) {
          const matched = this.matchSingleAtomSqlite(lit.atom, b, meter)
          for (const m of matched) nextBindings.push(m.binding)
        }
      } else if (lit.kind === 'not') {
        for (const b of bindings) {
          const matched = this.matchSingleAtomSqlite(lit.atom, b, meter)
          if (matched.length === 0) nextBindings.push(b)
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
          const out = this.evalBuiltin(lit, b, meter)
          for (const nb of out) nextBindings.push(nb)
        }
      } else if (lit.kind === 'aggregate') {
        const subPos = lit.body
          .map((sl, sIdx) => ({ lit: sl, origIdx: sIdx }))
          .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
        const subSpecs = subPos.map(() => ({ mode: 'main' as const }))

        for (const b of bindings) {
          const subMatches = this.evaluateBodyOverSqlite(
            lit.body,
            subPos.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
            subSpecs,
            true,
            -1,
            b,
            meter,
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
        const subPos = lit.body
          .map((sl, sIdx) => ({ lit: sl, origIdx: sIdx }))
          .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
        const subSpecs = subPos.map(() => ({ mode: 'main' as const }))

        for (const b of bindings) {
          const subMatches = this.evaluateBodyOverSqlite(
            lit.body,
            subPos.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
            subSpecs,
            true,
            -1,
            b,
            meter,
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
          for (const pKey of Array.from(partitions.keys()).sort()) {
            const group = partitions.get(pKey)!
            group.sort((a, c) => {
              const cmp = compareValues(a.orderVal, c.orderVal)
              if (cmp !== 0) return cmp
              return a.tieKey < c.tieKey ? -1 : a.tieKey > c.tieKey ? 1 : 0
            })
            for (let i = 0; i < group.length; i += 1) {
              meter.charge('sqlSteps', 1)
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

  private matchSingleAtomSqlite(
    atom: Atom,
    binding: Binding,
    meter: SqlFuelMeter,
  ): { readonly tuple: DatalogTuple; readonly binding: Binding }[] {
    meter.charge('pageReads', 1)
    const relKey = atomRelationKey(atom)
    const schema = this.compiled.schemas.get(relKey)
    if (schema === undefined) return []
    const patterns = atomPatternArgs(atom)

    const where: string[] = ['weight > 0']
    const params: SqliteParam[] = []
    for (let i = 0; i < patterns.length; i += 1) {
      const p = patterns[i]!
      if (p.kind === 'wildcard') continue
      const evaluated = evalExpr(p, binding, meter)
      if (evaluated !== null) {
        where.push(`c${i} = ?`)
        params.push(valueToHex(evaluated))
      }
    }

    const rows = this.driver.query(
      `SELECT tuple_cbor FROM "${schema.tableName}" WHERE ${where.join(' AND ')}`,
      params,
    )
    meter.charge('sqlSteps', Math.max(1, rows.length))

    const results: { readonly tuple: DatalogTuple; readonly binding: Binding }[] = []
    for (const r of rows) {
      const tuple = decodeTuple(r.tuple_cbor as Uint8Array)
      if (tuple.length !== patterns.length) continue
      const next = cloneBinding(binding)
      let ok = true
      for (let i = 0; i < patterns.length; i += 1) {
        if (!matchExpr(patterns[i]!, tuple[i]!, next, meter)) {
          ok = false
          break
        }
      }
      if (ok) results.push({ tuple, binding: next })
    }
    return results
  }

  private evalBuiltin(
    lit: Extract<BodyLiteral, { readonly kind: 'builtin' }>,
    binding: Binding,
    meter: SqlFuelMeter,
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
      const ok = this.hooks.attests?.(nonNull[0]!, nonNull[1]!, nonNull.slice(2)) ?? false
      return (lit.negated ? !ok : ok) ? [binding] : []
    }

    if (lit.name === 'derives') {
      meter.charge('sigVerifies', 1)
      const drv = evalExpr(lit.args[0]!, binding, meter)
      const out = evalExpr(lit.args[1]!, binding, meter)
      if (drv === null || out === null) return []
      const ok = this.hooks.derives?.(drv, out) ?? false
      return (lit.negated ? !ok : ok) ? [binding] : []
    }

    if (lit.name === 'suite_check') {
      meter.charge('sigVerifies', 1)
      const vals = lit.args.map(a => evalExpr(a, binding, meter))
      if (vals.some(v => v === null)) return []
      const nonNull = vals as DatalogValue[]
      const ok = this.hooks.suiteCheck?.(nonNull[0]!, nonNull.slice(1)) ?? false
      return (lit.negated ? !ok : ok) ? [binding] : []
    }

    // `predicate(ProgHash, Input..., [OutVar])`
    meter.charge('wasmOps', 10)
    this._usedPredicateProgram = true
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
      const result = this.hooks.predicate?.(progHash, inputs as DatalogValue[])
      if (result === undefined || result === false) return []
      const outVal = typeof result === 'boolean' ? vBool(result) : result
      const next = cloneBinding(binding)
      return matchExpr(lastArg, outVal, next, meter) ? [next] : []
    }

    const inputs = lit.args.slice(1).map(a => evalExpr(a, binding, meter))
    if (inputs.some(v => v === null)) return []
    const result = this.hooks.predicate?.(progHash, inputs as DatalogValue[])
    const ok = typeof result === 'boolean' ? result : result !== undefined && result.kind === 'bool' && result.value
    return (lit.negated ? !ok : ok) ? [binding] : []
  }

  private runChecks(meter: SqlFuelMeter): CheckResult[] {
    const checks: CheckResult[] = []
    for (let i = 0; i < this.analyzed.program.checks.length; i += 1) {
      const chk = this.analyzed.program.checks[i]!
      const pos = chk.body
        .map((lit, origIdx) => ({ lit, origIdx }))
        .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
      let passed: boolean
      if (chk.mode === 'if') {
        passed =
          this.evaluateBodyOverSqlite(
            chk.body,
            pos.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
            pos.map(() => ({ mode: 'main' as const })),
            true,
            -1,
            new Map(),
            meter,
          ).length > 0
      } else if (chk.mode === 'reject') {
        passed =
          this.evaluateBodyOverSqlite(
            chk.body,
            pos.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
            pos.map(() => ({ mode: 'main' as const })),
            true,
            -1,
            new Map(),
            meter,
          ).length === 0
      } else {
        const premises = chk.body.filter(
          (l): l is Extract<BodyLiteral, { readonly kind: 'atom' }> => l.kind === 'atom',
        )
        const constraints = chk.body.filter(l => l.kind !== 'atom')
        if (premises.length === 0) {
          passed =
            this.evaluateResidualLiterals(
              constraints,
              new Set(),
              new Set(),
              -1,
              [new Map<string, DatalogValue>()],
              meter,
            ).length > 0
        } else {
          const premPos = premises.map((lit, idx) => ({
            atom: lit.atom,
            origIdx: idx,
          }))
          const premBindings = this.evaluateBodyOverSqlite(
            premises,
            premPos,
            premPos.map(() => ({ mode: 'main' as const })),
            true,
            -1,
            new Map(),
            meter,
          )
          passed = true
          for (const b of premBindings) {
            const ok = this.evaluateResidualLiterals(constraints, new Set(), new Set(), -1, [b], meter)
            if (ok.length === 0) {
              passed = false
              break
            }
          }
        }
      }
      checks.push({
        index: i,
        mode: chk.mode,
        passed,
        ...(chk.label !== undefined ? { label: chk.label } : {}),
      })
    }
    return checks
  }

  // -------------------------------------------------------------------------
  // On-demand minimal provenance search (exact parity with reference.ts)
  // -------------------------------------------------------------------------

  prove(relation: string, tuple: DatalogTuple): ProvenanceProof | null {
    if (!this.contains(relation, tuple)) return null
    const meter = new SqlFuelMeter(this.schedule, undefined)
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

    return {
      goal: { relation, tuple },
      supportingFacts: Array.from(factsMap.entries())
        .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
        .map(e => e[1]),
      negatedAtoms: Array.from(negMap.entries())
        .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
        .map(e => e[1]),
      verifiedHooks: Array.from(hookMap.entries())
        .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
        .map(e => e[1]),
      enforcement,
      usedPredicateProgram: usedPred,
      tree: candidate.node,
    }
  }

  private searchProof(
    relation: string,
    tuple: DatalogTuple,
    visiting: Set<string>,
    meter: SqlFuelMeter,
  ): {
    readonly node: ProofNode
    readonly factKeys: readonly string[]
    readonly depth: number
  } | null {
    const keyHex = tupleKeyHex(tuple)
    const key = `${relation}:${keyHex}`
    if (visiting.has(key)) return null

    if (relation.startsWith('imported::') && this.importedFacts.get(relation)?.has(keyHex)) {
      return {
        node: {
          kind: 'imported',
          relation: relation.slice('imported::'.length),
          scope: tuple[0]!,
          tuple: tuple.slice(1),
        },
        factKeys: [`imported:${key}`],
        depth: 0,
      }
    }
    if (relation.startsWith('view::') && this.viewFacts.get(relation)?.has(keyHex)) {
      return {
        node: {
          kind: 'view',
          relation: relation.slice('view::'.length),
          scope: tuple[0]!,
          tuple: tuple.slice(1),
        },
        factKeys: [`view:${key}`],
        depth: 0,
      }
    }
    if ((this.baseZSets.get(relation)?.get(keyHex)?.weight ?? 0) > 0) {
      return {
        node: { kind: 'base', relation, tuple },
        factKeys: [`base:${key}`],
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
        }
        if (!headMatches) continue

        const posAtoms = rule.body
          .map((lit, origIdx) => ({ lit, origIdx }))
          .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
        const bodyMatches = this.evaluateBodyOverSqlite(
          rule.body,
          posAtoms.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
          posAtoms.map(() => ({ mode: 'main' as const })),
          true,
          -1,
          headBinding,
          meter,
        )

        for (const binding of bodyMatches) {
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

          const cand = {
            node: {
              kind: 'derived' as const,
              relation,
              tuple,
              ruleIndex,
              children: witness.children,
              negated: witness.negated,
              hooks: witness.hooks,
            },
            factKeys: witness.factKeys,
            depth: witness.maxDepth + 1,
          }
          if (best === null || isBetterProof(cand, best)) best = cand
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
    meter: SqlFuelMeter,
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
        const patterns = atomPatternArgs(lit.atom)
        const fullVals: DatalogValue[] = []
        let allGround = true
        for (const a of patterns) {
          const v = evalExpr(a, binding, meter)
          if (v === null) { allGround = false; break }
          fullVals.push(v)
        }
        if (!allGround) {
          const matching = this.matchSingleAtomSqlite(lit.atom, binding, meter)
          let bestChild: { readonly node: ProofNode; readonly factKeys: readonly string[]; readonly depth: number } | null = null
          for (const m of matching) {
            const p = this.searchProof(relKey, m.tuple, visiting, meter)
            if (p !== null && (bestChild === null || isBetterProof(p, bestChild))) bestChild = p
          }
          if (bestChild === null) return null
          recordChild(bestChild)
        } else {
          const p = this.searchProof(relKey, fullVals, visiting, meter)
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
        const subPos = lit.body
          .map((sl, sIdx) => ({ lit: sl, origIdx: sIdx }))
          .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
        const subMatches = this.evaluateBodyOverSqlite(
          lit.body,
          subPos.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
          subPos.map(() => ({ mode: 'main' as const })),
          true,
          -1,
          binding,
          meter,
        )
        for (const sb of subMatches) {
          const sw = this.buildBodyProofWitness(lit.body, sb, visiting, meter)
          if (sw === null) return null
          for (const c of sw.children) children.push(c)
          for (const n of sw.negated) negated.push(n)
          for (const h of sw.hooks) hooks.push(h)
          for (const fk of sw.factKeys) factKeySet.add(fk)
          if (sw.maxDepth > maxDepth) maxDepth = sw.maxDepth
        }
      } else if (lit.kind === 'rank' && lit.body !== undefined) {
        const subPos = lit.body
          .map((sl, sIdx) => ({ lit: sl, origIdx: sIdx }))
          .filter((x): x is { readonly lit: Extract<BodyLiteral, { readonly kind: 'atom' }>; readonly origIdx: number } => x.lit.kind === 'atom')
        const subMatches = this.evaluateBodyOverSqlite(
          lit.body,
          subPos.map(p => ({ atom: p.lit.atom, origIdx: p.origIdx })),
          subPos.map(() => ({ mode: 'main' as const })),
          true,
          -1,
          binding,
          meter,
        )
        const myKeyVal = evalExpr(lit.key, binding, meter)
        const myRankVal = binding.get(lit.rankVar)
        if (myKeyVal !== null && myRankVal?.kind === 'int') {
          const partition = subMatches
            .map(b => ({ b, k: evalExpr(lit.key, b, meter), o: evalExpr(lit.order, b, meter) }))
            .filter(x => x.k !== null && x.o !== null && valuesEqual(x.k, myKeyVal))
          partition.sort((a, b) => compareValues(a.o!, b.o!))
          const limit = Number(myRankVal.value)
          for (let i = 0; i < Math.min(limit, partition.length); i += 1) {
            const sw = this.buildBodyProofWitness(lit.body, partition[i]!.b, visiting, meter)
            if (sw === null) return null
            for (const c of sw.children) children.push(c)
            for (const n of sw.negated) negated.push(n)
            for (const h of sw.hooks) hooks.push(h)
            for (const fk of sw.factKeys) factKeySet.add(fk)
            if (sw.maxDepth > maxDepth) maxDepth = sw.maxDepth
          }
        }
      }
    }

    return { children, negated, hooks, factKeys: Array.from(factKeySet).sort(), maxDepth }
  }

  private buildNegatedObligation(
    atom: Atom,
    binding: Binding,
    meter: SqlFuelMeter,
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

  // -------------------------------------------------------------------------
  // Low-level SQLite table helpers
  // -------------------------------------------------------------------------

  private insertInitialBase(
    kind: 'base' | 'imported' | 'view',
    relKey: string,
    tuple: DatalogTuple,
    meter: SqlFuelMeter,
  ): void {
    const schema = this.compiled.schemas.get(relKey)
    if (schema === undefined) return
    const encoded = encodeTuple(tuple)
    const keyHex = bytesToHex(encoded)

    let zset = this.baseZSets.get(relKey)
    if (zset === undefined) {
      zset = new Map()
      this.baseZSets.set(relKey, zset)
    }
    if (zset.has(keyHex)) return
    zset.set(keyHex, { weight: 1, tuple })

    if (kind === 'imported') {
      let m = this.importedFacts.get(relKey)
      if (m === undefined) { m = new Map(); this.importedFacts.set(relKey, m) }
      m.set(keyHex, tuple)
    } else if (kind === 'view') {
      let m = this.viewFacts.get(relKey)
      if (m === undefined) { m = new Map(); this.viewFacts.set(relKey, m) }
      m.set(keyHex, tuple)
    }

    this.upsertMainRow(schema, keyHex, encoded, tuple, 1)
    meter.charge('pageWrites', 1)
    meter.charge('casBytes', encoded.length)
  }

  private runWindowGc(
    currentTime: bigint | undefined,
    windowOverrides: Readonly<Record<string, ResolvedWindow>> | undefined,
  ): GcStats {
    let expiredTuples = 0
    const activeBuckets: Record<string, bigint> = {}
    if (currentTime === undefined) return { expiredTuples, activeBuckets }

    const windowMap = new Map<string, ResolvedWindow>()
    for (const [name, info] of this.analyzed.relations.entries()) {
      if (info.window !== undefined) windowMap.set(name, info.window)
    }
    if (windowOverrides !== undefined) {
      for (const [name, win] of Object.entries(windowOverrides)) {
        windowMap.set(name, win)
      }
    }

    for (const [relName, win] of windowMap.entries()) {
      const currentBucket = computeBucket(currentTime, win.windowMs)
      const minRetainedBucket = currentBucket - win.retainBuckets
      activeBuckets[relName] = currentBucket

      const schema = this.compiled.schemas.get(relName)
      if (schema === undefined) continue
      const zset = this.baseZSets.get(relName)

      for (const tuple of this.query(relName)) {
        const tVal = tuple[win.timeColumnIndex]
        if (tVal?.kind !== 'int') continue
        if (computeBucket(tVal.value, win.windowMs) < minRetainedBucket) {
          const keyHex = tupleKeyHex(tuple)
          this.deleteMainRow(schema, keyHex)
          zset?.delete(keyHex)
          expiredTuples += 1
        }
      }
    }

    return { expiredTuples, activeBuckets }
  }

  private upsertMainRow(
    schema: CompiledRelationSchema,
    keyHex: string,
    cbor: Uint8Array,
    tuple: DatalogTuple,
    weight: number,
  ): void {
    const colHexes = tupleColHexes(tuple)
    const sql = this.schemaSql.get(schema.relation)!.upsertMainSql
    this.driver.run(sql, [keyHex, cbor, weight, ...colHexes])
    if (weight > 0) this.activeKeys.get(schema.relation)?.add(keyHex)
    else this.activeKeys.get(schema.relation)?.delete(keyHex)
  }

  private deleteMainRow(schema: CompiledRelationSchema, keyHex: string): void {
    const sql = this.schemaSql.get(schema.relation)!.deleteMainKeySql
    this.driver.run(sql, [keyHex])
    this.activeKeys.get(schema.relation)?.delete(keyHex)
  }

  private clearMainTable(schema: CompiledRelationSchema): void {
    const sql = this.schemaSql.get(schema.relation)!.clearMainSql
    this.driver.run(sql)
    this.activeKeys.get(schema.relation)?.clear()
  }

  private rebuildActiveKeysFromSqlite(): void {
    for (const [rel, schema] of this.compiled.schemas.entries()) {
      const keys = this.activeKeys.get(rel) ?? new Set<string>()
      keys.clear()
      const rows = this.driver.query(`SELECT tuple_key FROM "${schema.tableName}" WHERE weight > 0`)
      for (const r of rows) keys.add(r.tuple_key as string)
      this.activeKeys.set(rel, keys)
    }
  }

  private replaceAuxTable(
    schema: CompiledRelationSchema,
    auxTableName: string,
    entries: ReadonlyMap<string, DatalogTuple>,
  ): void {
    this.driver.run(`DELETE FROM "${auxTableName}"`)
    if (entries.size === 0) return
    const sql = this.schemaSql.get(schema.relation)!.auxInsertSql.get(auxTableName)!
    for (const [keyHex, tuple] of entries.entries()) {
      const cbor = encodeTuple(tuple)
      const colHexes = tupleColHexes(tuple)
      this.driver.run(sql, [keyHex, cbor, ...colHexes])
    }
  }

  private tableHasKey(schema: CompiledRelationSchema, keyHex: string): boolean {
    return this.activeKeys.get(schema.relation)?.has(keyHex) ?? false
  }

  private decodeValueCached(hex: string): DatalogValue {
    let v = this.valueDecodeCache.get(hex)
    if (v === undefined) {
      v = decodeValue(hexToBytes(hex))
      this.valueDecodeCache.set(hex, v)
    }
    return v
  }
}

/**
 * Convenience helper: compiles and evaluates a Datalog program with `SqlDbspEvaluator`.
 */
export function evaluateSqlDbsp(
  input: string | DatalogProgram | AnalyzedProgram,
  options: SqlDbspOptions = {},
): SqlDbspEvaluator {
  return new SqlDbspEvaluator(input, options)
}

// ---------------------------------------------------------------------------
// Internal utilities
// ---------------------------------------------------------------------------

function hasNonEmptyEntry(map: ReadonlyMap<string, ReadonlyMap<string, DatalogTuple>>): boolean {
  for (const m of map.values()) {
    if (m.size > 0) return true
  }
  return false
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

function computeAggregateValue(
  op: AggregateOp,
  target: readonly Expr[],
  subMatches: readonly Binding[],
  meter: SqlFuelMeter,
): DatalogValue | null {
  if (op === 'count') {
    const distinctKeys = new Set<string>()
    for (const b of subMatches) {
      meter.charge('sqlSteps', 1)
      const vals: DatalogValue[] = []
      let ok = true
      for (const t of target) {
        const v = evalExpr(t, b, meter)
        if (v === null) { ok = false; break }
        vals.push(v)
      }
      if (ok) distinctKeys.add(tupleKeyHex(vals))
    }
    return vInt(distinctKeys.size)
  }

  const seenBindings = new Set<string>()
  const values: DatalogValue[] = []
  for (const b of subMatches) {
    meter.charge('sqlSteps', 1)
    const bKey = bindingCanonicalKey(b)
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

  if (values.length === 0) return null
  let best = values[0]!
  for (let i = 1; i < values.length; i += 1) {
    const cmp = compareOrderedValues(values[i]!, best)
    if (cmp === null) return null
    if (op === 'min' ? cmp < 0 : cmp > 0) best = values[i]!
  }
  return best
}

function coalesceWindowDeltas(deltas: readonly FactDelta[]): FactDelta[] {
  const counts = new Map<string, { delta: FactDelta; weight: number }>()
  for (const d of deltas) {
    const kind = d.kind ?? 'base'
    const fullTuple = kind === 'base' ? d.tuple : d.scope !== undefined ? [d.scope, ...d.tuple] : d.tuple
    const key = `${kind}:${d.relation}:${tupleKeyHex(fullTuple)}`
    const prev = counts.get(key)
    const nextWeight = (prev?.weight ?? 0) + d.weight
    if (nextWeight === 0) counts.delete(key)
    else counts.set(key, { delta: d, weight: nextWeight })
  }
  const out: FactDelta[] = []
  for (const { delta, weight } of counts.values()) {
    const step: 1 | -1 = weight > 0 ? 1 : -1
    const times = Math.abs(weight)
    for (let i = 0; i < times; i += 1) {
      out.push({ ...delta, weight: step })
    }
  }
  return out
}
