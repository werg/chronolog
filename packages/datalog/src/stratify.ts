import type {
  Atom,
  BodyLiteral,
  DatalogProgram,
  EnforcementKind,
  Expr,
  ProofKeyMode,
  RelationDecl,
  RuleStmt,
  SourceSpan,
} from './parser.js'
import { atomRelationKey } from './parser.js'

export interface ResolvedProofKey {
  readonly mode: ProofKeyMode
  readonly columnIndices: readonly number[]
  readonly domainSep: string
}

export interface ResolvedWindow {
  readonly timeColumnIndex: number
  readonly windowMs: bigint
  readonly retainBuckets: bigint
}

export interface RelationInfo {
  readonly name: string
  readonly arity: number
  readonly columns: readonly string[]
  readonly declared: boolean
  readonly role: 'base' | 'derived' | 'imported'
  readonly ingress: boolean
  readonly enforcement: EnforcementKind
  readonly proofKey?: ResolvedProofKey
  readonly window?: ResolvedWindow
}

export type DependencyEdgeKind = 'positive' | 'negative' | 'aggregate' | 'rank'

export interface DependencyEdge {
  readonly from: string
  readonly to: string
  readonly kind: DependencyEdgeKind
  readonly ruleIndex: number
  readonly span: SourceSpan
}

export type IngressViolationCode =
  | 'CARTESIAN_JOIN'
  | 'UNKEYED_NEGATION'
  | 'SCANNING_AGGREGATE'
  | 'UNBOUNDED_WINDOW_SCAN'
  | 'PREDICATE_PROGRAM_IN_INGRESS'

export interface IngressViolation {
  readonly code: IngressViolationCode
  readonly ruleIndex: number
  readonly headPredicate: string
  readonly message: string
  readonly span: SourceSpan
}

export type RuleProfileClass = 'incremental' | 'scanning'

export interface RuleClassification {
  readonly ruleIndex: number
  readonly headPredicate: string
  readonly profile: RuleProfileClass
  readonly requiredForIngress: boolean
  readonly usesPredicateProgram: boolean
  readonly violations: readonly IngressViolation[]
}

export interface Stratum {
  readonly index: number
  readonly relations: readonly string[]
  readonly rules: readonly { readonly ruleIndex: number; readonly rule: RuleStmt }[]
  readonly recursive: boolean
}

export interface AnalyzedProgram {
  readonly program: DatalogProgram
  readonly relations: ReadonlyMap<string, RelationInfo>
  readonly edges: readonly DependencyEdge[]
  readonly strata: readonly Stratum[]
  readonly relationStratum: ReadonlyMap<string, number>
  readonly ingressRelations: ReadonlySet<string>
  readonly ruleClassifications: readonly RuleClassification[]
  readonly ingressViolations: readonly IngressViolation[]
  readonly ingressValid: boolean
}

export class StratificationError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly cycle?: readonly string[],
    readonly span?: SourceSpan,
  ) {
    super(message)
    this.name = 'StratificationError'
  }
}

export class SafetyError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly span?: SourceSpan,
  ) {
    super(message)
    this.name = 'SafetyError'
  }
}

export class IngressProfileError extends Error {
  constructor(
    readonly violations: readonly IngressViolation[],
  ) {
    super(
      `Ingress profile violation(s):\n${violations.map(v => `- [${v.code}] rule ${v.ruleIndex} (${v.headPredicate}): ${v.message}`).join('\n')}`,
    )
    this.name = 'IngressProfileError'
  }
}

export interface AnalyzeOptions {
  /** If true, throw IngressProfileError when any ingress-reachable rule is scanning. Default: false (reported in `ingressViolations`). */
  readonly enforceIngressProfile?: boolean
  /** If false, forbid `predicate(...)` calls inside ingress-reachable rules. Default: false. */
  readonly allowPredicateProgramsInIngress?: boolean
}

/**
 * Every relation key a body reads, recursing into aggregate and scoped-`rank` sub-bodies (the single
 * dependency walker shared by the incremental engine and the SQL/DBSP compiler).
 */
export function collectBodyInputRelations(body: readonly BodyLiteral[], out: Set<string>): void {
  for (const lit of body) {
    if (lit.kind === 'atom' || lit.kind === 'not') out.add(atomRelationKey(lit.atom))
    else if (lit.kind === 'aggregate') collectBodyInputRelations(lit.body, out)
    else if (lit.kind === 'rank' && lit.body !== undefined) collectBodyInputRelations(lit.body, out)
  }
}

/** True when a body (including sub-bodies) calls a host hook builtin (`attests`, `derives`, `suite_check`, `predicate`). */
export function bodyUsesHookBuiltin(body: readonly BodyLiteral[]): boolean {
  for (const lit of body) {
    if (lit.kind === 'builtin' && lit.name !== 'field') return true
    if (lit.kind === 'aggregate' && bodyUsesHookBuiltin(lit.body)) return true
    if (lit.kind === 'rank' && lit.body !== undefined && bodyUsesHookBuiltin(lit.body)) return true
  }
  return false
}

export function collectExprVars(expr: Expr, out: Set<string>): void {
  switch (expr.kind) {
    case 'var':
      out.add(expr.name)
      return
    case 'wildcard':
    case 'literal':
      return
    case 'record':
      for (const f of expr.fields) collectExprVars(f.value, out)
      return
    case 'tuple':
      for (const e of expr.elements) collectExprVars(e, out)
      return
    case 'field':
      collectExprVars(expr.target, out)
      return
    case 'bucket':
      collectExprVars(expr.time, out)
      collectExprVars(expr.windowMs, out)
      return
    case 'binary':
      collectExprVars(expr.left, out)
      collectExprVars(expr.right, out)
      return
    case 'unary':
      collectExprVars(expr.operand, out)
      return
    case 'call':
      for (const a of expr.args) collectExprVars(a, out)
      return
  }
}

function exprHasWildcard(expr: Expr): boolean {
  switch (expr.kind) {
    case 'wildcard':
      return true
    case 'var':
    case 'literal':
      return false
    case 'record':
      return expr.fields.some(f => exprHasWildcard(f.value))
    case 'tuple':
      return expr.elements.some(exprHasWildcard)
    case 'field':
      return exprHasWildcard(expr.target)
    case 'bucket':
      return exprHasWildcard(expr.time) || exprHasWildcard(expr.windowMs)
    case 'binary':
      return exprHasWildcard(expr.left) || exprHasWildcard(expr.right)
    case 'unary':
      return exprHasWildcard(expr.operand)
    case 'call':
      return expr.args.some(exprHasWildcard)
  }
}

function collectAtomVars(atom: Atom, out: Set<string>): void {
  if (atom.kind === 'imported') collectExprVars(atom.source, out)
  if (atom.kind === 'view') collectExprVars(atom.domain, out)
  for (const arg of atom.args) collectExprVars(arg, out)
}

function resolveColumnIndex(
  decl: RelationDecl,
  ref: string | number,
  context: string,
): number {
  if (typeof ref === 'number') {
    if (!Number.isInteger(ref) || ref < 0 || ref >= decl.arity) {
      throw new SafetyError(
        'INVALID_COLUMN_INDEX',
        `${context} column index ${ref} out of bounds for relation '${decl.name}/${decl.arity}'`,
        decl.span,
      )
    }
    return ref
  }
  const idx = decl.columns.indexOf(ref)
  if (idx < 0) {
    throw new SafetyError(
      'UNKNOWN_COLUMN_NAME',
      `${context} references unknown column '${ref}' on relation '${decl.name}(${decl.columns.join(', ')})'`,
      decl.span,
    )
  }
  return idx
}

function recordArity(
  arities: Map<string, { arity: number; span: SourceSpan }>,
  relKey: string,
  arity: number,
  span: SourceSpan,
): void {
  const existing = arities.get(relKey)
  if (existing !== undefined && existing.arity !== arity) {
    throw new SafetyError(
      'ARITY_MISMATCH',
      `Relation '${relKey}' used with inconsistent arity: ${existing.arity} vs ${arity}`,
      span,
    )
  }
  if (existing === undefined) arities.set(relKey, { arity, span })
}

function checkBodySafety(
  body: readonly BodyLiteral[],
  outerBound: ReadonlySet<string>,
  span: SourceSpan,
): Set<string> {
  const bound = new Set<string>(outerBound)

  // Fixed-point binding propagation across positive atoms, bindings, rank, aggregates, and `field(R, K, V)`.
  let changed = true
  while (changed) {
    changed = false
    for (const lit of body) {
      if (lit.kind === 'atom') {
        const vars = new Set<string>()
        collectAtomVars(lit.atom, vars)
        for (const v of vars) {
          if (!bound.has(v)) {
            bound.add(v)
            changed = true
          }
        }
      } else if (lit.kind === 'bind') {
        const rhsVars = new Set<string>()
        collectExprVars(lit.expr, rhsVars)
        let allBound = true
        for (const v of rhsVars) {
          if (!bound.has(v)) {
            allBound = false
            break
          }
        }
        if (allBound && !bound.has(lit.variable)) {
          bound.add(lit.variable)
          changed = true
        }
      } else if (lit.kind === 'compare' && lit.op === '==') {
        // `X == expr` or `expr == X` binds X when other side is fully bound
        if (lit.left.kind === 'var' && !bound.has(lit.left.name)) {
          const rVars = new Set<string>()
          collectExprVars(lit.right, rVars)
          if (Array.from(rVars).every(v => bound.has(v))) {
            bound.add(lit.left.name)
            changed = true
          }
        } else if (lit.right.kind === 'var' && !bound.has(lit.right.name)) {
          const lVars = new Set<string>()
          collectExprVars(lit.left, lVars)
          if (Array.from(lVars).every(v => bound.has(v))) {
            bound.add(lit.right.name)
            changed = true
          }
        }
      } else if (lit.kind === 'aggregate') {
        if (lit.bindVar !== undefined && !bound.has(lit.bindVar)) {
          bound.add(lit.bindVar)
          changed = true
        }
      } else if (lit.kind === 'rank') {
        if (!bound.has(lit.rankVar)) {
          bound.add(lit.rankVar)
          changed = true
        }
        if (lit.body !== undefined) {
          // Scoped rank binds all variables bound by its subbody (as well as rankVar).
          const subBound = checkBodySafety(lit.body, bound, lit.span)
          for (const v of subBound) {
            if (!bound.has(v)) {
              bound.add(v)
              changed = true
            }
          }
        }
      } else if (lit.kind === 'builtin' && !lit.negated) {
        if (lit.name === 'field' && lit.args.length === 3) {
          const recVars = new Set<string>()
          collectExprVars(lit.args[0]!, recVars)
          collectExprVars(lit.args[1]!, recVars)
          const outArg = lit.args[2]!
          if (Array.from(recVars).every(v => bound.has(v)) && outArg.kind === 'var') {
            if (!bound.has(outArg.name)) {
              bound.add(outArg.name)
              changed = true
            }
          }
        } else if (lit.name === 'predicate' && lit.args.length >= 3) {
          const inVars = new Set<string>()
          for (let i = 0; i < lit.args.length - 1; i += 1) {
            collectExprVars(lit.args[i]!, inVars)
          }
          const last = lit.args[lit.args.length - 1]!
          if (Array.from(inVars).every(v => bound.has(v)) && last.kind === 'var') {
            if (!bound.has(last.name)) {
              bound.add(last.name)
              changed = true
            }
          }
        }
      }
    }
  }

  // Verify every literal's variables are properly bound.
  for (const lit of body) {
    switch (lit.kind) {
      case 'atom':
        break
      case 'not': {
        const negVars = new Set<string>()
        collectAtomVars(lit.atom, negVars)
        for (const v of negVars) {
          if (!bound.has(v)) {
            throw new SafetyError(
              'UNSAFE_NEGATION',
              `Variable '${v}' in negated atom 'not ${atomRelationKey(lit.atom)}(...)' is not bound by a positive literal`,
              lit.span,
            )
          }
        }
        break
      }
      case 'compare': {
        const cmpVars = new Set<string>()
        collectExprVars(lit.left, cmpVars)
        collectExprVars(lit.right, cmpVars)
        for (const v of cmpVars) {
          if (!bound.has(v)) {
            throw new SafetyError(
              'UNBOUND_VARIABLE',
              `Variable '${v}' in comparison is not bound`,
              lit.span,
            )
          }
        }
        break
      }
      case 'bind': {
        const rhsVars = new Set<string>()
        collectExprVars(lit.expr, rhsVars)
        for (const v of rhsVars) {
          if (!bound.has(v)) {
            throw new SafetyError(
              'UNBOUND_VARIABLE',
              `Variable '${v}' on RHS of '${lit.variable} = ...' is not bound`,
              lit.span,
            )
          }
        }
        break
      }
      case 'aggregate': {
        const subBound = checkBodySafety(lit.body, bound, lit.span)
        for (const targetExpr of lit.target) {
          const tVars = new Set<string>()
          collectExprVars(targetExpr, tVars)
          for (const v of tVars) {
            if (!subBound.has(v)) {
              throw new SafetyError(
                'UNBOUND_AGGREGATE_TARGET',
                `Aggregate target variable '${v}' is not bound in aggregate body`,
                lit.span,
              )
            }
          }
        }
        if (lit.compare !== undefined) {
          const rhsVars = new Set<string>()
          collectExprVars(lit.compare.rhs, rhsVars)
          for (const v of rhsVars) {
            if (!bound.has(v)) {
              throw new SafetyError(
                'UNBOUND_VARIABLE',
                `Variable '${v}' in aggregate comparison RHS is not bound`,
                lit.span,
              )
            }
          }
        }
        break
      }
      case 'rank': {
        const rankScopeBound =
          lit.body !== undefined ? checkBodySafety(lit.body, bound, lit.span) : bound
        const koVars = new Set<string>()
        collectExprVars(lit.key, koVars)
        collectExprVars(lit.order, koVars)
        for (const v of koVars) {
          if (!rankScopeBound.has(v)) {
            throw new SafetyError(
              'UNBOUND_RANK_EXPR',
              `Variable '${v}' in rank(Key, Order, ${lit.rankVar}) is not bound`,
              lit.span,
            )
          }
        }
        break
      }
      case 'builtin': {
        const bVars = new Set<string>()
        for (const arg of lit.args) collectExprVars(arg, bVars)
        for (const v of bVars) {
          if (!bound.has(v)) {
            throw new SafetyError(
              'UNBOUND_VARIABLE',
              `Variable '${v}' in builtin '${lit.name}(...)' is not bound`,
              lit.span,
            )
          }
        }
        break
      }
    }
  }

  void span
  return bound
}

function collectBodyAtoms(
  body: readonly BodyLiteral[],
  out: { atom: Atom; kind: DependencyEdgeKind; span: SourceSpan }[],
  inRankRule: boolean,
): void {
  for (const lit of body) {
    switch (lit.kind) {
      case 'atom':
        out.push({ atom: lit.atom, kind: inRankRule ? 'rank' : 'positive', span: lit.span })
        break
      case 'not':
        out.push({ atom: lit.atom, kind: 'negative', span: lit.span })
        break
      case 'aggregate': {
        const inner: { atom: Atom; kind: DependencyEdgeKind; span: SourceSpan }[] = []
        collectBodyAtoms(lit.body, inner, false)
        for (const entry of inner) {
          out.push({ atom: entry.atom, kind: 'aggregate', span: entry.span })
        }
        break
      }
      case 'rank': {
        if (lit.body !== undefined) {
          const inner: { atom: Atom; kind: DependencyEdgeKind; span: SourceSpan }[] = []
          collectBodyAtoms(lit.body, inner, false)
          for (const entry of inner) {
            out.push({ atom: entry.atom, kind: 'rank', span: entry.span })
          }
        }
        break
      }
      default:
        break
    }
  }
}

function tarjanScc(
  nodes: readonly string[],
  adj: ReadonlyMap<string, readonly string[]>,
): readonly (readonly string[])[] {
  let index = 0
  const indices = new Map<string, number>()
  const lowlink = new Map<string, number>()
  const onStack = new Set<string>()
  const stack: string[] = []
  const sccs: string[][] = []

  const strongConnect = (v: string): void => {
    indices.set(v, index)
    lowlink.set(v, index)
    index += 1
    stack.push(v)
    onStack.add(v)

    for (const w of adj.get(v) ?? []) {
      if (!indices.has(w)) {
        strongConnect(w)
        lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!))
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!))
      }
    }

    if (lowlink.get(v) === indices.get(v)) {
      const scc: string[] = []
      while (true) {
        const w = stack.pop()!
        onStack.delete(w)
        scc.push(w)
        if (w === v) break
      }
      sccs.push(scc)
    }
  }

  for (const node of nodes) {
    if (!indices.has(node)) strongConnect(node)
  }

  return sccs
}

function isAtomKeyBound(
  atom: Atom,
  boundVars: ReadonlySet<string>,
  relations: ReadonlyMap<string, RelationInfo>,
): boolean {
  const relKey = atomRelationKey(atom)
  const info = relations.get(relKey)

  const exprIsBound = (e: Expr): boolean => {
    if (exprHasWildcard(e)) return false
    const vs = new Set<string>()
    collectExprVars(e, vs)
    for (const v of vs) {
      if (!boundVars.has(v)) return false
    }
    return true
  }

  // If all args are bound/constant, it's an O(1) exact point lookup.
  const allArgsBound =
    (atom.kind !== 'imported' || exprIsBound(atom.source)) &&
    (atom.kind !== 'view' || exprIsBound(atom.domain)) &&
    atom.args.every(exprIsBound)
  if (allArgsBound) return true

  // If the relation declares a proof_key and every proof_key column is bound/constant, it's an O(1) exact-key lookup.
  if (info?.proofKey !== undefined) {
    const scopeBound =
      (atom.kind !== 'imported' || exprIsBound(atom.source)) &&
      (atom.kind !== 'view' || exprIsBound(atom.domain))
    if (
      scopeBound &&
      info.proofKey.columnIndices.every(colIdx => {
        const arg = atom.args[colIdx]
        return arg !== undefined && exprIsBound(arg)
      })
    ) {
      return true
    }
  }

  return false
}

function classifyBodyAtomsConnectivity(
  body: readonly BodyLiteral[],
  initialBound: ReadonlySet<string>,
  relations: ReadonlyMap<string, RelationInfo>,
): { readonly connected: boolean; readonly disconnectedAtom?: Atom } {
  const posAtoms: Atom[] = []
  for (const lit of body) {
    if (lit.kind === 'atom') posAtoms.push(lit.atom)
  }
  if (posAtoms.length <= 1) {
    // If initialBound is non-empty (aggregate subbody), single atom must join with outer bound OR be key-bound!
    if (posAtoms.length === 1 && initialBound.size > 0) {
      const only = posAtoms[0]!
      const vars = new Set<string>()
      collectAtomVars(only, vars)
      const sharesOuter = Array.from(vars).some(v => initialBound.has(v))
      if (!sharesOuter && !isAtomKeyBound(only, initialBound, relations)) {
        return { connected: false, disconnectedAtom: only }
      }
    }
    return { connected: true }
  }

  // Build equivalence classes for `X = expr` / `X == Y` / `field(R, k, V)` so variable chains count as equijoins.
  const propagateEquiv = (bound: Set<string>): void => {
    let changed = true
    while (changed) {
      changed = false
      for (const lit of body) {
        if (lit.kind === 'bind') {
          const rv = new Set<string>()
          collectExprVars(lit.expr, rv)
          if (rv.size > 0 && Array.from(rv).every(v => bound.has(v)) && !bound.has(lit.variable)) {
            bound.add(lit.variable)
            changed = true
          }
          // Bidirectional for simple `X = Y`
          if (lit.expr.kind === 'var' && bound.has(lit.variable) && !bound.has(lit.expr.name)) {
            bound.add(lit.expr.name)
            changed = true
          }
        } else if (lit.kind === 'compare' && lit.op === '==') {
          if (lit.left.kind === 'var' && lit.right.kind === 'var') {
            if (bound.has(lit.left.name) && !bound.has(lit.right.name)) {
              bound.add(lit.right.name)
              changed = true
            } else if (bound.has(lit.right.name) && !bound.has(lit.left.name)) {
              bound.add(lit.left.name)
              changed = true
            }
          } else if (lit.left.kind === 'var' && !bound.has(lit.left.name)) {
            const rv = new Set<string>()
            collectExprVars(lit.right, rv)
            if (Array.from(rv).every(v => bound.has(v))) {
              bound.add(lit.left.name)
              changed = true
            }
          } else if (lit.right.kind === 'var' && !bound.has(lit.right.name)) {
            const lv = new Set<string>()
            collectExprVars(lit.left, lv)
            if (Array.from(lv).every(v => bound.has(v))) {
              bound.add(lit.right.name)
              changed = true
            }
          }
        } else if (lit.kind === 'builtin' && lit.name === 'field' && lit.args.length === 3) {
          const rv = new Set<string>()
          collectExprVars(lit.args[0]!, rv)
          const outArg = lit.args[2]!
          if (
            Array.from(rv).every(v => bound.has(v)) &&
            outArg.kind === 'var' &&
            !bound.has(outArg.name)
          ) {
            bound.add(outArg.name)
            changed = true
          }
        }
      }
    }
  }

  // Greedy connected-join order starting from initialBound (or seeding with the first non-key-bound atom, or atom 0).
  const visited = new Array<boolean>(posAtoms.length).fill(false)
  const bound = new Set<string>(initialBound)
  propagateEquiv(bound)

  if (initialBound.size === 0) {
    // Seed with first atom that is NOT purely constant-keyed, or atom 0 if all are key-bound.
    let seedIdx = posAtoms.findIndex(a => !isAtomKeyBound(a, bound, relations))
    if (seedIdx < 0) seedIdx = 0
    visited[seedIdx] = true
    collectAtomVars(posAtoms[seedIdx]!, bound)
    propagateEquiv(bound)
  }

  let progressed = true
  while (progressed) {
    progressed = false
    for (let i = 0; i < posAtoms.length; i += 1) {
      if (visited[i]) continue
      const atom = posAtoms[i]!
      const vars = new Set<string>()
      collectAtomVars(atom, vars)
      const sharesVar = Array.from(vars).some(v => bound.has(v))
      if (sharesVar || isAtomKeyBound(atom, bound, relations)) {
        visited[i] = true
        for (const v of vars) bound.add(v)
        propagateEquiv(bound)
        progressed = true
      }
    }
  }

  for (let i = 0; i < posAtoms.length; i += 1) {
    if (!visited[i]) {
      return { connected: false, disconnectedAtom: posAtoms[i]! }
    }
  }
  return { connected: true }
}

function checkNegationExactKey(
  atom: Atom,
  boundVars: ReadonlySet<string>,
  relations: ReadonlyMap<string, RelationInfo>,
): string | null {
  const relKey = atomRelationKey(atom)
  const info = relations.get(relKey)

  const argIsBound = (expr: Expr): boolean => {
    if (exprHasWildcard(expr)) return false
    const vs = new Set<string>()
    collectExprVars(expr, vs)
    for (const v of vs) {
      if (!boundVars.has(v)) return false
    }
    return true
  }

  if (atom.kind === 'imported' && !argIsBound(atom.source)) {
    return `negated imported atom '${relKey}' must bind its source log`
  }
  if (atom.kind === 'view' && !argIsBound(atom.domain)) {
    return `negated view atom '${relKey}' must bind its domain`
  }

  if (info?.proofKey !== undefined) {
    for (const colIdx of info.proofKey.columnIndices) {
      const arg = atom.args[colIdx]
      if (arg === undefined || !argIsBound(arg)) {
        const colName = info.columns[colIdx] ?? String(colIdx)
        return `negated atom 'not ${relKey}(...)' leaves proof_key column '${colName}' (index ${colIdx}) unbound or wildcard`
      }
    }
    return null
  }

  // No declared proof_key: only exact full-tuple lookup (zero wildcards) is allowed.
  for (let i = 0; i < atom.args.length; i += 1) {
    if (!argIsBound(atom.args[i]!)) {
      return `negated atom 'not ${relKey}(...)' uses wildcard at argument ${i} without a declared proof_key`
    }
  }
  return null
}

function hasSlidingRangeInAggregate(body: readonly BodyLiteral[]): boolean {
  let hasBucketExpr = false
  for (const lit of body) {
    if (lit.kind === 'bind' && lit.expr.kind === 'bucket') {
      hasBucketExpr = true
    } else if (lit.kind === 'compare' && (lit.left.kind === 'bucket' || lit.right.kind === 'bucket')) {
      hasBucketExpr = true
    }
  }
  if (hasBucketExpr) return false

  // Detect sliding-window pattern: `T >= Now - Window` or `Now - T <= Window` inside an aggregate subbody.
  for (const lit of body) {
    if (
      lit.kind === 'compare' &&
      (lit.op === '>=' || lit.op === '>' || lit.op === '<=' || lit.op === '<')
    ) {
      const hasSubOrAdd =
        (lit.left.kind === 'binary' && (lit.left.op === '-' || lit.left.op === '+')) ||
        (lit.right.kind === 'binary' && (lit.right.op === '-' || lit.right.op === '+'))
      if (hasSubOrAdd) return true
    }
  }
  return false
}

function classifyRule(
  rule: RuleStmt,
  ruleIndex: number,
  requiredForIngress: boolean,
  relations: ReadonlyMap<string, RelationInfo>,
  allowPredicateProgramsInIngress: boolean,
): RuleClassification {
  const violations: IngressViolation[] = []
  let usesPredicateProgram = false

  // Compute all variables bound positively by this rule (for checking NOT EXISTS and aggregates).
  const ruleBound = new Set<string>()
  for (const lit of rule.body) {
    if (lit.kind === 'atom') collectAtomVars(lit.atom, ruleBound)
    else if (lit.kind === 'bind') ruleBound.add(lit.variable)
    else if (lit.kind === 'rank') ruleBound.add(lit.rankVar)
    else if (lit.kind === 'aggregate' && lit.bindVar !== undefined) ruleBound.add(lit.bindVar)
    else if (lit.kind === 'builtin' && lit.name === 'field' && lit.args.length === 3) {
      const outArg = lit.args[2]!
      if (outArg.kind === 'var') ruleBound.add(outArg.name)
    }
  }

  // 1. Positive join connectivity (reject Cartesian products and inequality-only joins).
  const conn = classifyBodyAtomsConnectivity(rule.body, new Set(), relations)
  if (!conn.connected) {
    violations.push({
      code: 'CARTESIAN_JOIN',
      ruleIndex,
      headPredicate: rule.head.predicate,
      message: `Positive atom '${conn.disconnectedAtom ? atomRelationKey(conn.disconnectedAtom) : '?'}' is disconnected from the equijoin graph (Cartesian or range-only scan)`,
      span: conn.disconnectedAtom?.span ?? rule.span,
    })
  }

  // 2. Check every body literal (negations, aggregates, builtins).
  for (const lit of rule.body) {
    if (lit.kind === 'not') {
      const err = checkNegationExactKey(lit.atom, ruleBound, relations)
      if (err !== null) {
        violations.push({
          code: 'UNKEYED_NEGATION',
          ruleIndex,
          headPredicate: rule.head.predicate,
          message: err,
          span: lit.span,
        })
      }
    } else if (lit.kind === 'aggregate') {
      // Aggregate subbody must be anchored to outer bound vars or exact keys.
      const aggPosAtoms = lit.body.filter(l => l.kind === 'atom')
      if (aggPosAtoms.length > 0) {
        const subConn = classifyBodyAtomsConnectivity(lit.body, ruleBound, relations)
        if (!subConn.connected) {
          violations.push({
            code: 'SCANNING_AGGREGATE',
            ruleIndex,
            headPredicate: rule.head.predicate,
            message: `Aggregate '${lit.op}(...)' scans unanchored relation '${subConn.disconnectedAtom ? atomRelationKey(subConn.disconnectedAtom) : '?'}' without joining on a bound outer key`,
            span: lit.span,
          })
        }
      }
      if (hasSlidingRangeInAggregate(lit.body)) {
        violations.push({
          code: 'UNBOUNDED_WINDOW_SCAN',
          ruleIndex,
          headPredicate: rule.head.predicate,
          message: `Aggregate '${lit.op}(...)' uses a sliding time-range comparison instead of a tumbling bucket(Time, WindowMs) expression`,
          span: lit.span,
        })
      }
      // Also check any NOT EXISTS inside the aggregate body.
      const subBound = new Set<string>(ruleBound)
      for (const sub of lit.body) {
        if (sub.kind === 'atom') collectAtomVars(sub.atom, subBound)
        else if (sub.kind === 'bind') subBound.add(sub.variable)
      }
      for (const sub of lit.body) {
        if (sub.kind === 'not') {
          const err = checkNegationExactKey(sub.atom, subBound, relations)
          if (err !== null) {
            violations.push({
              code: 'UNKEYED_NEGATION',
              ruleIndex,
              headPredicate: rule.head.predicate,
              message: err,
              span: sub.span,
            })
          }
        }
      }
    } else if (lit.kind === 'builtin' && lit.name === 'predicate') {
      usesPredicateProgram = true
      if (!allowPredicateProgramsInIngress) {
        violations.push({
          code: 'PREDICATE_PROGRAM_IN_INGRESS',
          ruleIndex,
          headPredicate: rule.head.predicate,
          message: `Rule invokes external predicate(...) program, which is disallowed in strict ingress profile`,
          span: lit.span,
        })
      }
    }
  }

  return {
    ruleIndex,
    headPredicate: rule.head.predicate,
    profile: violations.length === 0 ? 'incremental' : 'scanning',
    requiredForIngress,
    usesPredicateProgram,
    violations,
  }
}

export function analyzeProgram(
  program: DatalogProgram,
  options: AnalyzeOptions = {},
): AnalyzedProgram {
  const declMap = new Map<string, RelationDecl>()
  const arities = new Map<string, { arity: number; span: SourceSpan }>()
  const allRelations = new Set<string>()
  const derivedRelations = new Set<string>()

  // 1. Register declarations.
  for (const decl of program.declarations) {
    if (declMap.has(decl.name)) {
      throw new SafetyError(
        'DUPLICATE_RELATION_DECL',
        `Duplicate relation declaration '${decl.name}'`,
        decl.span,
      )
    }
    declMap.set(decl.name, decl)
    allRelations.add(decl.name)
    recordArity(arities, decl.name, decl.arity, decl.span)
  }

  // 2. Validate facts (groundness & arity).
  for (const fact of program.facts) {
    allRelations.add(fact.predicate)
    recordArity(arities, fact.predicate, fact.args.length, fact.span)
    for (const arg of fact.args) {
      const vars = new Set<string>()
      collectExprVars(arg, vars)
      if (vars.size > 0 || exprHasWildcard(arg)) {
        throw new SafetyError(
          'NON_GROUND_FACT',
          `Base fact '${fact.predicate}(...)' must be ground (no variables or wildcards)`,
          fact.span,
        )
      }
    }
  }

  // 3. Validate rules (safety, arities, dependency edges).
  const edges: DependencyEdge[] = []
  const ruleHeads = new Map<string, RuleStmt[]>()

  for (let ruleIndex = 0; ruleIndex < program.rules.length; ruleIndex += 1) {
    const rule = program.rules[ruleIndex]!
    allRelations.add(rule.head.predicate)
    derivedRelations.add(rule.head.predicate)
    recordArity(arities, rule.head.predicate, rule.head.args.length, rule.head.span)
    const list = ruleHeads.get(rule.head.predicate) ?? []
    list.push(rule)
    ruleHeads.set(rule.head.predicate, list)

    // Safety check
    const boundVars = checkBodySafety(rule.body, new Set(), rule.span)
    for (const headArg of rule.head.args) {
      if (exprHasWildcard(headArg)) {
        throw new SafetyError(
          'WILDCARD_IN_HEAD',
          `Rule head '${rule.head.predicate}(...)' may not contain wildcard '_'`,
          rule.head.span,
        )
      }
      const hVars = new Set<string>()
      collectExprVars(headArg, hVars)
      for (const v of hVars) {
        if (!boundVars.has(v)) {
          throw new SafetyError(
            'UNSAFE_RULE_HEAD',
            `Head variable '${v}' in '${rule.head.predicate}(...)' is not bound in rule body`,
            rule.head.span,
          )
        }
      }
    }

    // Collect dependency edges
    const hasRuleLevelRank = rule.body.some(l => l.kind === 'rank' && l.body === undefined)
    const atoms: { atom: Atom; kind: DependencyEdgeKind; span: SourceSpan }[] = []
    collectBodyAtoms(rule.body, atoms, hasRuleLevelRank)

    for (const entry of atoms) {
      const relKey = atomRelationKey(entry.atom)
      allRelations.add(relKey)
      recordArity(arities, relKey, entry.atom.args.length, entry.span)
      edges.push({
        from: relKey,
        to: rule.head.predicate,
        kind: entry.kind,
        ruleIndex,
        span: entry.span,
      })
    }
  }

  // 4. Validate checks (safety & arities).
  for (const chk of program.checks) {
    checkBodySafety(chk.body, new Set(), chk.span)
    const atoms: { atom: Atom; kind: DependencyEdgeKind; span: SourceSpan }[] = []
    collectBodyAtoms(chk.body, atoms, false)
    for (const entry of atoms) {
      const relKey = atomRelationKey(entry.atom)
      allRelations.add(relKey)
      recordArity(arities, relKey, entry.atom.args.length, entry.span)
    }
  }

  // 5. Stratification via Tarjan SCC.
  const nodes = Array.from(allRelations).sort()
  const adj = new Map<string, string[]>()
  for (const n of nodes) adj.set(n, [])
  for (const e of edges) {
    adj.get(e.from)!.push(e.to)
  }

  const sccs = tarjanScc(nodes, adj)
  const sccOf = new Map<string, number>()
  for (let i = 0; i < sccs.length; i += 1) {
    for (const rel of sccs[i]!) sccOf.set(rel, i)
  }

  // Reject any cycle containing a non-monotone edge (negative, aggregate, or rank).
  for (const e of edges) {
    if (e.kind !== 'positive' && sccOf.get(e.from) === sccOf.get(e.to)) {
      const cycle = sccs[sccOf.get(e.from)!]!
      throw new StratificationError(
        'UNSTRATIFIABLE_CYCLE',
        `Unstratifiable recursion through ${e.kind} between '${e.from}' and '${e.to}' (cycle: ${cycle.join(' -> ')})`,
        cycle,
        e.span,
      )
    }
  }

  // Bounded recursion: a recursive rule (one reading its own SCC) derives only values already in
  // the active domain. Each head argument is a literal or a variable some positive body atom binds
  // as a plain argument, so arithmetic, constructors, hashes and bindings can never feed a cycle
  // (`n(Y) :- n(X), Y = X + 1` would otherwise grow without end).
  for (let ruleIndex = 0; ruleIndex < program.rules.length; ruleIndex += 1) {
    const rule = program.rules[ruleIndex]!
    const headScc = sccOf.get(rule.head.predicate)
    if (!edges.some(e => e.ruleIndex === ruleIndex && sccOf.get(e.from) === headScc)) continue
    const atomVars = new Set<string>()
    for (const lit of rule.body) {
      if (lit.kind !== 'atom') continue
      for (const arg of lit.atom.args) if (arg.kind === 'var') atomVars.add(arg.name)
    }
    for (const arg of rule.head.args) {
      if (arg.kind === 'literal' || (arg.kind === 'var' && atomVars.has(arg.name))) continue
      throw new SafetyError(
        'UNBOUNDED_RECURSION',
        `Recursive rule '${rule.head.predicate}(...)' derives a value no positive body atom binds: recursion could grow without bound`,
        rule.head.span,
      )
    }
  }

  // Compute minimal stratum index for each SCC (Bellman-Ford over DAG).
  const sccStratum = new Array<number>(sccs.length).fill(0)
  for (let iter = 0; iter < sccs.length; iter += 1) {
    let updated = false
    for (const e of edges) {
      const u = sccOf.get(e.from)!
      const v = sccOf.get(e.to)!
      if (u === v) continue
      const weight = e.kind === 'positive' ? 0 : 1
      const candidate = sccStratum[u]! + weight
      if (candidate > sccStratum[v]!) {
        sccStratum[v] = candidate
        updated = true
      }
    }
    if (!updated) break
  }

  const relationStratum = new Map<string, number>()
  let maxStratum = 0
  for (let i = 0; i < sccs.length; i += 1) {
    const s = sccStratum[i]!
    if (s > maxStratum) maxStratum = s
    for (const rel of sccs[i]!) relationStratum.set(rel, s)
  }

  // Detect which strata are recursive (contain a cycle or self-loop).
  const stratumHasCycle = new Array<boolean>(maxStratum + 1).fill(false)
  for (let i = 0; i < sccs.length; i += 1) {
    const scc = sccs[i]!
    const s = sccStratum[i]!
    if (scc.length > 1) {
      stratumHasCycle[s] = true
    } else {
      const rel = scc[0]!
      if (edges.some(e => e.from === rel && e.to === rel)) {
        stratumHasCycle[s] = true
      }
    }
  }

  const strata: Stratum[] = []
  for (let s = 0; s <= maxStratum; s += 1) {
    const rels = nodes.filter(r => relationStratum.get(r) === s)
    const rulesInStratum: { readonly ruleIndex: number; readonly rule: RuleStmt }[] = []
    for (let ruleIndex = 0; ruleIndex < program.rules.length; ruleIndex += 1) {
      const rule = program.rules[ruleIndex]!
      if (relationStratum.get(rule.head.predicate) === s) {
        rulesInStratum.push({ ruleIndex, rule })
      }
    }
    strata.push({
      index: s,
      relations: rels,
      rules: rulesInStratum,
      recursive: stratumHasCycle[s]!,
    })
  }

  // 6. Propagate enforcement kinds (`service` taints dependents).
  const enforcementMap = new Map<string, EnforcementKind>()
  for (const rel of nodes) {
    const decl = declMap.get(rel)
    enforcementMap.set(rel, decl?.enforcement ?? 'cryptographic')
  }
  for (const rule of program.rules) {
    if (rule.enforcement === 'service') {
      enforcementMap.set(rule.head.predicate, 'service')
    }
  }
  let enfChanged = true
  while (enfChanged) {
    enfChanged = false
    for (const e of edges) {
      if (enforcementMap.get(e.from) === 'service' && enforcementMap.get(e.to) !== 'service') {
        enforcementMap.set(e.to, 'service')
        enfChanged = true
      }
    }
  }

  // 7. Compute ingress-reachable relation set (backwards from declared ingress relations & @ingress rules).
  const ingressRelations = new Set<string>()
  for (const decl of program.declarations) {
    if (decl.ingress) ingressRelations.add(decl.name)
  }
  for (const rule of program.rules) {
    if (rule.ingress) ingressRelations.add(rule.head.predicate)
  }
  let ingChanged = true
  while (ingChanged) {
    ingChanged = false
    for (const e of edges) {
      if (ingressRelations.has(e.to) && derivedRelations.has(e.from) && !ingressRelations.has(e.from)) {
        ingressRelations.add(e.from)
        ingChanged = true
      }
    }
  }

  // 8. Build resolved RelationInfo map.
  const relations = new Map<string, RelationInfo>()
  for (const rel of nodes) {
    const decl = declMap.get(rel)
    const arity = arities.get(rel)?.arity ?? 0
    const columns =
      decl !== undefined
        ? decl.columns
        : Array.from({ length: arity }, (_, i) => `c${i}`)
    const role: 'base' | 'derived' | 'imported' =
      decl?.role ??
      (rel.startsWith('imported::') || rel.startsWith('view::')
        ? 'imported'
        : derivedRelations.has(rel)
          ? 'derived'
          : 'base')

    let proofKey: ResolvedProofKey | undefined
    if (decl?.proofKey !== undefined) {
      const colIndices = decl.proofKey.columns.map(c => resolveColumnIndex(decl, c, 'proof_key'))
      proofKey = {
        mode: decl.proofKey.mode,
        columnIndices: colIndices,
        domainSep: decl.proofKey.domainSep ?? `chronolog/prolly/rel/${decl.name}/v1`,
      }
    }

    let window: ResolvedWindow | undefined
    if (decl?.window !== undefined) {
      const timeColumnIndex = resolveColumnIndex(decl, decl.window.timeColumn, 'window')
      window = {
        timeColumnIndex,
        windowMs: decl.window.windowMs,
        retainBuckets: decl.window.retainBuckets,
      }
    }

    relations.set(rel, {
      name: rel,
      arity,
      columns,
      declared: decl !== undefined,
      role,
      ingress: ingressRelations.has(rel),
      enforcement: enforcementMap.get(rel) ?? 'cryptographic',
      ...(proofKey !== undefined ? { proofKey } : {}),
      ...(window !== undefined ? { window } : {}),
    })
  }

  // 9. Classify every rule under the ingress profile.
  const allowPred = options.allowPredicateProgramsInIngress ?? false
  const ruleClassifications: RuleClassification[] = []
  const ingressViolations: IngressViolation[] = []

  for (let i = 0; i < program.rules.length; i += 1) {
    const rule = program.rules[i]!
    const requiredForIngress = rule.ingress || ingressRelations.has(rule.head.predicate)
    const cls = classifyRule(rule, i, requiredForIngress, relations, allowPred)
    ruleClassifications.push(cls)
    if (requiredForIngress && cls.violations.length > 0) {
      ingressViolations.push(...cls.violations)
    }
  }

  if (options.enforceIngressProfile && ingressViolations.length > 0) {
    throw new IngressProfileError(ingressViolations)
  }

  return {
    program,
    relations,
    edges,
    strata,
    relationStratum,
    ingressRelations,
    ruleClassifications,
    ingressViolations,
    ingressValid: ingressViolations.length === 0,
  }
}
