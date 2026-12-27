import { CircleError, layersOf } from './layers.js'
import type { Atom, BodyLiteral, DatalogProgram, Expr, RelationDecl, RuleStmt, SourceSpan } from './parser.js'

export interface RelationInfo {
  readonly name: string
  readonly arity: number
  readonly role: 'base' | 'derived'
}

export interface IngressViolation {
  readonly code: 'CARTESIAN_JOIN' | 'UNKEYED_NEGATION' | 'SCANNING_AGGREGATE' | 'UNBOUNDED_WINDOW_SCAN'
  readonly ruleIndex: number
  readonly headPredicate: string
  readonly message: string
  readonly span: SourceSpan
}

/** Relations that need each other, and the rules that make them. */
export interface Layer {
  readonly relations: readonly string[]
  readonly rules: readonly RuleStmt[]
}

export interface AnalyzedProgram {
  readonly program: DatalogProgram
  readonly relations: ReadonlyMap<string, RelationInfo>
  /** The layers that have rules, each after those it reads. */
  readonly layers: readonly Layer[]
  /** What keeps a relation marked `ingress`, or one it needs, from being kept up by what changed. */
  readonly ingressViolations: readonly IngressViolation[]
  readonly ingressValid: boolean
}

/** Recursion through `not`, an aggregate or `rank`. */
export class StratificationError extends Error {
  readonly code = 'UNSTRATIFIABLE_CYCLE' as const
  constructor(message: string, readonly circle: readonly string[], readonly span: SourceSpan) {
    super(message)
    this.name = 'StratificationError'
  }
}

export class SafetyError extends Error {
  constructor(readonly code: string, message: string, readonly span: SourceSpan) {
    super(message)
    this.name = 'SafetyError'
  }
}

/** The expressions directly inside one. */
function parts(expr: Expr): readonly Expr[] {
  switch (expr.kind) {
    case 'var': case 'wildcard': case 'literal': return []
    case 'record': return expr.fields.map(f => f.value)
    case 'tuple': return expr.elements
    case 'field': return [expr.target]
    case 'bucket': return [expr.time, expr.windowMs]
    case 'binary': return [expr.left, expr.right]
    case 'unary': return [expr.operand]
    case 'call': return expr.args
  }
}

export function collectExprVars(expr: Expr, out: Set<string>): void {
  if (expr.kind === 'var') out.add(expr.name)
  else for (const part of parts(expr)) collectExprVars(part, out)
}

const varsOf = (...exprs: readonly Expr[]): Set<string> => {
  const out = new Set<string>()
  for (const e of exprs) collectExprVars(e, out)
  return out
}
const hasWildcard = (expr: Expr): boolean => expr.kind === 'wildcard' || parts(expr).some(hasWildcard)
const within = (vars: ReadonlySet<string>, bound: ReadonlySet<string>): boolean => [...vars].every(v => bound.has(v))
const isKnown = (expr: Expr, bound: ReadonlySet<string>): boolean => !hasWildcard(expr) && within(varsOf(expr), bound)

/** What a literal binds once `bound` is: the variables of an atom, or the one side of `=` and `==` whose other side is known. */
function binds(lit: BodyLiteral, bound: ReadonlySet<string>): readonly string[] {
  switch (lit.kind) {
    case 'atom': return [...varsOf(...lit.atom.args)]
    case 'bind': return within(varsOf(lit.expr), bound) ? [lit.variable] : []
    case 'compare':
      if (lit.op !== '==') return []
      return ([[lit.left, lit.right], [lit.right, lit.left]] as const).flatMap(([to, from]) => to.kind === 'var' && within(varsOf(from), bound) ? [to.name] : [])
    case 'aggregate': return lit.bindVar === undefined ? [] : [lit.bindVar]
    case 'rank': return [lit.rankVar, ...lit.body === undefined ? [] : boundBy(lit.body, bound)]
    case 'not': return []
  }
}

/** Every variable that `body` binds, with those that are bound outside. */
function boundBy(body: readonly BodyLiteral[], outer: ReadonlySet<string>): Set<string> {
  const bound = new Set(outer)
  for (let size = -1; size !== bound.size;) {
    size = bound.size
    for (const lit of body) for (const v of binds(lit, bound)) bound.add(v)
  }
  return bound
}

/** Refuses a body in which something is asked of a variable that nothing binds. Gives those that are bound. */
function checkBodySafety(body: readonly BodyLiteral[], outer: ReadonlySet<string>): Set<string> {
  const bound = boundBy(body, outer)
  const need = (vars: ReadonlySet<string>, held: ReadonlySet<string>, code: string, where: string, span: SourceSpan): void => {
    for (const v of vars) if (!held.has(v)) throw new SafetyError(code, `Variable '${v}' in ${where} is not bound by a positive literal`, span)
  }
  for (const lit of body) {
    switch (lit.kind) {
      case 'atom': break
      case 'not': need(varsOf(...lit.atom.args), bound, 'UNSAFE_NEGATION', `'not ${lit.atom.predicate}(...)'`, lit.span); break
      case 'compare': need(varsOf(lit.left, lit.right), bound, 'UNBOUND_VARIABLE', 'a comparison', lit.span); break
      case 'bind': need(varsOf(lit.expr), bound, 'UNBOUND_VARIABLE', `'${lit.variable} = ...'`, lit.span); break
      case 'aggregate':
        need(varsOf(...lit.target), checkBodySafety(lit.body, bound), 'UNBOUND_AGGREGATE_TARGET', `'${lit.op}(...)'`, lit.span)
        if (lit.compare !== undefined) need(varsOf(lit.compare.rhs), bound, 'UNBOUND_VARIABLE', `the comparison with '${lit.op}(...)'`, lit.span)
        break
      case 'rank':
        need(varsOf(lit.key, lit.order), lit.body === undefined ? bound : checkBodySafety(lit.body, bound), 'UNBOUND_RANK_EXPR', `'rank(Key, Order, ${lit.rankVar})'`, lit.span)
        break
    }
  }
  return bound
}

/** Every relation a body reads. `strict`: it needs all of the relation (`not`, an aggregate, `rank`). */
export function* bodyReads(body: readonly BodyLiteral[], strict = false): Generator<{ readonly atom: Atom; readonly strict: boolean; readonly how: string }, undefined> {
  const ranked = body.some(l => l.kind === 'rank' && l.body === undefined)
  for (const lit of body) {
    if (lit.kind === 'atom') yield { atom: lit.atom, strict: strict || ranked, how: ranked ? 'rank' : 'a rule' }
    else if (lit.kind === 'not') yield { atom: lit.atom, strict: true, how: 'not' }
    else if (lit.kind === 'aggregate' || (lit.kind === 'rank' && lit.body !== undefined)) {
      for (const read of bodyReads(lit.body!, true)) yield { ...read, how: lit.kind === 'rank' ? 'rank' : lit.op }
    }
  }
  return undefined
}

/** An atom that shares no variable with the atoms before it, in whatever order: joining it goes through all pairs. */
function unjoinedAtom(body: readonly BodyLiteral[], outer: ReadonlySet<string>): Atom | undefined {
  let left = body.flatMap(l => l.kind === 'atom' ? [l.atom] : [])
  const bound = new Set(outer), known = (atom: Atom): boolean => atom.args.every(a => isKnown(a, bound))
  // What `=` and `==` make of what is bound, `X = Y` in both directions
  const spread = (): void => {
    for (let size = -1; size !== bound.size;) {
      size = bound.size
      for (const lit of body) {
        if (lit.kind !== 'bind' && lit.kind !== 'compare') continue
        if (lit.kind === 'compare' || varsOf(lit.expr).size > 0) for (const v of binds(lit, bound)) bound.add(v)
        if (lit.kind === 'bind' && lit.expr.kind === 'var' && bound.has(lit.variable)) bound.add(lit.expr.name)
      }
    }
  }
  const take = (atom: Atom): void => {
    left = left.filter(a => a !== atom)
    for (const v of varsOf(...atom.args)) bound.add(v)
    spread()
  }
  spread()
  if (outer.size === 0 && left.length > 0) take(left.find(a => !known(a)) ?? left[0]!)
  for (let next: Atom | undefined; (next = left.find(a => known(a) || [...varsOf(...a.args)].some(v => bound.has(v)))) !== undefined;) take(next)
  return left[0]
}

/** `T >= Now - Window` in an aggregate: what it counts changes without a row changing. `bucket(T, Window)` doesn't. */
function slides(body: readonly BodyLiteral[]): boolean {
  if (body.some(l => (l.kind === 'bind' && l.expr.kind === 'bucket') || (l.kind === 'compare' && (l.left.kind === 'bucket' || l.right.kind === 'bucket')))) return false
  const moved = (e: Expr): boolean => e.kind === 'binary' && (e.op === '-' || e.op === '+')
  return body.some(l => l.kind === 'compare' && l.op !== '==' && l.op !== '!=' && (moved(l.left) || moved(l.right)))
}

/** What in a rule makes a small change cost a walk over a relation. */
function violationsOf(rule: RuleStmt, ruleIndex: number): IngressViolation[] {
  const out: IngressViolation[] = []
  const add = (code: IngressViolation['code'], message: string, span: SourceSpan): void => { out.push({ code, ruleIndex, headPredicate: rule.head.predicate, message, span }) }
  const vars = (body: readonly BodyLiteral[], outer: ReadonlySet<string>): Set<string> => {
    const bound = new Set(outer)
    for (const lit of body) {
      if (lit.kind === 'atom') for (const v of varsOf(...lit.atom.args)) bound.add(v)
      if (lit.kind === 'bind') bound.add(lit.variable)
      if (lit.kind === 'rank') bound.add(lit.rankVar)
      if (lit.kind === 'aggregate' && lit.bindVar !== undefined) bound.add(lit.bindVar)
    }
    return bound
  }
  const negations = (body: readonly BodyLiteral[], bound: ReadonlySet<string>): void => {
    for (const lit of body) {
      if (lit.kind !== 'not') continue
      const open = lit.atom.args.findIndex(a => !isKnown(a, bound))
      if (open >= 0) add('UNKEYED_NEGATION', `'not ${lit.atom.predicate}(...)' leaves argument ${open} open`, lit.span)
    }
  }
  const alone = unjoinedAtom(rule.body, new Set()), bound = vars(rule.body, new Set())
  if (alone !== undefined) add('CARTESIAN_JOIN', `'${alone.predicate}(...)' shares no variable with the atoms before it`, alone.span)
  negations(rule.body, bound)
  for (const lit of rule.body) {
    if (lit.kind !== 'aggregate') continue
    const scanned = unjoinedAtom(lit.body, bound)
    if (scanned !== undefined) add('SCANNING_AGGREGATE', `'${lit.op}(...)' goes through all of '${scanned.predicate}'`, lit.span)
    if (slides(lit.body)) add('UNBOUNDED_WINDOW_SCAN', `'${lit.op}(...)' compares with a moving time: use bucket(Time, WindowMs)`, lit.span)
    negations(lit.body, vars(lit.body, bound))
  }
  return out
}

/**
 * Checks a program and puts its rules in layers. Refused: a variable that nothing binds, a relation with two arities, recursion through `not`, an aggregate or
 * `rank` (`StratificationError`), and recursion that makes values it wasn't given, which might never end (`UNBOUNDED_RECURSION`). `everyRule`: each derived
 * relation counts as marked `ingress`.
 */
export function analyzeProgram(program: DatalogProgram, { everyRule = false }: { readonly everyRule?: boolean } = {}): AnalyzedProgram {
  const declared = new Map<string, RelationDecl>(), arities = new Map<string, number>()
  const use = (name: string, arity: number, span: SourceSpan): void => {
    if ((arities.get(name) ?? arity) !== arity) throw new SafetyError('ARITY_MISMATCH', `Relation '${name}' has ${arities.get(name)} columns, and ${arity} here`, span)
    arities.set(name, arity)
  }
  for (const decl of program.declarations) {
    if (declared.has(decl.name)) throw new SafetyError('DUPLICATE_RELATION_DECL', `Relation '${decl.name}' is declared twice`, decl.span)
    declared.set(decl.name, decl)
    use(decl.name, decl.arity, decl.span)
  }
  for (const fact of program.facts) {
    use(fact.predicate, fact.args.length, fact.span)
    if (!fact.args.every(a => isKnown(a, new Set()))) throw new SafetyError('NON_GROUND_FACT', `The fact '${fact.predicate}(...)' has a variable or a wildcard`, fact.span)
  }

  const reads = program.rules.map(rule => {
    const { head } = rule
    use(head.predicate, head.args.length, head.span)
    if (declared.get(head.predicate)?.role === 'base') throw new SafetyError('BASE_WITH_RULE', `Relation '${head.predicate}' is declared base: its rows are given, and no rule makes any`, head.span)
    const bound = checkBodySafety(rule.body, new Set())
    if (head.args.some(hasWildcard)) throw new SafetyError('WILDCARD_IN_HEAD', `The head '${head.predicate}(...)' has a wildcard`, head.span)
    for (const v of varsOf(...head.args)) if (!bound.has(v)) throw new SafetyError('UNSAFE_RULE_HEAD', `Variable '${v}' of the head '${head.predicate}(...)' is not bound in the body`, head.span)
    const read = [...bodyReads(rule.body)]
    for (const { atom } of read) use(atom.predicate, atom.args.length, atom.span)
    return read
  })

  const arrows = program.rules.flatMap((rule, i) => reads[i]!.map(r => ({ from: r.atom.predicate, to: rule.head.predicate, strict: r.strict, how: r.how, span: r.atom.span })))
  let names: readonly (readonly string[])[]
  try {
    names = layersOf(arities.keys(), arrows)
  } catch (err) {
    if (!(err instanceof CircleError)) throw err
    const { how, span } = err.arrow as (typeof arrows)[number]
    throw new StratificationError(`Recursion through ${how}: ${err.circle.join(' -> ')}`, err.circle, span)
  }
  const layerOf = new Map(names.flatMap((layer, i) => layer.map(name => [name, i] as const)))

  // A rule that reads its own layer only passes on values it was given: arithmetic or a constructor there could go on for ever
  program.rules.forEach(({ head, body }, i) => {
    if (!reads[i]!.some(r => layerOf.get(r.atom.predicate) === layerOf.get(head.predicate))) return
    const given = new Set(body.flatMap(l => l.kind === 'atom' ? l.atom.args.flatMap(a => a.kind === 'var' ? [a.name] : []) : []))
    if (!head.args.every(a => a.kind === 'literal' || (a.kind === 'var' && given.has(a.name)))) {
      throw new SafetyError('UNBOUNDED_RECURSION', `The recursive rule for '${head.predicate}(...)' makes a value that no positive atom gives it, and might never end`, head.span)
    }
  })

  const derived = new Set(program.rules.map(r => r.head.predicate))
  const marked = new Set([...everyRule ? derived : [], ...program.declarations.flatMap(d => d.ingress ? [d.name] : []), ...program.rules.flatMap(r => r.ingress ? [r.head.predicate] : [])])
  for (let size = -1; size !== marked.size;) {
    size = marked.size
    for (const { from, to } of arrows) if (marked.has(to) && derived.has(from)) marked.add(from)
  }
  const ingressViolations = program.rules.flatMap((rule, i) => marked.has(rule.head.predicate) ? violationsOf(rule, i) : [])
  return {
    program,
    relations: new Map([...arities].map(([name, arity]) => [name, { name, arity, role: declared.get(name)?.role ?? (derived.has(name) ? 'derived' : 'base') }])),
    layers: names.map(relations => ({ relations, rules: program.rules.filter(r => relations.includes(r.head.predicate)) })).filter(l => l.rules.length > 0),
    ingressViolations,
    ingressValid: ingressViolations.length === 0,
  }
}
