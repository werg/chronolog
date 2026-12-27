import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'

import type { AggregateOp, ArithmeticOp, Atom, BodyLiteral, CompareOp, DatalogProgram, Expr, RuleStmt } from './parser.js'
import { collectExprVars } from './stratify.js'
import {
  compareOrderedValues, compareValues, computeBucket, encodeTuple, encodeValue, tupleKey, valuesEqual, vBytes, vFloat, vInt, vRecord, vString,
  type DatalogTuple, type DatalogValue,
} from './values.js'

/** What the variables of a body stand for. */
export type Binding = ReadonlyMap<string, DatalogValue>

/** Where the atoms of a body get their rows. */
export interface RowSource {
  /** The rows of `relation` whose `columns` (ascending) hold `values`, in any order. `atom`: which of the body's own positive atoms asks; -1 for any other. */
  find(relation: string, columns: readonly number[], values: readonly DatalogValue[], atom: number): Iterable<DatalogTuple>
  /** How many rows were looked at. */
  visited: number
}

type Rank = Extract<BodyLiteral, { readonly kind: 'rank' }>
type Compare = Extract<BodyLiteral, { readonly kind: 'compare' }>

function arithmetic(op: ArithmeticOp, l: DatalogValue, r: DatalogValue): DatalogValue | null {
  if (l.kind === 'int' && r.kind === 'int') {
    if ((op === '/' || op === '%') && r.value === 0n) return null
    return vInt(op === '+' ? l.value + r.value : op === '-' ? l.value - r.value : op === '*' ? l.value * r.value : op === '/' ? l.value / r.value : l.value % r.value)
  }
  if (l.kind !== 'float' || r.kind !== 'float') return null
  const made = op === '+' ? l.value + r.value : op === '-' ? l.value - r.value : op === '*' ? l.value * r.value : op === '/' ? l.value / r.value : l.value % r.value
  return Number.isFinite(made) ? vFloat(made) : null
}

function call(name: Extract<Expr, { readonly kind: 'call' }>['name'], args: readonly DatalogValue[]): DatalogValue | null {
  if (name === 'concat') return args.every(a => a.kind === 'string') ? vString(args.map(a => a.value).join('')) : null
  const [a, b] = args
  if (name === 'min_val' || name === 'max_val') {
    const order = args.length === 2 ? compareOrderedValues(a!, b!) : null
    return order === null ? null : (name === 'min_val' ? order <= 0 : order >= 0) ? a! : b!
  }
  if (args.length !== 1) return null
  if (name === 'hash') return vBytes(sha256Sync(encodeValue(a!)))
  return a!.kind === 'string' ? vInt(utf8(a!.value).length) : a!.kind === 'bytes' ? vInt(a!.value.length) : a!.kind === 'record' ? vInt(a!.fields.size) : null
}

/** The value of `expr`, or null where it has none: a variable that stands for nothing, kinds that don't go together, a division by zero. */
function evaluate(expr: Expr, binding: Binding): DatalogValue | null {
  switch (expr.kind) {
    case 'literal': return expr.value
    case 'var': return binding.get(expr.name) ?? null
    case 'wildcard': return null
    case 'record':
    case 'tuple': {
      const fields = new Map<string, DatalogValue>()
      for (const [key, of] of expr.kind === 'record' ? expr.fields.map(f => [f.key, f.value] as const) : expr.elements.map((e, i) => [String(i).padStart(4, '0'), e] as const)) {
        const value = evaluate(of, binding)
        if (value === null) return null
        fields.set(key, value)
      }
      return vRecord(fields)
    }
    case 'field': {
      const target = evaluate(expr.target, binding)
      return target?.kind === 'record' ? target.fields.get(expr.field) ?? null : null
    }
    case 'bucket': {
      const time = evaluate(expr.time, binding), window = evaluate(expr.windowMs, binding)
      return time?.kind === 'int' && window?.kind === 'int' && window.value > 0n ? vInt(computeBucket(time.value, window.value)) : null
    }
    case 'unary': {
      const value = evaluate(expr.operand, binding)
      return value?.kind === 'int' ? vInt(-value.value) : value?.kind === 'float' ? vFloat(-value.value) : null
    }
    case 'binary': {
      const left = evaluate(expr.left, binding), right = evaluate(expr.right, binding)
      return left === null || right === null ? null : arithmetic(expr.op, left, right)
    }
    case 'call': {
      const args = expr.args.map(a => evaluate(a, binding))
      return args.every(a => a !== null) ? call(expr.name, args) : null
    }
  }
}

function holds(op: CompareOp, left: DatalogValue, right: DatalogValue): boolean {
  if (op === '==') return valuesEqual(left, right)
  if (op === '!=') return !valuesEqual(left, right)
  const order = compareOrderedValues(left, right)
  return order !== null && (op === '<' ? order < 0 : op === '<=' ? order <= 0 : op === '>' ? order > 0 : order >= 0)
}

/** `binding` where `name` stands for `value`: with it added, or as it is where it says so already; null where it says otherwise. */
function having(binding: Binding, name: string, value: DatalogValue): Binding | null {
  const held = binding.get(name)
  if (held !== undefined) return valuesEqual(held, value) ? binding : null
  return new Map(binding).set(name, value)
}

/** Whether `pattern` can be `value`. What its variables stand for then is put into `into`. */
function match(pattern: Expr, value: DatalogValue, into: Map<string, DatalogValue>): boolean {
  if (pattern.kind === 'wildcard') return true
  if (pattern.kind === 'record') {
    return value.kind === 'record' && value.fields.size === pattern.fields.length
      && pattern.fields.every(f => { const held = value.fields.get(f.key); return held !== undefined && match(f.value, held, into) })
  }
  const made = evaluate(pattern, into)
  if (made !== null) return valuesEqual(made, value)
  if (pattern.kind === 'var') into.set(pattern.name, value)
  return pattern.kind === 'var'
}

const varsIn = (...exprs: readonly Expr[]): string[] => {
  const out = new Set<string>()
  for (const e of exprs) collectExprVars(e, out)
  return [...out]
}

/** Every variable that a literal names, those inside it included. */
function varsOfLiteral(lit: BodyLiteral): string[] {
  switch (lit.kind) {
    case 'atom':
    case 'not': return varsIn(...lit.atom.args)
    case 'compare': return varsIn(lit.left, lit.right)
    case 'bind': return [lit.variable, ...varsIn(lit.expr)]
    case 'aggregate': return [...lit.bindVar === undefined ? [] : [lit.bindVar], ...varsIn(...lit.target, ...lit.compare === undefined ? [] : [lit.compare.rhs]), ...lit.body.flatMap(varsOfLiteral)]
    case 'rank': return [lit.rankVar, ...varsIn(lit.key, lit.order), ...(lit.body ?? []).flatMap(varsOfLiteral)]
  }
}

/** Whether an atom's argument can be compared with a row: a variable takes any value, and what is computed has to be known. */
const matchable = (pattern: Expr, known: ReadonlySet<string>): boolean =>
  pattern.kind === 'var' || pattern.kind === 'wildcard' || (pattern.kind === 'record' ? pattern.fields.every(f => matchable(f.value, known)) : varsIn(pattern).every(v => known.has(v)))

type Step = { readonly lit: BodyLiteral; readonly atom: number }

/**
 * The literals in the order they are gone through: `first`, then always what only leaves rows out, then the atom of which most is known. That way a change of one
 * row is joined with those that share something with it. What counts or ranks comes after everything that doesn't need its result, so it always sees the same variables.
 */
function plan(body: readonly BodyLiteral[], start: Iterable<string>, first: number): readonly Step[] {
  const known = new Set(start), out: Step[] = []
  let atoms = 0
  const left: Step[] = body.map(lit => ({ lit, atom: lit.kind === 'atom' ? atoms++ : -1 }))
  const all = (exprs: readonly Expr[]): boolean => varsIn(...exprs).every(v => known.has(v))
  const ready = ({ lit }: Step): boolean => {
    if (lit.kind === 'not') return all(lit.atom.args)
    if (lit.kind === 'bind') return all([lit.expr])
    if (lit.kind !== 'compare') return false
    return all([lit.left, lit.right]) || (lit.op === '==' && ((lit.left.kind === 'var' && all([lit.right])) || (lit.right.kind === 'var' && all([lit.left]))))
  }
  const take = (step: Step): void => {
    left.splice(left.indexOf(step), 1)
    out.push(step)
    const { lit } = step
    if (lit.kind === 'aggregate') { if (lit.bindVar !== undefined) known.add(lit.bindVar) }
    else for (const v of varsOfLiteral(lit)) known.add(v)
  }
  const pinned = left.find(s => first >= 0 && s.atom === first)
  if (pinned?.lit.kind === 'atom' && pinned.lit.atom.args.every(a => matchable(a, known))) take(pinned)
  while (left.length > 0) {
    // What reads the place that a rule-level `rank` gives waits for it
    const ranks = left.flatMap(s => s.lit.kind === 'rank' && s.lit.body === undefined ? [s as Step & { readonly lit: Rank }] : [])
    const now = left.filter(s => !ranks.some(r => r !== s && varsOfLiteral(s.lit).includes(r.lit.rankVar)))
    const share = ({ lit }: Step): number => lit.kind === 'atom' && lit.atom.args.every(a => matchable(a, known)) ? lit.atom.args.filter(a => a.kind !== 'wildcard' && all([a])).length : -1
    const atom = now.filter(s => share(s) >= 0).reduce<Step | undefined>((best, s) => best === undefined || share(s) > share(best) ? s : best, undefined)
    take(now.find(ready) ?? atom ?? now.find(({ lit }) => lit.kind === 'aggregate' ? lit.compare === undefined || all([lit.compare.rhs]) : lit.kind === 'rank' && lit.body !== undefined)
      ?? now.find(s => !ranks.includes(s as Step & { readonly lit: Rank })) ?? now[0] ?? left[0]!)
  }
  return out
}

const PLANS = new WeakMap<readonly BodyLiteral[], Map<string, readonly Step[]>>()
function planOf(body: readonly BodyLiteral[], start: Binding, first: number): readonly Step[] {
  let plans = PLANS.get(body)
  if (plans === undefined) PLANS.set(body, (plans = new Map<string, readonly Step[]>()))
  const id = [first, ...start.keys()].join()
  let made = plans.get(id)
  if (made === undefined) plans.set(id, (made = plan(body, start.keys(), first)))
  return made
}

/** What `binding` makes known of an atom: the columns and what they hold, and the columns left open. */
function askOf(atom: Atom, binding: Binding): { readonly columns: readonly number[]; readonly values: readonly DatalogValue[]; readonly open: readonly number[] } {
  const columns: number[] = [], values: DatalogValue[] = [], open: number[] = []
  atom.args.forEach((arg, i) => {
    const value = evaluate(arg, binding)
    if (value === null) open.push(i)
    else { columns.push(i); values.push(value) }
  })
  return { columns, values, open }
}

/** The positive atom of `body` for which there are fewest rows once `start` is known. */
export function rarest(body: readonly BodyLiteral[], start: Binding, count: (relation: string, columns: readonly number[], values: readonly DatalogValue[]) => number): number {
  const counts = body.flatMap(l => {
    if (l.kind !== 'atom') return []
    const { columns, values } = askOf(l.atom, start)
    return [count(l.atom.predicate, columns, values)]
  })
  return counts.indexOf(Math.min(...counts))
}

function* rowsOf(atom: Atom, binding: Binding, source: RowSource, position: number): Generator<Binding, undefined> {
  const { columns, values, open } = askOf(atom, binding)
  for (const row of source.find(atom.predicate, columns, values, position)) {
    source.visited += 1
    const out = open.length === 0 ? binding : new Map(binding)
    if (open.every(i => match(atom.args[i]!, row[i]!, out as Map<string, DatalogValue>))) yield out
  }
  return undefined
}

/** A binding as bytes in hex. Rows that `rank` finds equal stand in this order. */
const bindingKey = (binding: Binding): string => bytesToHex(encodeTuple([...binding].sort((a, b) => (a[0] < b[0] ? -1 : 1)).flatMap(([name, value]) => [vString(name), value])))

function aggregate(op: AggregateOp, target: readonly Expr[], found: readonly Binding[]): DatalogValue | null {
  if (op === 'count') return vInt(new Set(found.map(b => target.map(t => evaluate(t, b))).filter(row => row.every(v => v !== null)).map(tupleKey)).size)
  // Each binding counts once, so two rows with the same number are both in the sum
  const values = [...new Map(found.map(b => [bindingKey(b), b])).values()].flatMap(b => evaluate(target[0]!, b) ?? []), [one] = values
  if (op === 'sum') {
    if (one === undefined) return vInt(0n)
    // In order: a sum of floats depends on it
    return values.sort(compareValues).reduce<DatalogValue | null>((sum, v) => sum === null ? null : arithmetic('+', sum, v), one.kind === 'float' ? vFloat(0) : vInt(0n))
  }
  if (one === undefined || values.slice(1).some(v => compareOrderedValues(v, one) === null)) return null
  return values.reduce((best, v) => (op === 'min' ? compareOrderedValues(v, best)! < 0 : compareOrderedValues(v, best)! > 0) ? v : best)
}

/** Each binding with its place, from 1, among those with the same key. */
function ranked(lit: Rank, found: readonly Binding[]): Binding[] {
  const groups = new Map<string, { readonly binding: Binding; readonly order: DatalogValue; readonly tie: string }[]>()
  for (const binding of found) {
    const key = evaluate(lit.key, binding), order = evaluate(lit.order, binding)
    if (key === null || order === null) continue
    const at = tupleKey([key]), one = { binding, order, tie: bindingKey(binding) }, group = groups.get(at)
    if (group === undefined) groups.set(at, [one])
    else group.push(one)
  }
  return [...groups.values()].flatMap(group => group.sort((a, b) => compareValues(a.order, b.order) || (a.tie < b.tie ? -1 : a.tie > b.tie ? 1 : 0))
    .flatMap(({ binding }, i) => having(binding, lit.rankVar, vInt(i + 1)) ?? []))
}

function compared(lit: Compare, binding: Binding): Binding | null {
  const left = evaluate(lit.left, binding), right = evaluate(lit.right, binding)
  if (lit.op === '==' && left === null && right !== null && lit.left.kind === 'var') return having(binding, lit.left.name, right)
  if (lit.op === '==' && right === null && left !== null && lit.right.kind === 'var') return having(binding, lit.right.name, left)
  return left !== null && right !== null && holds(lit.op, left, right) ? binding : null
}

/** Every way to fill in the variables of `body` that fits the rows of `source`, going on from `start`. `first`: the positive atom to begin with, if it can be. */
export function evaluateBody(body: readonly BodyLiteral[], source: RowSource, start: Binding = new Map(), first = -1): Binding[] {
  let found: Binding[] = [start]
  for (const { lit, atom } of planOf(body, start, first)) {
    if (found.length === 0) return found
    switch (lit.kind) {
      case 'atom': found = found.flatMap(b => [...rowsOf(lit.atom, b, source, atom)]); break
      case 'not': found = found.filter(b => rowsOf(lit.atom, b, source, -1).next().done === true); break
      case 'bind': found = found.flatMap(b => { const value = evaluate(lit.expr, b); return value === null ? [] : having(b, lit.variable, value) ?? [] }); break
      case 'compare': found = found.flatMap(b => compared(lit, b) ?? []); break
      case 'aggregate':
        found = found.flatMap(b => {
          const value = aggregate(lit.op, lit.target, evaluateBody(lit.body, inside(source), b))
          if (value === null) return []
          if (lit.bindVar !== undefined) return having(b, lit.bindVar, value) ?? []
          const than = evaluate(lit.compare!.rhs, b)
          return than !== null && holds(lit.compare!.op, value, than) ? [b] : []
        })
        break
      case 'rank': {
        const inner = lit.body
        found = inner === undefined ? ranked(lit, [...new Map(found.map(b => [bindingKey(b), b])).values()]) : found.flatMap(b => ranked(lit, evaluateBody(inner, inside(source), b)))
        break
      }
    }
  }
  return found
}

/** The same rows for a body within the body: its atoms are not the ones that `first` counts. */
const inside = (source: RowSource): RowSource => ({
  find: (relation, columns, values) => source.find(relation, columns, values, -1),
  get visited() { return source.visited },
  set visited(n) { source.visited = n },
})

/** The row that a rule makes of a binding, or null where one of its values can't be made. */
export function headRow(rule: RuleStmt, binding: Binding): DatalogTuple | null {
  const row = rule.head.args.map(a => evaluate(a, binding))
  return row.every(v => v !== null) ? row : null
}

/** The rows that a program itself says. */
export const programFacts = (program: DatalogProgram): readonly (readonly [string, DatalogTuple])[] => program.facts.map(fact => {
  const row = fact.args.map(a => evaluate(a, new Map()))
  if (!row.every(v => v !== null)) throw new Error(`DATALOG_FACT_WITHOUT_VALUE:${fact.predicate}`)
  return [fact.predicate, row]
})

/** Where the head of `rule` can only be `row`: what its plain variables stand for then, or null if it can't be. */
export function fromHead(rule: RuleStmt, row: DatalogTuple): Binding | null {
  const out = new Map<string, DatalogValue>()
  return rule.head.args.every((arg, i) => (arg.kind !== 'var' && arg.kind !== 'literal') || match(arg, row[i]!, out)) ? out : null
}
