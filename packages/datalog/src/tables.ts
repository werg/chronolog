/**
 * Tables that a topic derives by rules from the states of the topics at and below it, for reducers of its domain to look things up in (docs/DERIVED_TABLES.md).
 * A prototype: the fold doesn't use it yet.
 */
import { fitsTemplate, isTemplate, ROOT_TOPIC } from '@chronolog/canonical'
import { IncrementalDatalogViews } from './engine.js'
import { parseProgram, type Expr } from './parser.js'
import { analyzeProgram, type AnalyzedProgram } from './stratify.js'
import { vBool, vInt, vNull, vString, type DatalogTuple, type DatalogValue } from './values.js'

/** Where the rows of a given relation come from. */
export interface TableSource {
  /** The topic itself, one below it, or a family (`procs/*`). */
  readonly topic: string
  /** The way to a map in the topic's state, or to one object. The state itself where it is left out. */
  readonly at?: readonly string[]
  /** One for each column of the relation: a field, `$topic` (the topic's name), `$key` or `$value`. With `$key` each entry of the map is a row (`$value`: the entry itself), without it the object is one. */
  readonly columns: readonly string[]
}

export interface TablesDeclaration {
  /** Datalog. Each relation that is declared `base` has a source, and the derived ones are the tables. */
  readonly rules: string
  readonly from: Readonly<Record<string, TableSource>>
  /** The most rows of each relation. */
  readonly maxRows?: number
}

export const TABLE_MAX_ROWS = 100_000
const DEFAULT_MAX_ROWS = 10_000, MAX_TEXT = 1_024, MAX_RULES = 64, MAX_ATOMS = 4

export class TablesError extends Error {
  constructor(readonly code: 'TABLES_MALFORMED' | 'TABLE_UNKNOWN', message: string) {
    super(`${code}: ${message}`)
    this.name = 'TablesError'
  }
}
const malformed = (why: string): TablesError => new TablesError('TABLES_MALFORMED', why)

export interface CheckedTables { readonly analyzed: AnalyzedProgram; readonly sources: ReadonlyMap<string, TableSource>; readonly maxRows: number }

/** Checks what `owner` declares. Whatever a table could take more than its rows to keep up is refused here. */
export function checkTables(owner: string, { rules, from, maxRows = DEFAULT_MAX_ROWS }: TablesDeclaration): CheckedTables {
  const analyzed = analyzeProgram(parseProgram(rules), { everyRule: true })
  if (!Number.isSafeInteger(maxRows) || maxRows < 1 || maxRows > TABLE_MAX_ROWS) throw malformed(`maxRows is an integer in 1..${TABLE_MAX_ROWS}`)
  if (analyzed.program.rules.length > MAX_RULES) throw malformed(`at most ${MAX_RULES} rules`)
  if (!analyzed.ingressValid) throw malformed(analyzed.ingressViolations[0]!.message)
  // What tables hold comes from states: rules pass values on, and make none that a state couldn't have
  const plain = (e: Expr): boolean => e.kind === 'literal' && isCell(e.value)
  for (const { predicate, args } of analyzed.program.facts) if (!args.every(plain)) throw malformed(`a fact of ${predicate} has a value that no state can have`)
  for (const { head, body } of analyzed.program.rules) {
    if (body.some(l => l.kind === 'aggregate' || l.kind === 'rank')) throw malformed(`${head.predicate} counts or ranks, which would make it anew at each change`)
    const given = new Set(body.flatMap(l => l.kind === 'atom' ? l.atom.args.flatMap(a => a.kind === 'var' ? [a.name] : []) : []))
    if (!head.args.every(a => plain(a) || (a.kind === 'var' && given.has(a.name)))) throw malformed(`a rule for ${head.predicate} makes a value instead of passing one on`)
    if (body.filter(l => l.kind === 'atom').length > MAX_ATOMS) throw malformed(`a rule for ${head.predicate} joins more than ${MAX_ATOMS} relations`)
  }
  const declared = new Set(analyzed.program.declarations.map(d => d.name)), sources = new Map(Object.entries(from))
  for (const [name, { role, arity }] of analyzed.relations) {
    if (!declared.has(name)) throw malformed(`${name} is not declared`)
    const source = sources.get(name)
    if ((source !== undefined) !== (role === 'base')) throw malformed(role === 'base' ? `${name} has no source` : `${name} is derived, and has a source`)
    if (source === undefined) continue
    if (source.columns.length !== arity) throw malformed(`${name} has ${arity} columns, and its source ${source.columns.length}`)
    if (source.topic !== owner && !source.topic.startsWith(owner === ROOT_TOPIC ? '' : `${owner}/`)) throw malformed(`${source.topic} is not below ${owner}`)
    // Two places never make the same row, so a row goes when its place does
    if (isTemplate(source.topic) && !source.columns.includes('$topic')) throw malformed(`${name} comes from many topics: one of its columns is $topic`)
  }
  for (const name of sources.keys()) if (!analyzed.relations.has(name)) throw malformed(`${name} is in no rule`)
  return { analyzed, sources, maxRows }
}

/** The states of a domain's topics at one moment, as the kernel has them (`TopicState`). */
export interface TopicStates<Self = unknown> {
  get(topic: string): unknown
  /** The topics whose state is another one than `then`. */
  changedSince(then: Self): Iterable<string>
}

type Cell = string | number | boolean | null

/** A value of a state as one of a table, or null where it is none: an object, a list, a fraction, a long text. */
function toValue(value: unknown): DatalogValue | null {
  if (value === null) return vNull()
  if (typeof value === 'boolean') return vBool(value)
  if (typeof value === 'string') return value.length <= MAX_TEXT && value.isWellFormed() ? vString(value) : null
  return Number.isSafeInteger(value) ? vInt(value as number) : null
}

type CellValue = Extract<DatalogValue, { readonly kind: 'null' | 'bool' | 'int' | 'string' }>
const isCell = (v: DatalogValue): v is CellValue => v.kind === 'null' || v.kind === 'bool' || v.kind === 'string' || (v.kind === 'int' && Number.isSafeInteger(Number(v.value)))

/** `checkTables` lets no other value in. */
function fromValue(value: DatalogValue): Cell {
  const cell = value as CellValue
  return cell.kind === 'null' ? null : cell.kind === 'int' ? Number(cell.value) : cell.value
}

const isObject = (v: unknown): v is Readonly<Record<string, unknown>> => typeof v === 'object' && v !== null && !Array.isArray(v)
const field = (of: unknown, name: string): unknown => isObject(of) && Object.hasOwn(of, name) ? of[name] : undefined

/**
 * The rows that `topic` gives a relation in one state and not in `other`. An entry with a value that no table can hold is no row: whoever writes one topic
 * can't keep others from a table over many.
 */
function rowsBeside({ at = [], columns }: TableSource, topic: string, state: unknown, other: unknown): DatalogTuple[] {
  const [here, there] = [at.reduce(field, state), at.reduce(field, other)]
  if (!isObject(here) || here === there) return []
  const cells = (of: unknown, key?: string): unknown[] => columns.map(c => c === '$topic' ? topic : c === '$key' ? key : c === '$value' ? of : field(of, c) ?? null)
  // A reducer gives its state back as a copy, so entries are compared by what the columns take of them
  const row = (now: unknown[], was: unknown[] | undefined): DatalogTuple[] => {
    if (was !== undefined && now.every((v, i) => v === was[i])) return []
    const made = now.map(toValue)
    return made.every(v => v !== null) ? [made] : []
  }
  if (!columns.includes('$key')) return row(cells(here), isObject(there) ? cells(there) : undefined)
  return Object.keys(here).flatMap(key => row(cells(here[key], key), isObject(there) && Object.hasOwn(there, key) ? cells(there[key], key) : undefined))
}

/** What a topic's change from one state to another takes from the given relations, and puts in. */
function* givenBy({ sources }: CheckedTables, topic: string, was: unknown, now: unknown): Generator<{ readonly relation: string; readonly gone: readonly DatalogTuple[]; readonly come: readonly DatalogTuple[] }, undefined> {
  if (was === now) return undefined
  for (const [relation, source] of sources) {
    if (source.topic === topic || fitsTemplate(topic, source.topic)) yield { relation, gone: rowsBeside(source, topic, was, now), come: rowsBeside(source, topic, now, was) }
  }
  return undefined
}

/** How many given rows a write changes. It follows from the topic's own two states, so its author can pay for it without waiting for other writes. */
export const rowsChanged = (of: CheckedTables, topic: string, was: unknown, now: unknown): number =>
  [...givenBy(of, topic, was, now)].reduce((n, { gone, come }) => n + gone.length + come.length, 0)

/** The rows that a reducer was given, and what it asked. */
export interface TableRead { readonly table: string; readonly where: Readonly<Record<string, Cell>>; readonly rows: readonly DatalogTuple[] }

/**
 * The tables of one topic at one moment of its domain. `moveTo` takes them to any other, later, earlier or on another branch, by the topics that differ. From
 * nothing they are made the same way. They follow from the states alone.
 */
export class DerivedTables<States extends TopicStates<States>> {
  readonly #of: CheckedTables
  readonly #engine: IncrementalDatalogViews
  readonly #columns: ReadonlyMap<string, readonly string[]>
  #at: States

  /** `nothing`: a moment without topics. */
  constructor(of: CheckedTables, nothing: States) {
    this.#of = of
    this.#engine = new IncrementalDatalogViews(of.analyzed, { maxRows: of.maxRows })
    this.#columns = new Map(of.analyzed.program.declarations.map(d => [d.name, d.columns]))
    this.#at = nothing
    this.#engine.applyDeltaSync({})
  }

  /**
   * Takes the tables to `states`, and gives how many rows came and went in all of them, given and derived. That depends on the two moments alone. Where a
   * relation would have too many rows (`TooManyRowsError`), which depends on `states` alone, they stay where they are.
   */
  moveTo(states: States): number {
    const inserts: Record<string, DatalogTuple[]> = {}, retractions: Record<string, DatalogTuple[]> = {}
    for (const topic of states.changedSince(this.#at)) for (const { relation, gone, come } of givenBy(this.#of, topic, this.#at.get(topic), states.get(topic))) {
      for (const row of gone) (retractions[relation] ??= []).push(row)
      for (const row of come) (inserts[relation] ??= []).push(row)
    }
    let changed = 0
    for (const { added, removed } of this.#engine.applyDeltaSync({ inserts, retractions }).values()) changed += added.size + removed.size
    this.#at = states
    return changed
  }

  /** The rows of `table` that have these values, in one order everywhere. Looking them up costs one and one for each. */
  read(table: string, where: TableRead['where'] = {}): TableRead {
    const columns = this.#columns.get(table)
    if (columns === undefined) throw new TablesError('TABLE_UNKNOWN', table)
    const asked = columns.flatMap((name, i) => Object.hasOwn(where, name) ? [i] : [])
    if (asked.length !== Object.keys(where).length) throw new TablesError('TABLE_UNKNOWN', `${table} has the columns ${columns.join(', ')}`)
    const values = asked.map(i => toValue(where[columns[i]!]))
    return { table, where, rows: values.every(v => v !== null) ? this.#engine.liveLookup(table, columns.length, asked, values) : [] }
  }

  /** Whether the same question is answered now as it was: if not, the command that asked runs again. */
  same(read: TableRead): boolean {
    const { rows } = this.read(read.table, read.where)
    // Nothing among them changed since then: the engine still has the same array
    return rows === read.rows || (rows.length === read.rows.length && rows.every((row, i) => row.every((v, c) => fromValue(v) === fromValue(read.rows[i]![c]!))))
  }

  /** What the reducer sees of a read. */
  objects({ table, rows }: TableRead): Readonly<Record<string, Cell>>[] {
    const columns = this.#columns.get(table)!
    return rows.map(row => Object.fromEntries(columns.map((name, i) => [name, fromValue(row[i]!)])))
  }
}
