import { evaluateBody, fromHead, headRow, programFacts, rarest, type Binding, type RowSource } from './body.js'
import { parseProgram, type BodyLiteral, type DatalogProgram, type RuleStmt } from './parser.js'
import { analyzeProgram, bodyReads, type AnalyzedProgram, type Layer } from './stratify.js'
import { TupleSet } from './tuple-set.js'
import { tupleKey, type DatalogTuple, type DatalogValue } from './values.js'

/** Rows by relation. */
export type Facts = Readonly<Record<string, readonly DatalogTuple[]>>

export interface ViewDeltaInput {
  /** Taken out first. */
  readonly retractions?: Facts
  readonly inserts?: Facts
}

export interface EngineOptions {
  /** The most rows that a relation may have. Whether one gets more depends on the rows given and not on how the engine came there. */
  readonly maxRows?: number
}
/** `datalog-authority.ts` hands an empty object to each call. */
type Nothing = Readonly<Record<string, never>>

/** What a relation gained and lost. */
export interface RelationChange { readonly added: TupleSet; readonly removed: TupleSet }

/** A relation would have more rows than `maxRows`. Nothing was changed. */
export class TooManyRowsError extends Error {
  readonly code = 'DATALOG_TOO_MANY_ROWS' as const
  constructor(readonly relation: string, readonly maxRows: number) {
    super(`DATALOG_TOO_MANY_ROWS: ${relation} would have more than ${maxRows} rows`)
    this.name = 'TooManyRowsError'
  }
}

/** Never thrown: a change that fails is taken back whole. `datalog-authority.ts` still asks for it. */
export class DatalogEnginePoisonedError extends Error {}

/** Every relation as it was at one moment. Relations that stay the same are shared with the results before and after. */
export class ReferenceResult {
  /** `work`: the rows that the last change made the engine look at, make and take out. It depends on the engine's way there, so nobody can be charged by it. */
  constructor(readonly relations: ReadonlyMap<string, TupleSet>, readonly work: number) {}

  /** All rows of `relation`, in the order of `compareTuples`. */
  query(relation: string): readonly DatalogTuple[] { return this.relations.get(relation)?.sorted() ?? [] }

  /** The rows of `relation`, which has `arity` columns, whose `columns` (ascending) hold `values`, in that order. */
  lookup(relation: string, arity: number, columns: readonly number[], values: readonly DatalogValue[]): readonly DatalogTuple[] {
    return lookupIn(this.relations, relation, arity, columns, values)
  }

  contains(relation: string, row: DatalogTuple): boolean { return this.relations.get(relation)?.has(tupleKey(row)) ?? false }
  relationNames(): readonly string[] { return [...this.relations.keys()].sort() }
}

function lookupIn(relations: ReadonlyMap<string, TupleSet>, relation: string, arity: number, columns: readonly number[], values: readonly DatalogValue[]): readonly DatalogTuple[] {
  const found = relations.get(relation)?.lookup(columns, values) ?? []
  return found[0]?.length === arity ? found : []
}

type Rows = Map<string, TupleSet>
const put = (to: Rows, relation: string, key: string, row: DatalogTuple): void => {
  let rows = to.get(relation)
  if (rows === undefined) to.set(relation, (rows = new TupleSet()))
  rows.add(key, row)
}

/** A rule as it is kept up. */
interface Kept {
  readonly rule: RuleStmt
  readonly head: string
  /** The relation of each positive atom. */
  readonly atoms: readonly string[]
  /** The body without `not`: whatever it finds may have been derived before a change. */
  readonly loose: readonly BodyLiteral[]
  /** For each `not`, the body, with and without the others, that begins with the rows it speaks of. */
  readonly nots: readonly { readonly relation: string; readonly loose: readonly BodyLiteral[]; readonly body: readonly BodyLiteral[] }[]
}

interface KeptLayer extends Layer {
  readonly kept: readonly Kept[]
  readonly heads: ReadonlySet<string>
  readonly reads: ReadonlySet<string>
  /** Something in it counts or ranks: it is made anew when a relation it reads changed. */
  readonly whole: boolean
}

function keep(layer: Layer): KeptLayer {
  const heads = new Set(layer.rules.map(r => r.head.predicate))
  return {
    ...layer, heads,
    reads: new Set(layer.rules.flatMap(r => [...bodyReads(r.body)].map(({ atom }) => atom.predicate))),
    whole: layer.rules.some(r => r.body.some(l => l.kind === 'aggregate' || l.kind === 'rank')),
    kept: layer.rules.map(rule => {
      const loose = rule.body.filter(l => l.kind !== 'not')
      return {
        rule, head: rule.head.predicate, loose,
        atoms: rule.body.flatMap(l => l.kind === 'atom' ? [l.atom.predicate] : []),
        nots: rule.body.flatMap(l => {
          if (l.kind !== 'not') return []
          const spoken: BodyLiteral = { kind: 'atom', atom: l.atom, span: l.span }
          return [{ relation: l.atom.predicate, loose: [spoken, ...loose], body: [spoken, ...rule.body] }]
        }),
      }
    }),
  }
}

/**
 * The one engine: it holds every relation of a program and keeps them up when given rows change.
 *
 * A layer is touched only if a relation it reads changed. There, rows that a change may have taken the ground from are taken out, put back if some rule still
 * makes them, and then what new rows lead to is added (delete and rederive). A layer that counts or ranks is made anew. Relations are a function of the rows
 * given alone, whatever the way there: `evaluateReference` says which. A change that fails leaves everything as it was.
 */
export class IncrementalDatalogViews {
  readonly analyzed: AnalyzedProgram
  readonly #layers: readonly KeptLayer[]
  readonly #relations: Rows
  /** What the program says itself: no change takes it out. */
  readonly #said: Rows = new Map()
  readonly #given: ReadonlySet<string>
  #started = false
  #work = 0
  readonly #limit: number
  /** What the change under way did, to take it back. */
  #done: { readonly rows: TupleSet; readonly key: string; readonly row: DatalogTuple; readonly added: boolean }[] = []
  readonly #stats = { kept: 0, skipped: 0, whole: 0 }

  constructor(program: string | DatalogProgram | AnalyzedProgram, { maxRows = Infinity }: EngineOptions = {}) {
    this.#limit = maxRows
    const read = typeof program === 'string' ? parseProgram(program) : program
    this.analyzed = 'layers' in read ? read : analyzeProgram(read)
    this.#layers = this.analyzed.layers.map(keep)
    this.#relations = new Map([...this.analyzed.relations.keys()].map(name => [name, new TupleSet()]))
    for (const [relation, row] of programFacts(this.analyzed.program)) {
      put(this.#said, relation, tupleKey(row), row)
      put(this.#relations, relation, tupleKey(row), row)
    }
    const derived = new Set(this.#layers.flatMap(l => [...l.heads]))
    this.#given = new Set([...this.analyzed.relations.values()].flatMap(r => r.role === 'base' && !derived.has(r.name) ? [r.name] : []))
  }

  /** How many layers were kept up by what changed, left alone, and made anew since the start. */
  get stats(): Readonly<{ kept: number; skipped: number; whole: number }> { return { ...this.#stats } }

  #add(relation: string, key: string, row: DatalogTuple): boolean {
    const rows = this.#relations.get(relation)!
    if (!rows.add(key, row)) return false
    this.#done.push({ rows, key, row, added: true })
    this.#work += 1
    if (rows.size > this.#limit) throw new TooManyRowsError(relation, this.#limit)
    return true
  }

  #delete(relation: string, key: string): boolean {
    const rows = this.#relations.get(relation)!, row = rows.get(key)
    if (row === undefined) return false
    rows.delete(key)
    this.#done.push({ rows, key, row, added: false })
    this.#work += 1
    return true
  }

  /** What `body` finds in `rows` where its atom `at` sees only `pinned`, and every other atom also what `before` still had. `first`: the atom to begin with. */
  #find(body: readonly BodyLiteral[], options: { readonly pinned?: TupleSet; readonly at?: number; readonly before?: ReadonlyMap<string, TupleSet>; readonly start?: Binding; readonly first?: number; readonly rows?: ReadonlyMap<string, TupleSet> } = {}): Binding[] {
    const { pinned, at = -1, before, start, first = at, rows = this.#relations } = options
    const source: RowSource = {
      visited: 0,
      find: (relation, columns, values, atom) => {
        if (atom >= 0 && atom === at) return pinned!.find(columns, values)
        const now = rows.get(relation)!.find(columns, values), was = before?.get(relation)?.find(columns, values)
        return was === undefined ? now : [...now, ...was]
      },
    }
    const found = evaluateBody(body, source, start, first)
    this.#work += source.visited
    return found
  }

  /** Adds what the rules of a layer make of `wave`, rows of its own relations, and what they make of that, until nothing new comes. */
  #spread(layer: KeptLayer, wave: Rows, add: (relation: string, key: string, row: DatalogTuple) => boolean, rows: ReadonlyMap<string, TupleSet> = this.#relations): void {
    while (wave.size > 0) {
      const next: Rows = new Map()
      for (const { rule, head, atoms } of layer.kept) atoms.forEach((relation, at) => {
        const pinned = wave.get(relation)
        if (pinned === undefined) return
        for (const row of this.#rowsOf(rule, this.#find(rule.body, { pinned, at, rows }))) if (add(head, ...row)) put(next, head, ...row)
      })
      wave = next
    }
  }

  #rowsOf(rule: RuleStmt, found: readonly Binding[]): (readonly [string, DatalogTuple])[] {
    return found.flatMap(b => { const row = headRow(rule, b); return row === null ? [] : [[tupleKey(row), row] as const] })
  }

  /** Every row of a layer, from nothing. */
  #fill(layer: KeptLayer, add: (relation: string, key: string, row: DatalogTuple) => boolean, rows: ReadonlyMap<string, TupleSet> = this.#relations): void {
    const wave: Rows = new Map()
    for (const { rule, head } of layer.kept) for (const row of this.#rowsOf(rule, this.#find(rule.body, { rows }))) if (add(head, ...row)) put(wave, head, ...row)
    this.#spread(layer, wave, add, rows)
  }

  /** A layer made anew beside the old one, of which only the difference is changed. */
  #remake(layer: KeptLayer): void {
    const rows = new Map(this.#relations)
    for (const head of layer.heads) rows.set(head, new TupleSet(this.#said.get(head)?.entries()))
    this.#fill(layer, (relation, key, row) => {
      const made = rows.get(relation)!
      if (!made.add(key, row)) return false
      if (made.size > this.#limit) throw new TooManyRowsError(relation, this.#limit)
      return true
    }, rows)
    for (const head of layer.heads) {
      const now = rows.get(head)!
      for (const [key] of [...this.#relations.get(head)!.entries()]) if (!now.has(key)) this.#delete(head, key)
      for (const [key, row] of now.entries()) this.#add(head, key, row)
    }
  }

  /** `changes`: what the layers below gained and lost. */
  #keepUp(layer: KeptLayer, changes: ReadonlyMap<string, RelationChange>): void {
    const before = new Map([...changes].map(([relation, c]) => [relation, c.removed] as const))
    // What may have lost its ground, found in the rows as they were. The layer's own are still all there
    const doubtful: Rows = new Map()
    let wave: Rows = new Map()
    const doubt = ({ rule, head }: Kept, found: readonly Binding[]): void => {
      for (const [key, row] of this.#rowsOf(rule, found)) {
        if (!this.#relations.get(head)!.has(key) || (this.#said.get(head)?.has(key) ?? false) || (doubtful.get(head)?.has(key) ?? false)) continue
        put(doubtful, head, key, row)
        put(wave, head, key, row)
      }
    }
    const changed = (relation: string, what: keyof RelationChange): TupleSet | undefined => {
      const rows = changes.get(relation)?.[what]
      return rows === undefined || rows.size === 0 ? undefined : rows
    }
    for (const kept of layer.kept) {
      kept.atoms.forEach((relation, at) => { const pinned = changed(relation, 'removed'); if (pinned !== undefined) doubt(kept, this.#find(kept.loose, { pinned, at, before })) })
      for (const n of kept.nots) { const pinned = changed(n.relation, 'added'); if (pinned !== undefined) doubt(kept, this.#find(n.loose, { pinned, at: 0, before })) }
    }
    while (wave.size > 0) {
      const last = wave
      wave = new Map()
      for (const kept of layer.kept) kept.atoms.forEach((relation, at) => { const pinned = last.get(relation); if (pinned !== undefined) doubt(kept, this.#find(kept.loose, { pinned, at, before })) })
    }
    for (const [relation, rows] of doubtful) for (const [key] of rows.entries()) this.#delete(relation, key)

    wave = new Map()
    const add = (relation: string, key: string, row: DatalogTuple): boolean => this.#add(relation, key, row)
    const gain = (kept: Kept, found: readonly Binding[]): void => { for (const row of this.#rowsOf(kept.rule, found)) if (add(kept.head, ...row)) put(wave, kept.head, ...row) }
    for (const kept of layer.kept) {
      for (const [key, row] of doubtful.get(kept.head)?.entries() ?? []) {
        const start = this.#relations.get(kept.head)!.has(key) ? null : fromHead(kept.rule, row)
        if (start === null) continue
        const first = rarest(kept.rule.body, start, (relation, columns, values) => this.#relations.get(relation)!.count(columns, values))
        gain(kept, this.#find(kept.rule.body, { start, first }).filter(b => { const made = headRow(kept.rule, b); return made !== null && tupleKey(made) === key }))
      }
      kept.atoms.forEach((relation, at) => { const pinned = changed(relation, 'added'); if (pinned !== undefined) gain(kept, this.#find(kept.rule.body, { pinned, at })) })
      for (const n of kept.nots) { const pinned = changed(n.relation, 'removed'); if (pinned !== undefined) gain(kept, this.#find(n.body, { pinned, at: 0 })) }
    }
    this.#spread(layer, wave, add)
  }

  /** What `#done` came to since `from`, relation by relation. */
  #changesSince(from: number, into: Map<string, RelationChange>, names: Iterable<string>): void {
    const of = new Map([...names].map(name => [this.#relations.get(name)!, name] as const))
    for (const { rows, key, row, added } of this.#done.slice(from)) {
      const name = of.get(rows)!
      let change = into.get(name)
      if (change === undefined) into.set(name, (change = { added: new TupleSet(), removed: new TupleSet() }))
      // Out and in again is no change
      if (!(added ? change.removed : change.added).delete(key)) (added ? change.added : change.removed).add(key, row)
    }
    for (const name of of.values()) { const c = into.get(name); if (c !== undefined && c.added.size + c.removed.size === 0) into.delete(name) }
  }

  /** Takes given rows out, puts others in, and keeps everything derived up with it. Gives what each relation gained and lost. */
  applyDeltaSync({ inserts = {}, retractions = {} }: ViewDeltaInput, _: Nothing = {}): ReadonlyMap<string, RelationChange> {
    for (const facts of [retractions, inserts]) for (const [relation, rows] of Object.entries(facts)) {
      if (!this.#given.has(relation)) throw new Error(`DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN:${relation}`)
      const { arity } = this.analyzed.relations.get(relation)!
      if (rows.some(row => row.length !== arity)) throw new Error(`DATALOG_ARITY:${relation} has ${arity} columns`)
    }
    this.#done = []
    this.#work = 0
    const stats = { ...this.#stats }
    try {
      for (const [relation, rows] of Object.entries(retractions)) for (const row of rows) {
        const key = tupleKey(row)
        if (!(this.#said.get(relation)?.has(key) ?? false)) this.#delete(relation, key)
      }
      for (const [relation, rows] of Object.entries(inserts)) for (const row of rows) this.#add(relation, tupleKey(row), row)
      const changes = new Map<string, RelationChange>()
      this.#changesSince(0, changes, this.#given)
      for (const layer of this.#layers) {
        const from = this.#done.length
        if (!this.#started) this.#fill(layer, (relation, key, row) => this.#add(relation, key, row))
        else if (![...layer.reads].some(r => changes.has(r))) { this.#stats.skipped += 1; continue }
        else if (layer.whole) { this.#stats.whole += 1; this.#remake(layer) }
        else { this.#stats.kept += 1; this.#keepUp(layer, changes) }
        this.#changesSince(from, changes, layer.heads)
      }
      this.#started = true
      return changes
    } catch (err) {
      for (const { rows, key, row, added } of this.#done.reverse()) {
        if (added) rows.delete(key)
        else rows.add(key, row)
      }
      Object.assign(this.#stats, stats)
      throw err
    } finally { this.#done = [] }
  }

  /** Makes the given rows be exactly these. Only what differs is applied. */
  syncBaseFactsSync(facts: Facts, _: Nothing = {}): ReferenceResult {
    const inserts: Record<string, DatalogTuple[]> = {}, retractions: Record<string, DatalogTuple[]> = {}
    for (const relation of this.#given) {
      const held = this.#relations.get(relation)!, wanted = new Set<string>()
      for (const row of facts[relation] ?? []) {
        const key = tupleKey(row)
        wanted.add(key)
        if (!held.has(key)) (inserts[relation] ??= []).push(row)
      }
      for (const [key, row] of held.entries()) if (!wanted.has(key)) (retractions[relation] ??= []).push(row)
    }
    this.applyDeltaSync({ inserts, retractions })
    return this.toReferenceResult()
  }

  /** The rows of `relation` as they are now (`ReferenceResult.lookup`). */
  liveLookup(relation: string, arity: number, columns: readonly number[], values: readonly DatalogValue[]): readonly DatalogTuple[] {
    return lookupIn(this.#relations, relation, arity, columns, values)
  }

  toReferenceResult(): ReferenceResult { return new ReferenceResult(new Map([...this.#relations].map(([name, rows]) => [name, rows.snapshot()])), this.#work) }
}

/** All that a program comes to over `facts`, once. */
export const evaluateProgram = (program: string | DatalogProgram | AnalyzedProgram, { facts = {} }: { readonly facts?: Facts } = {}): ReferenceResult =>
  new IncrementalDatalogViews(program).syncBaseFactsSync(facts)
