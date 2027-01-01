/** The batch program of the tests (rust/batch-fixture), what one can ask it, and a store that notices what is missing. Runs in Node and in browsers. */
import { bytesToHex, concatBytes, encodeCanonicalCbor, hexToBytes, principalIdSync, sha256Sync, type CborValue } from '@chronolog/canonical'
import { computeCasHash, type CasNode } from '@chronolog/records'
import {
  loadBatchProgram, type BatchBound, type BatchContext, type BatchFact, type BatchHost, type BatchKey, type BatchLimits, type BatchNode, type BatchProgram, type BatchRefused, type BatchResult,
  type BatchRun, type BatchState, type BatchTopic,
} from './batch-program.js'
import { MissingContentNodesError } from './sandbox-errors.js'
import type { StatePart } from './state-node.js'

export const LIMITS: BatchLimits = { maxGuard: 2 ** 33, memoryBytes: 32 * 1024 * 1024, judgeFuel: 200_000 }
export const MODULE = 'a1'.repeat(32)

const NONE = new Uint8Array(0)
const text = new TextEncoder()
export const key = (name: string): Uint8Array<ArrayBuffer> => text.encode(name)
const of = (...items: CborValue[]): Uint8Array => encodeCanonicalCbor(items)
/** It adds 1 to each of the rows `name0`, `name1` …; what it says it can need grows with them. */
export const many = (name: string, rows: number): Uint8Array => encodeCanonicalCbor(['many', key(name), BigInt(rows)])
export const pay = (from: string, to: string, amount: number): Uint8Array => of('pay', key(from), key(to), BigInt(amount))
export const set = (name: Uint8Array, value: Uint8Array): Uint8Array => of('set', name, value)
export const del = (name: Uint8Array): Uint8Array => of('del', name)
export const get = (name: Uint8Array): Uint8Array => of('get', name)
/** Add to the table `notes`, or take everything out of it at once. */
export const put = (name: string, value: string): Uint8Array => of('put', key(name), key(value))
export const empty = of('empty')
/** How long the row is; or of the table `notes` so many names, or all of it. It may take `says` units of fuel. */
export const look = (says: number, what: 'size' | 'list' | 'whole', row: Uint8Array, n = 0): Uint8Array => of('look', row, what, BigInt(n), BigInt(says))
/** Read the row that this row names. */
export const chase = (name: Uint8Array): Uint8Array => of('chase', name)
/** `by`: the id of a key. `row`: one it names, for a log that takes only facts with a topic. */
export const signed = (by: Uint8Array, message: Uint8Array, signature: Uint8Array, row?: string): Uint8Array => of('signed', by, message, signature, ...(row === undefined ? [] : [key(row)]))
/** The same, and `bound` keeps quiet about `by`. */
export const unnamed = (by: Uint8Array, message: Uint8Array, signature: Uint8Array, row?: string): Uint8Array => of('unnamed', by, message, signature, ...(row === undefined ? [] : [key(row)]))
/** Ask `program`, whose bytes are in the fact. */
export const asking = (program: Uint8Array, message: Uint8Array, instructions: number): Uint8Array => of('ask', hexToBytes(computeCasHash(program)), message, BigInt(instructions), program)
/** `signers`: whose signatures the step holds, as `bound` says it then. */
export const judged = (module: Uint8Array, message: Uint8Array, row?: string, ...signers: readonly Uint8Array[]): Uint8Array => of('judge', module, message, ...(row === undefined ? [] : [key(row), ...signers]))
/** Refused as `undeclared` unless the entry declares this content. */
export const declares = (hash: Uint8Array): Uint8Array => of('declared', hash)
/** Leave a row in a topic that the fact only adds to. */
export const offer = (name: string, value: string): Uint8Array => of('offer', key(name), key(value))
/** Accepted up to this time. */
export const until = (ms: number): Uint8Array => of('until', BigInt(ms))
/** Like `pay`, without looking at what the other has. */
export const give = (from: string, to: string, amount: number): Uint8Array => of('give', key(from), key(to), BigInt(amount))
/** An entry of its own, and its seal. */
export const own = (by: Uint8Array, datedMs: number, after: Uint8Array = NONE): Uint8Array => of('own', by, BigInt(datedMs), after)
export const seal = (signer: Uint8Array, signature: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(of(signer, signature))
/** Work of about a thousand instructions a unit, for which it may take `says` units of fuel. `row`: one that it reads before it is done, and writes. */
export const spin = (says: number, units: number, row?: string): Uint8Array => of('spin', BigInt(says), BigInt(units), ...(row === undefined ? [] : [0n, key(row)]))
/** Tries to tell how often its program was called before, in memory that it had, and in so many pages more. It reads `row` after that. */
export const keep = (pages: number, row?: string): Uint8Array => of('keep', BigInt(pages), 0n, 0n, ...(row === undefined ? [] : [key(row)]))
/** Adds to an amount that stays at `most` or below. `anyway`: without looking whether there is room. */
export const cap = (name: string, most: number | bigint, amount: number | bigint, anyway = false): Uint8Array => of('cap', key(name), anyway ? (1n << 256n) - 1n : BigInt(most) - BigInt(amount), BigInt(amount))
/** So many steps through 64 MiB in an order that no cache foresees. */
export const walk = (says: number, steps: number): Uint8Array => of('walk', BigInt(says), BigInt(steps))
/** `late`: after it has read and written `row`. */
export const bad = (when: 'bound' | 'run' | 'late', what: string, n = 0, row?: string): Uint8Array =>
  of('bad', when, what, BigInt(n), ...(row === undefined ? [] : [key(row)]))

const filled = (byte: number): Uint8Array => new Uint8Array(32).fill(byte)
/** 32 bytes that a number stands for. */
export function id(kind: number, n: number): Uint8Array {
  const out = filled(kind)
  new DataView(out.buffer).setUint32(0, n)
  return out
}
/** The time of the batch, and so of every fact in it. */
export const NOW = 1_700_000_000_000
export const fact = (n: number, payload: Uint8Array, atMs = NOW, seal = NONE): BatchFact => ({ id: id(1, n), author: filled(3), atMs, payload, seal })
/** The same facts, whose authors declare these modules. */
export const declaring = (all: readonly BatchFact[], ...content: readonly string[]): BatchFact[] => all.map(f => ({ ...f, content }))
export const facts = (payloads: readonly Uint8Array[], first = 0): BatchFact[] => payloads.map((p, i) => fact(first + i, p))

export const config = (fields: Readonly<Record<string, CborValue>> = {}): Uint8Array => encodeCanonicalCbor(new Map(Object.entries(fields)))
export const PUBLIC: BatchContext = { config: config(), place: { log: filled(4), domain: 'main', creator: filled(5) } }
/** Rows go to so many topics (`t0`, `t1`, …) by the hash of their keys. */
export const over = (split: number): BatchContext => ({ ...PUBLIC, config: config({ split: BigInt(split) }) })

/** A context, and for a private log the numbers of the keys that this device has. Every topic has keys of its own. */
export interface Setting extends BatchContext { readonly has?: readonly number[] }
export const privately = (context: BatchContext, has: readonly number[], stateKey = has.at(-1)!): Setting => ({ ...context, has, stateKey })
const keysOf = (setting: Setting, name: string): { readonly keys?: readonly BatchKey[] } => setting.has === undefined ? {} : {
  keys: setting.has.map(number => ({ number, secret: sha256Sync(key(`secret ${number} ${name}`)), inside: sha256Sync(key(`inside ${number} ${name}`)) })),
}

export const amount = (n: number): Uint8Array => {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, BigInt(n), true)
  return out
}
export const genesis = (rows: readonly (readonly [Uint8Array, Uint8Array])[]): Uint8Array => encodeCanonicalCbor(rows.map(r => [...r]))
export const people = (count: number, each = 1_000): Uint8Array => genesis(Array.from({ length: count }, (_, i) => [key(`p${i}`), amount(each)]))

/** Rows that are no amounts. */
export const rows = (count: number): Uint8Array => genesis(Array.from({ length: count }, (_, i) => [key(`n${i}`), key('row')]))
/** The program `wasm` with other tables of amounts: its own, and one of the program before it from which it moves all. */
export function withTables(wasm: Uint8Array, own: string, moves = ''): Uint8Array {
  const name = (of: string): Uint8Array => key(of.padEnd(8)), was = concatBytes(name('money'), name('')), out = wasm.slice()
  const all = [...out.keys()].filter(i => was.every((byte, n) => out[i + n] === byte)), at = all[0]
  if (at === undefined || all.length > 1) throw new Error(`the tables stand in ${all.length} places`)
  out.set(concatBytes(name(own), name(moves)), at)
  return out
}

/** What a node is called where it was made. */
export const partName = (topic: string, { hash, level, near }: StatePart): string => `${topic} ${hash} ${level} ${near}`

/** Content by hash. What it is given has to be whole: every link leads to something that is here. */
export class Store implements BatchHost {
  readonly nodes = new Map<string, CasNode>()
  /** Held somewhere, and not here. */
  readonly away = new Set<string>()
  readonly programs = new Map<string, BatchProgram>()
  /** Whole keys, by the hex of their ids. */
  readonly keys = new Map<string, Uint8Array>()
  /** What each part was called when it was made. */
  readonly names = new Set<string>()
  reads = 0
  node(part: StatePart, topic: string): CasNode | null {
    this.reads++
    if (this.away.has(part.hash)) return null
    if (!this.names.has(partName(topic, part))) throw new Error(`nobody made ${partName(topic, part)}`)
    return this.nodes.get(part.hash) ?? null
  }
  key(by: Uint8Array): Uint8Array | null { return this.keys.get(bytesToHex(by)) ?? null }
  /** From now on it has this key. Its id. */
  meets(publicKey: Uint8Array): Uint8Array {
    const id = principalIdSync(publicKey)
    this.keys.set(bytesToHex(id), publicKey)
    return id
  }
  program(module: string): BatchProgram {
    const program = this.programs.get(module)
    if (program === undefined) throw new MissingContentNodesError(module)
    return program
  }
  /** `tops`: what they are for. */
  keep(nodes: readonly BatchNode[], tops: Iterable<string>): void {
    for (const node of nodes) {
      for (const link of node.links) if (!this.nodes.has(link)) throw new Error(`a new node links ${link}, which nobody has`)
      this.nodes.set(node.prepared.hash, { bytes: node.bytes, links: node.links })
      this.names.add(partName(node.topic, { hash: node.prepared.hash, level: node.level, near: node.near }))
    }
    for (const top of tops) if (!this.nodes.has(top)) throw new Error('a top is missing')
  }
  /** Every hash under `top`. */
  under(...tops: string[]): string[] {
    const seen = new Set(tops)
    for (const hash of seen) for (const link of this.nodes.get(hash)!.links) seen.add(link)
    return [...seen]
  }
  copy(): Store {
    const out = new Store()
    for (const [hash, node] of this.nodes) out.nodes.set(hash, node)
    for (const name of this.names) out.names.add(name)
    for (const [id, key] of this.keys) out.keys.set(id, key)
    for (const [module, program] of this.programs) out.programs.set(module, program)
    return out
  }
}

export function taken<T extends object>(result: T | BatchRefused): T {
  if ('refused' in result) throw new Error(`refused: ${result.refused}`)
  return result
}

/** What a run adds to an amount, as `merge` takes it. */
export const added = (name: string, n: number | bigint): Uint8Array => concatBytes(Uint8Array.of(2, 0, 0, 0, 7, 0, 0, 0, 5, 1), key('money'), Uint8Array.of(name.length + 2, 0, 0, 0, 4, 2), key(name), encodeCanonicalCbor(BigInt(n)))

/** The states of all topics that have anything in them. */
export type World = ReadonlyMap<string, BatchState>
export const topsOf = (world: World): string[] => [...world.values()].map(s => s.top.hash)
/** All that has to be the same on two devices, whatever they did to get there. */
export const rootsOf = (world: World): string => [...world].map(([name, s]) => `${name} ${bytesToHex(s.root)}`).sort().join()
export const topicOf = (setting: Setting, world: World, name: string): BatchTopic => ({ name, state: world.get(name) ?? null, ...keysOf(setting, name) })

export function begin(program: BatchProgram, rows: Uint8Array, setting: Setting = PUBLIC): { store: Store; world: World } {
  const store = new Store()
  const { topics, nodes } = taken(program.start(setting, rows, store, setting.has === undefined ? undefined : name => keysOf(setting, name).keys!))
  const world = new Map(topics.map(t => [t.name, t.state]))
  store.keep(nodes, topsOf(world))
  return { store, world }
}

export interface Ran extends BatchResult {
  readonly world: World
  /** The topics of the call, by number. */
  readonly names: readonly string[]
  readonly bounds: readonly (BatchBound | null)[]
}
export type Options = Setting & Partial<Pick<BatchRun, 'sinceMs' | 'each' | 'trace' | 'traceAt' | 'neighbours'>> & {
  /** Do not give the topics that are only added to. */
  readonly unseen?: boolean
}
/** Run facts with the topics that they say they use. Nothing of it is kept in the store. */
/** What whoever folds does for a batch: `bound`, and `run` with the topics it names. */
export function calls(program: BatchProgram, world: World, facts: readonly BatchFact[], store: BatchHost, options: Options = PUBLIC): Pick<Ran, 'names' | 'bounds'> & { readonly result: BatchResult } {
  const { sinceMs = 0, each, trace, traceAt, neighbours, unseen, ...setting } = options
  const bounds = program.bound(setting, facts)
  const names = new Map<string, boolean>()
  for (const { name, how } of bounds.flatMap(b => b?.uses ?? [])) names.set(name, (names.get(name) ?? true) && how === 'add')
  const topics = [...names].map(([name, added]) => added && unseen === true ? { name, state: 'unseen' as const } : topicOf(setting, world, name))
  const call: BatchRun = {
    topics, sinceMs, facts, bounds, ...(each === undefined ? {} : { each }), ...(trace === undefined ? {} : { trace }), ...(traceAt === undefined ? {} : { traceAt }), ...(neighbours === undefined ? {} : { neighbours }),
  }
  return { names: topics.map(t => t.name), bounds, result: program.run(setting, call, store) }
}
export function run(program: BatchProgram, world: World, facts: readonly BatchFact[], store: BatchHost, options: Options = PUBLIC): Ran {
  const { names, bounds, result } = calls(program, world, facts, store, options)
  return { ...onto(world, names, result), bounds }
}
/** The world after what a run gives. */
export function onto(world: World, names: readonly string[], result: BatchResult): BatchResult & { readonly world: World; readonly names: readonly string[] } {
  const after = new Map(world)
  result.states.forEach((state, i) => {
    if (state === null) after.delete(names[i]!)
    else if (state !== 'unseen') after.set(names[i]!, state)
  })
  return { ...result, world: after, names }
}
/** Run, and keep the nodes. */
export function settle(program: BatchProgram, world: World, facts: readonly BatchFact[], store: Store, options: Options = PUBLIC): Ran {
  const result = run(program, world, facts, store, options)
  store.keep(result.nodes, topsOf(result.world))
  return result
}
/** The row with this key, from whichever topic has it. */
export function read(program: BatchProgram, world: World, name: string, store: BatchHost, setting: Setting = PUBLIC): Uint8Array {
  // Whether a row is there, and in which topic, only the program knows: it says which one it lacks
  const ask = (topics: readonly BatchTopic[]): Uint8Array => program.query(setting, topics, 'fixture/read/1', key(name), store)
  const [use] = program.bound(setting, [{ payload: get(key(name)), seal: NONE }])[0]!.uses
  return ask([topicOf(setting, world, use!.name)])
}

/** What is recorded of a run: nothing else has to be the same on two devices. */
export const recorded = (result: Pick<Ran, 'world' | 'outcomes'>): { roots: string; outcomes: string[] } => ({
  roots: rootsOf(result.world),
  outcomes: result.outcomes.map(o => `${o.code}@${o.stage} ${o.fuel} ${bytesToHex(o.answer)}`),
})

/** Run the facts in these cuts, one call for each. */
export function inCuts(
  program: BatchProgram, store: Store, world: World, all: readonly BatchFact[], cuts: readonly number[], options: Options & { readonly fresh?: boolean } = PUBLIC,
): Pick<Ran, 'world' | 'outcomes'> {
  const { fresh, ...rest } = options
  const outcomes: BatchResult['outcomes'][number][] = []
  let at = 0
  for (const size of [...cuts, all.length]) {
    if (fresh === true) program.forget()
    const next = settle(program, world, all.slice(at, at + size), store, { ...rest, sinceMs: all[at - 1]?.atMs ?? 0 })
    world = next.world
    outcomes.push(...next.outcomes)
    at += size
  }
  return { world, outcomes }
}

/** A small generator, so that a test that fails fails again. */
export function random(seed: number): (below: number) => number {
  let x = seed >>> 0
  return below => {
    x = (Math.imul(x, 1_664_525) + 1_013_904_223) >>> 0
    return Math.floor(x / 2 ** 32 * below)
  }
}

export const load = (bytes: Uint8Array, limits: Partial<BatchLimits> = {}, module = MODULE): Promise<BatchProgram> => loadBatchProgram(module, bytes, { ...LIMITS, ...limits })

// ---- programs below a program (rust/batch-fixture/src/below.rs) ----

/** `wasm` with other bytes in the one place where `was` stands. */
export function patched(wasm: Uint8Array, was: string, then: string): Uint8Array {
  const out = wasm.slice(), at = find(out, was)
  if (at < 0 || find(out, was, at + 1) >= 0) throw new Error(`${was} doesn't stand in one place`)
  out.set(key(then), at)
  return out
}
function find(bytes: Uint8Array, name: string, from = 0): number {
  const want = key(name)
  for (let at = from; at + want.length <= bytes.length; at++) if (want.every((b, i) => bytes[at + i] === b)) return at
  return -1
}
/** The program that has others below it. */
export const aboveOf = (wasm: Uint8Array): Uint8Array => patched(wasm, 'alone   ', 'above   ')
/** Plain values as CBOR. What is undefined is left out. */
export const cbor = (value: unknown): CborValue => value instanceof Uint8Array || value === null || typeof value !== 'object' ? (typeof value === 'number' ? BigInt(value) : value as CborValue)
  : Array.isArray(value) ? value.map(cbor) : new Map(Object.entries(value).filter(([, v]) => v !== undefined).map(([name, v]) => [name, cbor(v)]))
export interface Says { no?: string; trap?: string; looks?: [string, Uint8Array][]; changes?: Record<string, unknown>[]; quiet?: true }
/** A fact for the program that has others below it. `own`: what it calls its own topic. */
export const all = (own: string, says: Says, ...asks: CborValue[]): Uint8Array => encodeCanonicalCbor(['all', own, cbor(says), asks])
