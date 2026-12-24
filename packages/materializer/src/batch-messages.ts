/**
 * The messages between the host and a batch program: canonical CBOR, maps with texts as keys. `kind` names the message. Bytes are byte
 * strings, never hex. A field that does not apply is left out, and a field that nobody knows is refused, so that no message has a part
 * that one side reads and the other does not.
 *
 *     host     about bound start run merge judge query changes adopt | more next
 *     module   about bounds topics done refused verdict answer rows  | needs ready judged   | fault
 *
 * `more` and `next` go on with a call, the others begin one and drop the one that was open. In a `run`, `more` only takes in what was
 * asked for, and `next` judges exactly one fact, so that the meter can be read for the judging alone.
 *
 * A message has the topics it is about in a list, and everything after it names one by its number in that list. `start` is sent twice:
 * without topics it asks which there will be, and with them it brings their keys.
 *
 * Every node belongs to a topic. The module never takes one that it read for a topic into another, though the digest be the same: the
 * content behind a digest can be a bad copy, and what is wrong in one topic must stay there.
 */
import { bytesToHex, CanonicalError, compareBytes, decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, utf8, type CborMapKey, type CborValue, type DecodeLimits, type Step } from '@chronolog/canonical'
import type { Given } from '@chronolog/kernel'
import {
  MAX_ADOPT_STEPS, MAX_BATCH_NAME_BYTES, MAX_BATCH_SIGNERS, MAX_BATCH_USES, type BatchAbout, type BatchAdd, type BatchAdopted, type BatchAdoptStep, type BatchBefore, type BatchBound, type BatchBytes, type BatchChanges, type BatchContext, type BatchEntry, type BatchFact, type BatchFaultReason,
  type BatchKey, type BatchOutcome, type BatchPlaceToGoOn, type BatchRun, type BatchSignature, type BatchStep, type BatchTopic, type BatchTrace, type BatchTraceKind, type BatchUnseenTopic, type BatchUse, type BatchVerdict,
} from './batch-types.js'
import { MAX_STATE_LEVEL, MAX_STATE_NEAR, MAX_STATE_NODE_BYTES, MAX_STATE_NODE_CONTENT, MAX_STATE_NODE_LINKS, type StateNode } from './state-node.js'

/** The longest message a module may answer with. */
export const MAX_BATCH_MESSAGE_BYTES = 64 * 1024 * 1024
/** The longest answer to the author of one fact, which is recorded with its outcome. */
export const MAX_BATCH_ANSWER_BYTES = 64 * 1024
/** Nodes a module may ask for at once. */
export const MAX_BATCH_NEEDS = 1024

/** The longest place at which a conversion goes on. */
export const MAX_ADOPT_PLACE_BYTES = 1024

const MAX_WORD_BYTES = 256
const LIMITS: DecodeLimits = {
  maxBytes: MAX_BATCH_MESSAGE_BYTES, maxDepth: 8, maxArrayItems: 1_000_000, maxMapItems: 1_000,
  maxTextBytes: 64 * 1024, maxBlobBytes: MAX_BATCH_MESSAGE_BYTES,
}

/** The module answered with something that is no message of its. */
export class BatchMessageError extends Error {
  constructor(detail: string, options?: ErrorOptions) {
    super(detail, options)
    this.name = 'BatchMessageError'
  }
}

// ---- what the host sends ----

type Fields = Readonly<Record<string, CborValue | undefined>>
function message(kind: string, fields: Fields = {}): Uint8Array {
  return encodeCanonicalCbor(record({ kind, ...fields }))
}
function record(fields: Fields): CborValue {
  const map = new Map<CborMapKey, CborValue>()
  for (const [name, value] of Object.entries(fields)) if (value !== undefined) map.set(name, value)
  return map
}
/** A list that is left out when nothing is in it. */
const some = (list: readonly CborValue[]): readonly CborValue[] | undefined => list.length === 0 ? undefined : list

/** `module`: the content hash of the module that is told, which it cannot compute itself. */
const placed = (module: string, context: Pick<BatchContext, 'config' | 'place'>): Fields => ({
  config: context.config,
  place: record({ log: context.place.log, domain: context.place.domain, creator: context.place.creator, module: hexToBytes(module) }),
})
/** For a call that writes: also under which key. */
const writing = (module: string, context: BatchContext): Fields =>
  ({ ...placed(module, context), stateKey: context.stateKey === undefined ? undefined : BigInt(context.stateKey) })
const keysOf = (keys: readonly BatchKey[] | undefined): CborValue | undefined =>
  keys?.map(k => record({ number: BigInt(k.number), secret: k.secret, inside: k.inside }))
const topicOf = (topic: BatchTopic | BatchUnseenTopic): CborValue => topic.state === 'unseen' ? record({ name: topic.name, unseen: true })
  : record({ name: topic.name, root: topic.state?.root, keys: keysOf(topic.keys) })
const bytesOf = ({ payload, seal }: BatchBytes): Fields => ({ payload, seal })
const cborOfShownValue = (v: unknown): CborValue => {
  if (v === null || typeof v === 'boolean' || typeof v === 'string' || typeof v === 'bigint' || v instanceof Uint8Array) return v
  if (typeof v === 'number') return BigInt(Math.trunc(v))
  if (Array.isArray(v)) return v.map(cborOfShownValue)
  if (typeof v === 'object') {
    const map = new Map<CborMapKey, CborValue>()
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) if (val !== undefined) map.set(k, cborOfShownValue(val))
    return map
  }
  return null
}
const stepOfPath = (step: Step): CborValue => typeof step === 'number' ? BigInt(step) : step
const shownOf = (shown: readonly Given[] | undefined): CborValue | undefined => shown === undefined || shown.length === 0 ? undefined : shown.map(s => record({
  of: typeof s.of === 'string' ? s.of : s.of === null ? null : [s.of[0], s.of[1]],
  root: s.root,
  by: s.by === null ? undefined : record({
    throughMs: BigInt(s.by.throughMs),
    authorityMs: BigInt(s.by.authorityMs),
    step: record({ number: BigInt(s.by.step.number), hash: hexToBytes(s.by.step.hash) }),
    weight: BigInt(s.by.weight),
  }),
  rows: s.rows.map(r => record({
    path: r.path.map(stepOfPath),
    found: r.found,
    value: cborOfShownValue(r.value),
    taken: r.taken === null ? null : r.taken.map(stepOfPath),
  })),
}))
const factOf = (fact: BatchFact): CborValue =>
  record({ id: fact.id, author: fact.author, atMs: BigInt(fact.atMs), ...bytesOf(fact), shown: shownOf(fact.shown) })

const beforeOf = (before: BatchBefore): Fields => ({ from: hexToBytes(before.module), was: before.config })
const soOf = (root: Uint8Array | undefined, next: BatchPlaceToGoOn): CborValue => record({ root, at: next.at, left: BigInt(next.left) })

export const ABOUT = message('about')
export const NEXT = message('next')
export const boundMessage = (module: string, context: Pick<BatchContext, 'config' | 'place'>, facts: readonly BatchBytes[]): Uint8Array =>
  message('bound', { ...placed(module, context), facts: facts.map(f => record(bytesOf(f))) })
export const startMessage = (module: string, context: BatchContext, genesis: Uint8Array, topics?: readonly { readonly name: string; readonly keys?: readonly BatchKey[] }[]): Uint8Array =>
  message('start', { ...writing(module, context), genesis, topics: topics?.map(t => record({ name: t.name, keys: keysOf(t.keys) })) })
export const runMessage = (
  module: string, context: BatchContext, topics: BatchRun['topics'], sinceMs: number, facts: readonly BatchFact[], options: Pick<BatchRun, 'each' | 'trace' | 'neighbours'>,
): Uint8Array => message('run', {
  ...writing(module, context), topics: topics.map(topicOf), sinceMs: BigInt(sinceMs), facts: facts.map(factOf),
  each: options.each === true, trace: options.trace, neighbours: options.neighbours === true || undefined,
})
export const mergeMessage = (module: string, context: BatchContext, topic: BatchTopic, adds: readonly Uint8Array[]): Uint8Array =>
  message('merge', { ...writing(module, context), topic: topicOf(topic), adds })
export const judgeMessage = (module: string, context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep): Uint8Array => message('judge', {
  ...placed(module, context), topics: step.topics.map(t => record({ name: t.name, root: t.root })),
  ...('fact' in step ? { fact: factOf(step.fact) } : { adopt: record({ ...beforeOf(step.before), so: step.so && soOf(step.so.root, step.so) }) }),
  evidence: step.evidence, editKeys: step.editKeys, committed: step.committed,
})
export const queryMessage = (module: string, context: BatchContext, topics: readonly BatchTopic[], name: string, ask: Uint8Array): Uint8Array =>
  message('query', { ...placed(module, context), topics: topics.map(topicOf), interface: name, ask })
export const changesMessage = (module: string, context: BatchContext, from: Uint8Array | null, topic: BatchTopic, name: string): Uint8Array =>
  message('changes', { ...placed(module, context), from: from ?? undefined, topic: topicOf(topic), interface: name })
export const adoptMessage = (module: string, context: BatchContext, before: BatchBefore, topic: BatchTopic, so?: BatchAdopted, trace?: BatchTraceKind): Uint8Array => message('adopt', {
  ...writing(module, context), ...beforeOf(before), topic: topicOf(topic), so: so?.next && soOf(so.state?.root, so.next), trace,
})

/** The answers to a `needs`, each list in its order. */
export interface BatchMore {
  readonly nodes: readonly Pick<StateNode, 'bytes' | 'content'>[]
  readonly signatures: readonly boolean[]
  /** What each module said, or null if it said nothing. */
  readonly asks: readonly (Uint8Array | null)[]
}
export const moreMessage = (more: BatchMore): Uint8Array =>
  message('more', {
    nodes: some(more.nodes.map(({ bytes, content }) => record({ bytes, content: some(content.map(hexToBytes)) }))),
    signatures: some(more.signatures), asks: some(more.asks),
  })
/** A verdict as a module writes it: what one module is told of another's. */
export const verdictMessage = (verdict: BatchVerdict): Uint8Array => message('verdict', verdict.says !== 'outcome' ? { says: verdict.says }
  : { says: verdict.says, code: verdict.code, stage: verdict.stage, fuel: BigInt(verdict.fuel), answer: verdict.answer,
    topics: verdict.roots.map(root => record({ root: root ?? undefined })), next: verdict.next && record({ at: verdict.next.at, left: BigInt(verdict.next.left) }) })

// ---- what the module answers ----

/** Link number `at` of the node `from` (digests in hex). */
export interface NodeLink { readonly from: string; readonly at: number }
/** So many links of a node that stand side by side, from number `at` on. */
export interface LinkRun extends NodeLink { readonly count: number }
export interface NodeNeed {
  readonly topic: number
  readonly digest: string
  /** Null: the top of the topic. */
  readonly link: NodeLink | null
  /** What the host gave for it last time was not this node. */
  readonly wrong: boolean
}
export interface NewNode {
  readonly topic: number
  readonly digest: string
  readonly bytes: Uint8Array
  /** In the order of the node: an earlier node of the same list, or nodes that stay as they were, all of the same topic. */
  readonly links: readonly (number | LinkRun)[]
  /** The contents its rows name, by hash, sorted, each once. Whoever keeps the node keeps them. */
  readonly content: readonly string[]
  /** Where it lies in the topic's tree (`StatePart`). */
  readonly level: number
  readonly near: number
}
/** A question to another module, which answers from the message alone (docs/BATCH_PROGRAMS.md, "Asking another module"). */
export interface ModuleAsk {
  /** The one that asks, by its number in the call. */
  readonly fact: number
  /** Its content hash. */
  readonly module: string
  readonly message: Uint8Array
  /**
   * How many it may take. Then the module is a program that this one keeps in its state or was handed by the fact, and its bytes are in `modules`. Without: it is a
   * batch program that the fact declares, and `message` is a `judge`.
   */
  readonly instructions?: number
}
export interface BatchNeeds {
  readonly kind: 'needs'
  readonly nodes: readonly NodeNeed[]
  readonly signatures: readonly BatchSignature[]
  readonly asks: readonly ModuleAsk[]
  /** The programs of those `asks` that have `instructions`. The host keeps them until the call ends, so each is given once. */
  readonly modules: readonly Uint8Array[]
}
/** The root of topic number `topic`, or null if nothing is in it any more. */
export interface NewRoot { readonly topic: number; readonly root: Uint8Array | null }
export interface BatchDone {
  readonly kind: 'done'
  /** For each topic whose state was given, in order. */
  readonly topics: readonly NewRoot[]
  readonly nodes: readonly NewNode[]
  /** For each fact, in a `run`; null elsewhere. */
  readonly adds: readonly (readonly BatchAdd[])[] | null
  readonly each: readonly (readonly NewRoot[])[] | null
  readonly trace: readonly BatchTrace[] | null
  /** In an `adopt` that is not at its end. */
  readonly next: BatchPlaceToGoOn | null
}
export type BatchAnswer =
  | BatchNeeds
  | { readonly kind: 'about'; readonly about: BatchAbout }
  | { readonly kind: 'bounds'; readonly facts: readonly BatchBound[] }
  | { readonly kind: 'topics'; readonly names: readonly string[] }
  | { readonly kind: 'ready' }
  | { readonly kind: 'judged'; readonly outcome: BatchOutcome }
  | BatchDone
  | { readonly kind: 'verdict'; readonly verdict: BatchVerdict }
  | { readonly kind: 'answer'; readonly bytes: Uint8Array }
  | { readonly kind: 'rows'; readonly part: BatchChanges; readonly last: boolean }
  | { readonly kind: 'refused'; readonly code: string }
  | { readonly kind: 'fault'; readonly reason: BatchFaultReason; readonly what?: string }

const FAULTS: ReadonlySet<string> = new Set<BatchFaultReason>(['message', 'config', 'state', 'interface', 'neighbours', 'memory', 'key', 'time', 'topics'])

/** One map of a message. Every field is taken once, and `end` refuses what is left. */
class Reader {
  readonly #map: ReadonlyMap<CborMapKey, CborValue>
  #taken = 0
  constructor(value: CborValue, readonly what: string) {
    if (!(value instanceof Map)) throw new BatchMessageError(`${what} is no map`)
    this.#map = value as ReadonlyMap<CborMapKey, CborValue>
  }
  #take(name: string): CborValue | undefined {
    const value = this.#map.get(name)
    if (value !== undefined) this.#taken++
    return value
  }
  #wrong(name: string): never { throw new BatchMessageError(`${this.what}.${name}`) }
  has(name: string): boolean { return this.#map.has(name) }
  text(name: string, max = MAX_WORD_BYTES): string {
    const value = this.#take(name)
    return typeof value === 'string' && value.length > 0 && value.length <= max ? value : this.#wrong(name)
  }
  bytes(name: string, max = MAX_BATCH_MESSAGE_BYTES): Uint8Array {
    const value = this.#take(name)
    return value instanceof Uint8Array && value.length <= max ? value : this.#wrong(name)
  }
  hash(name: string): Uint8Array {
    const value = this.bytes(name, 32)
    return value.length === 32 ? value : this.#wrong(name)
  }
  hex(name: string): string { return bytesToHex(this.hash(name)) }
  whole(name: string, max = Number.MAX_SAFE_INTEGER): number {
    const value = this.#take(name)
    return typeof value === 'bigint' && value >= 0n && value <= max ? Number(value) : this.#wrong(name)
  }
  yes(name: string): boolean {
    const value = this.#take(name)
    return typeof value === 'boolean' ? value : this.#wrong(name)
  }
  /** A field that has one value where it is there. */
  only<T extends CborValue>(name: string, value: T): T { return this.#take(name) === value ? value : this.#wrong(name) }
  map<T>(name: string, item: (reader: Reader) => T): T {
    const reader = new Reader(this.#take(name) ?? this.#wrong(name), `${this.what}.${name}`)
    const out = item(reader)
    reader.end()
    return out
  }
  /** `optional`: a list with nothing in it is left out, and never written as an empty one. */
  list<T>(name: string, item: (value: CborValue, what: string) => T, options: { readonly max?: number; readonly optional?: boolean } = {}): T[] {
    const value = this.#take(name)
    if (value === undefined && options.optional === true) return []
    if (!Array.isArray(value) || value.length > (options.max ?? Infinity) || (options.optional === true && value.length === 0)) return this.#wrong(name)
    return (value as readonly CborValue[]).map((v, i) => item(v, `${this.what}.${name}[${i}]`))
  }
  maps<T>(name: string, item: (reader: Reader) => T, options?: { readonly max?: number; readonly optional?: boolean }): T[] {
    return this.list(name, (value, what) => {
      const reader = new Reader(value, what)
      const out = item(reader)
      reader.end()
      return out
    }, options)
  }
  /** The names of a map whose keys are free, each with a list of byte strings. */
  filed(name: string): ReadonlyMap<string, readonly Uint8Array[]> {
    const value = this.#take(name)
    if (!(value instanceof Map)) return this.#wrong(name)
    const out = new Map<string, readonly Uint8Array[]>()
    for (const [key, list] of value) {
      if (typeof key !== 'string' || !Array.isArray(list) || !list.every(v => v instanceof Uint8Array)) return this.#wrong(name)
      out.set(key, list)
    }
    return out
  }
  end(): void {
    if (this.#taken !== this.#map.size) throw new BatchMessageError(`${this.what} has a field that nobody knows`)
  }
}

function open(bytes: Uint8Array): Reader {
  let value: CborValue
  try {
    // Strict: shortest heads, keys in order and once, nothing after the end
    value = decodeCanonicalCbor(bytes, LIMITS)
  } catch (error) {
    // Anything else (no stack left) is this device's and says nothing about the message
    if (!(error instanceof CanonicalError)) throw error
    throw new BatchMessageError('no canonical CBOR', { cause: error })
  }
  return new Reader(value, 'message')
}

const linkOf = (r: Reader): NodeLink => ({ from: r.hex('from'), at: r.whole('at', MAX_STATE_NODE_LINKS - 1) })
/** At most as many links as a node can have, and one way to write one: a run of one leaves `count` out. */
function linksOf(r: Reader): NewNode['links'] {
  let count = 0
  const links = r.maps('links', l => {
    if (l.has('new')) { count++; return l.whole('new') }
    const run = { ...linkOf(l), count: l.has('count') ? l.whole('count', MAX_STATE_NODE_LINKS) : 1 }
    count += run.count
    if ((l.has('count') && run.count < 2) || run.at + run.count > MAX_STATE_NODE_LINKS) throw new BatchMessageError(`${l.what}.count`)
    return run
  }, { max: MAX_STATE_NODE_LINKS })
  if (count > MAX_STATE_NODE_LINKS) throw new BatchMessageError(`${r.what}.links`)
  return links
}
function contentOf(r: Reader): string[] {
  const hashes = r.list('content', (value, what) => {
    if (!(value instanceof Uint8Array) || value.length !== 32) throw new BatchMessageError(what)
    return bytesToHex(value)
  }, { max: MAX_STATE_NODE_CONTENT, optional: true })
  if (hashes.some((hash, i) => i > 0 && hash <= hashes[i - 1]!)) throw new BatchMessageError(`${r.what}.content`)
  return hashes
}
const outcomeOf = (r: Reader): BatchOutcome => ({
  code: r.text('code'), stage: r.text('stage'), fuel: r.whole('fuel'), answer: r.bytes('answer', MAX_BATCH_ANSWER_BYTES),
})
function nameOf(value: CborValue, what: string): string {
  // A code unit never takes less than one byte, and the check for text that is none came with the decoder
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_BATCH_NAME_BYTES || utf8(value).length > MAX_BATCH_NAME_BYTES) throw new BatchMessageError(what)
  return value
}
const HOWS: ReadonlyMap<unknown, Omit<BatchUse, 'name'>> = new Map<string, Omit<BatchUse, 'name'>>([
  ['read', { how: 'read' }], ['fixed', { how: 'read', fixed: true }], ['write', { how: 'write' }], ['spend', { how: 'write', spends: true }], ['add', { how: 'add' }],
])
/** `[name, how]`, and where it isn't in the first turn `[name, how, turn]`. */
function useOf(value: CborValue, what: string): BatchUse {
  const [name, word, turn, ...more] = Array.isArray(value) ? value as readonly CborValue[] : [], how = HOWS.get(word)
  if (name === undefined || how === undefined || more.length > 0) throw new BatchMessageError(what)
  if (turn !== undefined && (typeof turn !== 'bigint' || turn < 1n || turn > BigInt(MAX_BATCH_USES))) throw new BatchMessageError(what)
  return { name: nameOf(name, what), ...how, ...turn === undefined ? {} : { turn: Number(turn) } }
}
const signatureOf = (r: Reader): BatchSignature => ({ by: r.hash('by'), message: r.bytes('message'), signature: r.bytes('signature') })
const entryOf = (r: Reader): BatchEntry => ({
  id: r.hash('id'), request: r.hash('request'), by: r.hash('by'), datedMs: r.whole('datedMs'),
  ...(r.has('fromMs') ? { fromMs: r.whole('fromMs') } : {}),
  ...(r.has('untilMs') ? { untilMs: r.whole('untilMs') } : {}),
  ...(r.has('seen') ? { seen: r.map('seen', s => ({ recovery: s.whole('recovery', 0xffff_ffff), height: s.whole('height'), digest: s.hash('digest') })) } : {}),
  chain: r.map('chain', c => ({ card: c.hash('card'), ...(c.has('after') ? { after: c.hash('after') } : {}) })),
  signatures: r.maps('signatures', signatureOf, { max: 1, optional: true }),
})
function boundOf(r: Reader): BatchBound {
  const uses = r.list('uses', useOf, { max: MAX_BATCH_USES })
  // Sorted by bytes, which is not the order of a text's code units
  for (let i = 1, last = uses.length > 0 ? utf8(uses[0]!.name) : null; i < uses.length; i++) {
    const next = utf8(uses[i]!.name)
    if (compareBytes(last!, next) >= 0) throw new BatchMessageError(`${r.what}.uses are not in order`)
    last = next
  }
  // More than any limit, whatever it is
  const most = (name: string): number => Math.min(r.whole(name, Infinity), Number.MAX_SAFE_INTEGER)
  const signers = r.list('signers', (value, what) => {
    if (!(value instanceof Uint8Array) || value.length !== 32) throw new BatchMessageError(what)
    return value
  }, { max: MAX_BATCH_SIGNERS })
  if (signers.some((id, i) => i > 0 && compareBytes(signers[i - 1]!, id) >= 0)) throw new BatchMessageError(`${r.what}.signers are not in order`)
  return { fuel: most('fuel'), room: most('room'), uses, signers, ...(r.has('entry') ? { entry: r.map('entry', entryOf) } : {}) }
}
const nextOf = (r: Reader): BatchPlaceToGoOn => ({ at: r.bytes('at', MAX_ADOPT_PLACE_BYTES), left: r.whole('left', MAX_ADOPT_STEPS) })
const rootOf = (r: Reader): NewRoot => ({ topic: r.whole('at'), root: r.has('root') ? r.hash('root') : null })
const within = <T>(value: CborValue, what: string, item: (r: Reader) => T): T[] => {
  if (!Array.isArray(value)) throw new BatchMessageError(what)
  return (value as readonly CborValue[]).map((v, i) => {
    const reader = new Reader(v, `${what}[${i}]`)
    const out = item(reader)
    reader.end()
    return out
  })
}

function verdictOf(r: Reader): BatchVerdict {
  const says = r.text('says')
  if (says === 'none' || says === 'short' || says === 'keys') return { says }
  if (says !== 'outcome') throw new BatchMessageError('message.says')
  const roots = r.maps('topics', t => t.has('root') ? t.hash('root') : null, { max: MAX_BATCH_USES })
  return { says, ...outcomeOf(r), roots, ...(r.has('next') ? { next: r.map('next', nextOf) } : {}) }
}

function word(value: CborValue, what: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_WORD_BYTES) throw new BatchMessageError(what)
  return value
}

function body(r: Reader): BatchAnswer {
  const kind = r.text('kind')
  switch (kind) {
    case 'about': return { kind, about: {
      interfaces: r.list('interfaces', word, { max: 1_000 }),
      adopts: r.maps('adopts', a => {
        const module = a.hex('module')
        const how = a.text('how')
        if (how !== 'same' && how !== 'converts') throw new BatchMessageError(`${a.what}.how`)
        return { module, how } as const
      }, { max: 1_000 }),
      guard: r.whole('guard', 0xffff_ffff),
      approves: r.has('approves') && r.only('approves', true),
    } }
    case 'bounds': return { kind, facts: r.maps('facts', boundOf) }
    case 'topics': return { kind, names: r.list('names', nameOf) }
    case 'needs': {
      const needs: BatchNeeds = {
        kind,
        nodes: r.maps('nodes', n => {
          const digest = n.hex('digest')
          const link = n.has('from') || n.has('at') ? linkOf(n) : null
          if (n.has('wrong') && !n.yes('wrong')) throw new BatchMessageError(`${n.what}.wrong`)
          return { topic: n.whole('topic'), digest, link, wrong: n.has('wrong') }
        }, { max: MAX_BATCH_NEEDS, optional: true }),
        signatures: r.maps('signatures', signatureOf, { optional: true }),
        asks: r.maps('asks', a => ({
          fact: a.whole('fact'), module: a.hex('module'), message: a.bytes('message'), ...(a.has('instructions') ? { instructions: a.whole('instructions') } : {}),
        }), { optional: true }),
        modules: r.list('modules', (value, what) => {
          if (!(value instanceof Uint8Array)) throw new BatchMessageError(what)
          return value
        }, { optional: true }),
      }
      if (needs.nodes.length + needs.signatures.length + needs.asks.length === 0) throw new BatchMessageError('it needs nothing')
      return needs
    }
    case 'ready': return { kind }
    case 'judged': return { kind, outcome: { ...outcomeOf(r), ...(r.has('lasts') ? { lasts: r.only('lasts', true) } : {}) } }
    case 'done': return {
      kind,
      topics: r.maps('topics', rootOf),
      adds: r.has('adds') ? r.list('adds', (list, what) => within(list, what, a => ({ topic: a.whole('at'), add: a.bytes('add') }))) : null,
      each: r.has('each') ? r.list('each', (list, what) => within(list, what, rootOf)) : null,
      nodes: r.maps('nodes', n => ({
        topic: n.whole('topic'),
        digest: n.hex('digest'),
        bytes: n.bytes('bytes', MAX_STATE_NODE_BYTES),
        links: linksOf(n),
        content: contentOf(n),
        level: n.whole('level', MAX_STATE_LEVEL),
        near: n.whole('near', MAX_STATE_NEAR),
      })),
      trace: r.has('trace') ? r.maps('trace', t => ({
        ...(t.has('editKeys') ? { editKeys: t.hash('editKeys') } : {}),
        ...(t.has('witness') ? { witness: t.bytes('witness') } : {}),
        ...(t.has('keys') ? { keys: t.bytes('keys') } : {}),
      })) : null,
      next: r.has('next') ? r.map('next', nextOf) : null,
    }
    case 'verdict': return { kind, verdict: verdictOf(r) }
    case 'answer': return { kind, bytes: r.bytes('bytes') }
    case 'rows': return {
      kind,
      part: {
        emptied: r.list('emptied', word, { max: 1_000, optional: true }),
        rows: r.maps('rows', w => ({
          table: w.text('table'), key: w.bytes('key'), ...(w.has('value') ? { value: w.bytes('value') } : {}), labels: w.filed('labels'),
        })),
      },
      last: r.yes('last'),
    }
    case 'refused': return { kind, code: r.text('code') }
    case 'fault': {
      const reason = r.text('code')
      if (!FAULTS.has(reason)) throw new BatchMessageError('message.code')
      return { kind, reason: reason as BatchFaultReason, ...(reason === 'key' ? { what: r.hex('digest') } : reason === 'topics' ? { what: r.text('name', MAX_BATCH_NAME_BYTES) } : {}) }
    }
    default: throw new BatchMessageError(`no answer is called ${kind}`)
  }
}

/** An answer of the module, or `BatchMessageError`. */
export function readAnswer(bytes: Uint8Array): BatchAnswer {
  const reader = open(bytes)
  const answer = body(reader)
  reader.end()
  return answer
}

/** What the host has to know of a `judge` message that one module wrote for `module`. */
export interface JudgeMessage {
  /** Null: a step of a conversion. */
  readonly fact: BatchBytes | null
  readonly config: Uint8Array
  readonly place: BatchContext['place']
  readonly topics: BatchStep['topics']
}
/** Null if it is none. */
export function readJudge(module: string, bytes: Uint8Array): JudgeMessage | null {
  try {
    const r = open(bytes)
    if (r.text('kind') !== 'judge') return null
    const step = {
      config: r.bytes('config'),
      place: r.map('place', p => {
        if (p.hex('module') !== module) throw new BatchMessageError(`${p.what}.module`)
        return { log: p.hash('log'), domain: p.text('domain'), creator: p.hash('creator') }
      }),
      topics: r.maps('topics', t => ({ name: nameOf(t.text('name'), t.what), ...(t.has('root') ? { root: t.hash('root') } : {}) }), { max: MAX_BATCH_USES }),
      fact: r.has('adopt') ? r.map('adopt', a => {
        a.hash('from'); a.bytes('was')
        if (a.has('so')) a.map('so', s => { nextOf(s); if (s.has('root')) s.hash('root') })
        return null
      }) : r.map('fact', f => {
        f.hash('id'); f.whole('atMs')
        if (f.has('author')) f.hash('author')
        f.list('shown', (v, what) => { if (!(v instanceof Map)) throw new BatchMessageError(what) }, { optional: true })
        return { payload: f.bytes('payload'), seal: f.bytes('seal') }
      }),
    }
    r.bytes('evidence')
    if (r.has('editKeys')) r.bytes('editKeys')
    if (r.has('committed')) r.hash('committed')
    r.end()
    return step
  } catch (error) {
    if (error instanceof BatchMessageError) return null
    throw error
  }
}
