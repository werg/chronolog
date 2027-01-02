/**
 * The messages between the runner and a batch program: canonical CBOR, maps with texts as keys. `kind` names the message. Bytes are byte
 * strings, never hex. A field that does not apply is left out, and a field that nobody knows is refused, so that no message has a part
 * that one side reads and the other does not.
 *
 *     runner   about  bound  start           admit              run     settle  query   changes  adopt
 *     module   about  bound  done, refused   admitted, judged   judged  judged  answer  rows     adopted, refused   | fault
 *
 * Each is one call with one answer. All that a program wants to know of a state, or changes in it, it says in between by words (batch-words.ts), so no message has
 * a root, a node or a key. Two more messages are only for `verdict`: a program writes a `judge`, and is told a `verdict`.
 */
import { bytesToHex, CanonicalError, compareBytes, decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, joinBytes, utf8, type CborMapKey, type CborValue, type DecodeLimits, type Step } from '@chronolog/canonical'
import type { Given } from '@chronolog/kernel'
import {
  MAX_ADOPT_STEPS, MAX_BATCH_ASKS, MAX_BATCH_LAWS, MAX_BATCH_NAME_BYTES, MAX_BATCH_SIGNERS, MAX_BATCH_USES, MAX_BELOW_CONFIG_BYTES, type BatchAbout, type BatchAdoptStep, type BatchAsk, type BatchBefore, type BatchBegins, type BatchBound, type BatchBytes, type BatchChanges, type BatchContext, type BatchEntry, type BatchFact, type BatchFaultReason, type BatchFunction, type BatchNext, type BatchStartBelow, type BatchTestedLaw, type GivenBelow,
  type BatchOutcome, type BatchPlaceToGoOn, type BatchSignature, type BatchStep, type BatchUse, type BatchVerdict,
} from './batch-types.js'

/** The longest message a module may answer with. */
export const MAX_BATCH_MESSAGE_BYTES = 64 * 1024 * 1024
/** The longest answer to the author of one fact, which is recorded with its outcome. */
export const MAX_BATCH_ANSWER_BYTES = 64 * 1024

/** The most that a program gives to those below, and the longest `note` and `up`. */
export const MAX_GIVEN_BYTES = 1024 * 1024, MAX_SAID_BYTES = 64 * 1024
/** The longest place at which a conversion or a list of changes goes on. */
export const MAX_ADOPT_PLACE_BYTES = 1024

const MAX_WORD_BYTES = 256
/** Of a message, and of the evidence for a step. */
export const MESSAGE_LIMITS: DecodeLimits = {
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

/** `module`: the content hash of the module that is told, which it cannot compute itself. */
const placed = (module: string, context: Pick<BatchContext, 'config' | 'place'>): Fields => ({
  config: context.config,
  place: record({ log: context.place.log, domain: context.place.domain, creator: context.place.creator, module: hexToBytes(module) }),
})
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
const stepOfPath = (step: Step): CborValue => Array.isArray(step) ? [BigInt(step[0] as number), stepOfPath(step[1] as Step)] : typeof step === 'number' ? BigInt(step) : step as CborValue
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
  zk: s.zk === undefined ? undefined : record({
    verifier: s.zk.verifier,
    shape: s.zk.shape,
    anchorPath: s.zk.anchorPath.map(stepOfPath),
    depth: BigInt(s.zk.depth),
    listRoot: s.zk.listRoot,
    mark: s.zk.mark,
    scope: s.zk.scope,
    cohortsMask: s.zk.cohortsMask,
    forbiddenCohortsMask: s.zk.forbiddenCohortsMask,
    validAtMinute: BigInt(s.zk.validAtMinute),
    secretBeforeMinute: BigInt(s.zk.secretBeforeMinute),
    memberSinceMaxMinute: BigInt(s.zk.memberSinceMaxMinute),
    least: s.zk.least,
    msgKind: BigInt(s.zk.msgKind),
    to: BigInt(s.zk.to),
    purpose: s.zk.purpose,
    taken: s.zk.taken === null ? null : s.zk.taken.map(stepOfPath),
  }),
}))
const factOf = (fact: BatchFact): CborValue =>
  record({ id: fact.id, author: fact.author, atMs: BigInt(fact.atMs), ...bytesOf(fact), shown: shownOf(fact.shown) })

// Each fact is two calls, whose messages differ in little from the last ones. So what stays is encoded once.

/** A map with places for the values of some fields: its bytes in pieces, and after each but the last the place `open` with that number. */
interface Form { readonly pieces: readonly Uint8Array[]; readonly order: readonly number[] }
/** `fixed` with their values, and `open` without. All names are short and ASCII. */
function formOf(fixed: Fields, open: readonly string[]): Form {
  const fields = [...Object.entries(fixed).filter(([, value]) => value !== undefined), ...open.map((name, i) => [name, i] as const)]
    .sort(([a], [b]) => a.length - b.length || (a < b ? -1 : 1)), pieces: Uint8Array[] = [], order: number[] = []
  if (fields.length > 23) throw new Error('BATCH_FORM: too many fields')
  let piece: Uint8Array[] = [Uint8Array.of(0xa0 | fields.length)]
  for (const [name, value] of fields) {
    piece.push(encodeCanonicalCbor(name))
    if (typeof value !== 'number') { piece.push(encodeCanonicalCbor(value!)); continue }
    pieces.push(joinBytes(piece))
    order.push(value)
    piece = []
  }
  return { pieces: [...pieces, joinBytes(piece)], order }
}
/** The map with these values, each as canonical CBOR in one or more pieces, in pieces too. */
function filled({ pieces, order }: Form, values: readonly (readonly Uint8Array[])[]): Uint8Array[] {
  const all: Uint8Array[] = []
  order.forEach((value, i) => { all.push(pieces[i]!, ...values[value]!) })
  all.push(pieces.at(-1)!)
  return all
}
/** Bytes as a value: their head, and themselves. */
const bytesIn = (bytes: Uint8Array): readonly Uint8Array[] => {
  const n = bytes.length
  return [n < 24 ? Uint8Array.of(0x40 | n) : n < 256 ? Uint8Array.of(0x58, n) : n < 65_536 ? Uint8Array.of(0x59, n >> 8, n & 255) : Uint8Array.of(0x5a, n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255), bytes]
}
const PAYLOAD = ['payload', 'seal'], FACT = [...PAYLOAD, 'id', 'atMs']
const FACTS = [false, true].map(author => [false, true].map(shown => formOf({}, [...FACT, ...author ? ['author'] : [], ...shown ? ['shown'] : []])))
function factPieces(fact: BatchFact): readonly Uint8Array[] {
  const shown = shownOf(fact.shown)
  return filled(FACTS[Number(fact.author !== undefined)]![Number(shown !== undefined)]!, [
    bytesIn(fact.payload), bytesIn(fact.seal), bytesIn(fact.id), [encodeCanonicalCbor(BigInt(fact.atMs))], ...fact.author === undefined ? [] : [bytesIn(fact.author)], ...shown === undefined ? [] : [[encodeCanonicalCbor(shown)]],
  ])
}
/** The two messages about facts, to one module under one config and place. */
export interface FactMessages {
  bound(fact: BatchBytes): Uint8Array
  /** `as`: the fact as another program's message had it. */
  run(fact: BatchFact, as?: CborValue): Uint8Array
}
export function factMessages(module: string, context: Pick<BatchContext, 'config' | 'place'>): FactMessages {
  const head = placed(module, context), bound = formOf({ kind: 'bound', ...head }, PAYLOAD), run = formOf({ kind: 'run', ...head }, ['fact'])
  return {
    bound: ({ payload, seal }) => joinBytes(filled(bound, [bytesIn(payload), bytesIn(seal)])),
    run: (fact, as) => joinBytes(filled(run, [as === undefined ? factPieces(fact) : [encodeCanonicalCbor(as)]])),
  }
}

/** What a program below said, for the `settle` of the one above. */
export interface SaidBelow { readonly topic: string; readonly program: string; readonly answer: Uint8Array; readonly up?: Uint8Array }
/** What `admit`, `run` and `settle` are told beside the fact. */
export interface FactParts {
  readonly given?: GivenBelow
  readonly note?: Uint8Array
  /** What its own `run` said. */
  readonly ran?: { readonly answer: Uint8Array; readonly up?: Uint8Array }
  readonly below?: readonly SaidBelow[]
}
/** A fact as a program below is told it, where the one above was told `as`: what others showed is in it as it stands there. */
export const factBelow = (fact: BatchFact, as: CborValue | undefined): CborValue | undefined =>
  as instanceof Map && as.has('shown') ? record({ id: fact.id, author: fact.author, atMs: BigInt(fact.atMs), ...bytesOf(fact), shown: (as as ReadonlyMap<string, CborValue>).get('shown') }) : undefined
/** `as`: the fact as another program's message had it. */
export const partMessage = (kind: BatchFunction, module: string, context: Pick<BatchContext, 'config' | 'place'>, fact: BatchFact, { given, note, ran, below }: FactParts, as?: CborValue): Uint8Array => message(kind, {
  ...placed(module, context), fact: as ?? factOf(fact), given: given && record({ all: given.all, each: given.each }), note, ran: ran && record({ ...ran }),
  below: below?.map(b => record({ topic: b.topic, program: hexToBytes(b.program), answer: b.answer, up: b.up })),
})

const beforeOf = (before: BatchBefore): Fields => ({ from: hexToBytes(before.module), was: before.config })
const placeToGoOn = (next: BatchPlaceToGoOn): CborValue => record({ at: next.at, left: BigInt(next.left) })

export const ABOUT = message('about')
export const startMessage = (module: string, context: BatchContext, genesis: Uint8Array): Uint8Array => message('start', { ...placed(module, context), genesis })
export const queryMessage = (module: string, context: BatchContext, name: string, ask: Uint8Array): Uint8Array =>
  message('query', { ...placed(module, context), interface: name, ask })
export const changesMessage = (module: string, context: BatchContext, topic: string, name: string, at?: Uint8Array): Uint8Array =>
  message('changes', { ...placed(module, context), topic, interface: name, at })
export const adoptMessage = (module: string, context: Pick<BatchContext, 'config' | 'place'>, before: BatchBefore, topic: string, so?: BatchPlaceToGoOn): Uint8Array =>
  message('adopt', { ...placed(module, context), ...beforeOf(before), topic, so: so && placeToGoOn(so) })
/** What a program asks another's module (`verdict`): what comes of this step. */
export const judgeMessage = (module: string, context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep): Uint8Array => message('judge', {
  ...placed(module, context), topics: step.topics.map(t => record({ name: t.name, root: t.root })),
  ...('fact' in step ? { fact: factOf(step.fact) }
    : { adopt: record({ ...beforeOf(step.before), so: step.so && record({ root: step.so.root, at: step.so.at, left: BigInt(step.so.left) }) }) }),
  evidence: step.evidence, editKeys: step.editKeys, committed: step.committed,
  ...('fact' in step ? { content: step.fact.content?.map(hexToBytes), given: step.given && record({ ...step.given, fuel: step.given.fuel === undefined ? undefined : BigInt(step.given.fuel) }) } : {}),
})
/** What a module is told of another's step. */
export const verdictMessage = (verdict: BatchVerdict): Uint8Array => message('verdict', verdict.says !== 'outcome' ? { says: verdict.says }
  : { says: verdict.says, code: verdict.code, stage: verdict.stage, at: verdict.at, fuel: BigInt(verdict.fuel), answer: verdict.answer,
    topics: verdict.roots.map(root => record({ root: root ?? undefined })), next: verdict.next && placeToGoOn(verdict.next) })

// ---- what the module answers ----

/** What a program says came of a fact. The fuel is the runner's to say. */
export interface SaidOutcome extends Omit<BatchOutcome, 'fuel' | 'at'> {
  /** What it has to say to the one above. */
  readonly up?: Uint8Array
  readonly changes?: readonly BatchChange[]
  /** A child program declares it is finished so the runner reclaims its topic row (C11). */
  readonly over?: true
}
/** What a program says of a topic below it that has one of its own. */
export type BatchChange = { readonly topic: string } & (
  | { readonly next: BatchNext }
  /** The notice is longer from now on. */
  | { readonly notice: number }
  /** What was announced is taken back. */
  | { readonly stays: true })
export interface Admitted { readonly all?: Uint8Array; readonly each: ReadonlyMap<string, Uint8Array>; readonly note?: Uint8Array }
export type BatchAnswer =
  | { readonly kind: 'about'; readonly about: BatchAbout }
  | { readonly kind: 'bound'; readonly bound: BatchBound }
  | { readonly kind: 'done'; readonly begins?: readonly BatchStartBelow[] }
  | { readonly kind: 'admitted'; readonly admitted: Admitted }
  | { readonly kind: 'judged'; readonly outcome: SaidOutcome }
  | { readonly kind: 'answer'; readonly bytes: Uint8Array }
  | { readonly kind: 'rows'; readonly part: BatchChanges; readonly next: Uint8Array | null }
  | { readonly kind: 'adopted'; readonly next: BatchPlaceToGoOn | null }
  | { readonly kind: 'refused'; readonly code: string }
  | { readonly kind: 'fault'; readonly reason: BatchFaultReason }

const FAULTS: ReadonlySet<string> = new Set<BatchFaultReason>(['message', 'config', 'state', 'interface'])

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
  /** A field as it stands, for whoever hands it on. It isn't taken with this. */
  as(name: string): CborValue | undefined { return this.#map.get(name) }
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
    value = decodeCanonicalCbor(bytes, MESSAGE_LIMITS)
  } catch (error) {
    // Anything else (no stack left) is this device's and says nothing about the message
    if (!(error instanceof CanonicalError)) throw error
    throw new BatchMessageError('no canonical CBOR', { cause: error })
  }
  return new Reader(value, 'message')
}

const outcomeOf = (r: Reader): SaidOutcome => ({ code: r.text('code'), stage: r.text('stage'), answer: r.bytes('answer', MAX_BATCH_ANSWER_BYTES) })
/** A program below another calls the topic where it stands by the empty name. Whether that is so here the runner knows. */
const ownNameOf = (value: CborValue, what: string): string => value === '' ? value : nameOf(value, what)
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
  return { name: ownNameOf(name, what), ...how, ...turn === undefined ? {} : { turn: Number(turn) } }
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
/** Sorted by bytes, which is not the order of a text's code units. */
function inOrder(names: readonly string[], what: string): void {
  for (let i = 1, last = names.length > 0 ? utf8(names[0]!) : null; i < names.length; i++) {
    const next = utf8(names[i]!)
    if (compareBytes(last!, next) >= 0) throw new BatchMessageError(`${what} are not in order`)
    last = next
  }
}
function usesOf(r: Reader): BatchUse[] {
  const uses = r.list('uses', useOf, { max: MAX_BATCH_USES })
  inOrder(uses.map(u => u.name), `${r.what}.uses`)
  return uses
}
function signersOf(r: Reader, optional = false): Uint8Array[] {
  const signers = r.list('signers', (value, what) => {
    if (!(value instanceof Uint8Array) || value.length !== 32) throw new BatchMessageError(what)
    return value
  }, { max: MAX_BATCH_SIGNERS, optional })
  if (signers.some((id, i) => i > 0 && compareBytes(signers[i - 1]!, id) >= 0)) throw new BatchMessageError(`${r.what}.signers are not in order`)
  return signers
}
/** More than any limit, whatever it is. */
const fuelOf = (r: Reader): number => Math.min(r.whole('fuel', Infinity), Number.MAX_SAFE_INTEGER)
function lawsOf(r: Reader): readonly string[] | undefined {
  if (!r.has('laws')) return undefined
  const raw = r.list('laws', (value, what) => {
    if (!(value instanceof Uint8Array) || value.length !== 32) throw new BatchMessageError(what)
    return value
  }, { max: MAX_BATCH_LAWS })
  if (raw.length === 0) throw new BatchMessageError(`${r.what}.laws`)
  if (raw.some((id, i) => i > 0 && compareBytes(raw[i - 1]!, id) >= 0)) throw new BatchMessageError(`${r.what}.laws are not in order`)
  return raw.map(bytesToHex)
}
function testedOf(r: Reader): readonly BatchTestedLaw[] | undefined {
  if (!r.has('tested')) return undefined
  const list = r.maps('tested', t => ({
    ...(t.has('law') ? { law: t.hex('law') } : {}),
    module: t.hex('module'),
  }), { max: MAX_BATCH_LAWS })
  if (list.length === 0) throw new BatchMessageError(`${r.what}.tested`)
  inOrder(list.map(t => t.module), `${r.what}.tested`)
  return list
}
const beginsOf = (r: Reader): BatchBegins => {
  const laws = lawsOf(r), tested = testedOf(r)
  return {
    config: r.bytes('config', MAX_BELOW_CONFIG_BYTES), notice: r.whole('notice'),
    ...(laws === undefined ? {} : { laws }), ...(tested === undefined ? {} : { tested }),
  }
}
/** Without `uses` it writes its own topic. */
const WRITES_ITSELF: readonly BatchUse[] = [{ name: '', how: 'write' }]
const askOf = (r: Reader): BatchAsk => ({
  topic: nameOf(r.text('topic'), r.what), program: r.hex('program'), fuel: fuelOf(r), input: r.bytes('input'),
  uses: r.has('uses') ? usesOf(r) : WRITES_ITSELF, signers: signersOf(r, true), ...(r.has('begins') ? { begins: r.map('begins', b => ({ ...beginsOf(b), ...(b.has('unlessBegun') ? { unlessBegun: b.only('unlessBegun', true) } : {}) })) } : {}),
})
function boundOf(r: Reader): BatchBound {
  const uses = usesOf(r), fuel = fuelOf(r), signers = signersOf(r), asks = r.maps('asks', askOf, { max: MAX_BATCH_ASKS, optional: true })
  inOrder(asks.map(a => a.topic), `${r.what}.asks`)
  return { fuel, uses, signers, ...(r.has('entry') ? { entry: r.map('entry', entryOf) } : {}), ...(asks.length > 0 ? { asks } : {}) }
}
/** One of the three that a program can say of a topic below. */
function changeOf(r: Reader): BatchChange {
  const topic = nameOf(r.text('topic'), r.what)
  if (r.has('stays')) { r.only('stays', true); return { topic, stays: true } }
  if (!r.has('from')) return { topic, notice: r.whole('notice') }
  const laws = lawsOf(r), tested = testedOf(r)
  const next: BatchNext = {
    fromMs: r.whole('from'), ...(r.has('program') ? { program: r.hex('program') } : {}), ...(r.has('config') ? { config: r.bytes('config', MAX_BELOW_CONFIG_BYTES) } : {}),
    ...(r.has('notice') ? { notice: r.whole('notice') } : {}), ...(laws === undefined ? {} : { laws }), ...(tested === undefined ? {} : { tested }), ...(r.has('end') ? { end: r.only('end', true) } : {}),
  }
  if (Object.keys(next).length === 1) throw new BatchMessageError(`${r.what} changes nothing`)
  return { topic, next }
}
function admittedOf(r: Reader): Admitted {
  const all = r.has('all') ? r.bytes('all', MAX_GIVEN_BYTES) : undefined
  const each = r.maps('each', e => [nameOf(e.text('topic'), e.what), e.bytes('given', MAX_GIVEN_BYTES)] as const, { max: MAX_BATCH_ASKS, optional: true })
  inOrder(each.map(([topic]) => topic), `${r.what}.each`)
  if (each.reduce((n, [, given]) => n + given.length, all?.length ?? 0) > MAX_GIVEN_BYTES) throw new BatchMessageError(`${r.what} gives too much`)
  return { ...(all === undefined ? {} : { all }), each: new Map(each), ...(r.has('note') ? { note: r.bytes('note', MAX_SAID_BYTES) } : {}) }
}
const FUNCTIONS: readonly BatchFunction[] = ['admit', 'run', 'settle']
/** Without the field only `run`. */
function functionsOf(r: Reader): readonly BatchFunction[] {
  if (!r.has('functions')) return ['run']
  const said = r.list('functions', word, { max: FUNCTIONS.length })
  if (!said.some(f => f !== 'admit') || said.some((f, i) => FUNCTIONS.indexOf(f as BatchFunction) <= (i === 0 ? -1 : FUNCTIONS.indexOf(said[i - 1] as BatchFunction)))) throw new BatchMessageError(`${r.what}.functions`)
  return said as BatchFunction[]
}
/** Tables of amounts that a program can have. */
const MAX_TABLES = 1_000
const nextOf = (r: Reader): BatchPlaceToGoOn => ({ at: r.bytes('at', MAX_ADOPT_PLACE_BYTES), left: r.whole('left', MAX_ADOPT_STEPS) })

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
        const moves = a.list('moves', word, { max: MAX_TABLES, optional: true })
        // With the states as they are nothing is moved
        if (how === 'same' && moves.length > 0) throw new BatchMessageError(`${a.what}.moves`)
        return { module, how, moves } as const
      }, { max: 1_000 }),
      amounts: r.list('amounts', word, { max: MAX_TABLES, optional: true }),
      functions: functionsOf(r),
      below: r.list('below', nameOf, { max: MAX_BATCH_ASKS, optional: true }),
      approves: r.has('approves') && r.only('approves', true),
    } }
    case 'bound': return { kind, bound: boundOf(r) }
    case 'done': {
      const begins = r.maps('begins', b => ({
        topic: nameOf(b.text('topic'), b.what),
        program: b.hex('program'),
        ...beginsOf(b),
        genesis: b.bytes('genesis'),
      }), { max: MAX_BATCH_USES, optional: true })
      inOrder(begins.map(b => b.topic), `${r.what}.begins`)
      return { kind, ...(begins.length > 0 ? { begins } : {}) }
    }
    case 'admitted': return { kind, admitted: admittedOf(r) }
    case 'judged': return { kind, outcome: {
      ...outcomeOf(r), ...(r.has('lasts') ? { lasts: r.only('lasts', true) } : {}), ...(r.has('up') ? { up: r.bytes('up', MAX_SAID_BYTES) } : {}),
      ...(r.has('over') ? { over: r.only('over', true) } : {}),
      ...(r.has('changes') ? { changes: r.maps('changes', changeOf, { max: MAX_BATCH_ASKS, optional: true }) } : {}),
    } }
    case 'adopted': return { kind, next: r.has('next') ? r.map('next', nextOf) : null }
    case 'answer': return { kind, bytes: r.bytes('bytes') }
    case 'rows': return {
      kind,
      part: {
        emptied: r.list('emptied', word, { max: 1_000, optional: true }),
        rows: r.maps('rows', w => ({
          table: w.text('table'), key: w.bytes('key'), ...(w.has('value') ? { value: w.bytes('value') } : {}), labels: w.filed('labels'),
        })),
      },
      next: r.has('next') ? r.bytes('next', MAX_ADOPT_PLACE_BYTES) : null,
    }
    case 'refused': return { kind, code: r.text('code') }
    case 'fault': {
      const reason = r.text('code')
      if (!FAULTS.has(reason)) throw new BatchMessageError('message.code')
      return { kind, reason: reason as BatchFaultReason }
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

/** The step that a `judge` message shows to `module`, with the config and place that it was made under. */
export interface JudgeMessage extends Pick<BatchContext, 'config' | 'place'> {
  readonly step: BatchStep | BatchAdoptStep
  /** The fact as the message has it, with all that others showed in it. */
  readonly fact: CborValue | undefined
}
/** Null if it is none. */
export function readJudge(module: string, bytes: Uint8Array): JudgeMessage | null {
  try {
    const r = open(bytes), fact = r.as('fact')
    if (r.text('kind') !== 'judge') return null
    const config = r.bytes('config'), place = r.map('place', p => {
      if (p.hex('module') !== module) throw new BatchMessageError(`${p.what}.module`)
      return { log: p.hash('log'), domain: p.text('domain'), creator: p.hash('creator') }
    })
    const content = r.has('content') ? r.list('content', (v, what) => { if (!(v instanceof Uint8Array) || v.length !== 32) throw new BatchMessageError(what); return bytesToHex(v) }) : undefined
    const topics = r.maps('topics', t => ({ name: r.has('given') && t.as('name') === '' ? t.only('name', '') : nameOf(t.text('name'), t.what), ...(t.has('root') ? { root: t.hash('root') } : {}) }), { max: MAX_BATCH_USES })
    const about = r.has('adopt') ? r.map('adopt', a => ({
      before: { module: a.hex('from'), config: a.bytes('was') },
      ...(a.has('so') ? { so: a.map('so', s => ({ ...nextOf(s), ...(s.has('root') ? { root: s.hash('root') } : {}) })) } : {}),
    })) : { fact: r.map('fact', (f): BatchFact => {
      f.list('shown', (v, what) => { if (!(v instanceof Map)) throw new BatchMessageError(what) }, { optional: true })
      return {
        id: f.hash('id'), atMs: f.whole('atMs'), payload: f.bytes('payload'), seal: f.bytes('seal'), ...(f.has('author') ? { author: f.hash('author') } : {}), ...(content === undefined ? {} : { content }),
      }
    }), ...(r.has('given') ? { given: r.map('given', g => ({
      ...(g.has('all') ? { all: g.bytes('all', MAX_GIVEN_BYTES) } : {}), ...(g.has('each') ? { each: g.bytes('each', MAX_GIVEN_BYTES) } : {}), ...(g.has('fuel') ? { fuel: fuelOf(g) } : {}),
    })) } : {}) }
    const step = {
      ...about, topics, evidence: r.bytes('evidence'), ...(r.has('editKeys') ? { editKeys: r.bytes('editKeys') } : {}), ...(r.has('committed') ? { committed: r.hash('committed') } : {}),
    }
    r.end()
    return { config, place, step, fact }
  } catch (error) {
    if (error instanceof BatchMessageError) return null
    throw error
  }
}
