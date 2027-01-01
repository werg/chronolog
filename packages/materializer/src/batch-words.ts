/**
 * The words by which a batch program asks its runner (docs/BATCH_PROGRAMS.md, "The words"): what it imports from the module `state`, and what each costs.
 *
 * A word is paid out of the same fuel as the program's own instructions, by what was asked and by the bytes of the answer, and before any more is done. So the price
 * says nothing of how a device keeps the state, and is the same on a warm one and a cold one. What isn't there ends the call (`Lacks`): that decides nothing.
 *
 * A fact also pays for the evidence that somebody needs who judges it elsewhere (`shown`), at the most that others can make of it by what they keep beside it. So its
 * fuel says how large that can get, and nobody can make a step that costs little and is too large to be shown.
 */
import { decodeUtf8 } from '@chronolog/canonical'
import { WASM_INSTRUCTIONS_PER_FUEL } from '@chronolog/kernel'
import { isTreeValue } from '@chronolog/state-tree'
import { batchCounters } from './batch-counters.js'
import { Stopped } from './batch-stopped.js'
import { FuelExhaustedError, FuelMeter } from './fuel.js'
import { isAmount, isKey, readPath, tableKey, wholeOf, type Place, type TopicNow, type WordPath } from './batch-state.js'
import { MAX_BATCH_NAME_BYTES } from './batch-types.js'
import type { PinnedWasmOptions } from './pinned-wasm.js'

const I32 = 0x7f, I64 = 0x7e

/** In instructions. A path costs its steps and its bytes. */
export const PRICE = {
  word: 5_000, step: 5_000, byte: 16,
  /** For each name of a list. */
  name: 5_000,
  /** What one write makes of the tree above it. */
  write: 50_000,
  signature: 1_000_000,
  /** A byte of evidence. */
  evidence: 125,
  /** To start a program that is asked, and to take it in, for each of its bytes. */
  instance: 250_000, moduleByte: 400,
  /** To take in the content of a proof (`zk_verify`), for each of its bytes: it is parsed, decoded, hashed and looked through. The check itself costs what the metered verifier runs. */
  proofByte: 64,
} as const

/** The most fuel that checking one proof may take. One that would take more holds nowhere. It usually takes under a million, and up to some 20 million with a program that is as large as can be. */
export const MOST_PROOF_FUEL = 40_000_000

/** The most names that one `list` gives. */
export const MAX_LIST = 1_024

/**
 * The most that evidence takes for one more step of a path (docs/STATE_TREE.md §8.7): the map, 256 levels with a neighbour beside each, the entry it ends in with what stands there and the
 * one beside it, and in a private state the key of that place.
 */
export const WAY_BYTES = 41 + 256 * 34 + 66 + 97 + 122
/** The longest text or byte string that stands in the tree as it is (docs/STATE_TREE.md §8.4). */
const MAX_PLAIN_BYTES = 4_096
/** For one name of a list. All between two of them is open, so a level beside it is two bytes. Then its entry, closed, and the name is told. */
const NAME_BYTES = 256 * 2 + 66 + 5
/** For one item within a value: its place among the others, with its salt. */
const ITEM_BYTES = 2 * 34 + 97

/** What the words of one call are about. What it throws ends the call. */
export interface WordHost {
  /** The number of a topic for this call. */
  topic(name: string): number
  /** One that this call may read. */
  read(topic: number): TopicNow
  /** One that it may write. */
  write(topic: number): TopicNow
  /** Which paths the evidence is paid for, for whoever may have to be shown elsewhere what this looks at. Null: nobody has to. */
  readonly shown: Set<string> | null
  /** The tables of amounts that the program says it has (`tableKey`), and in a conversion those that it takes from the program before. */
  readonly tables: ReadonlySet<string>
  /** Null: this is no conversion. In one amounts are only moved. */
  readonly leaving: ReadonlySet<string> | null
  /** Adds to an amount, or offers a row. */
  add(topic: number, path: WordPath, value: Uint8Array): void
  /** The keys under which topic 0 differs from topic 1. */
  differ(path: WordPath, most: number, after: Uint8Array): Uint8Array
  signed(by: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean
  ask(program: Uint8Array, message: Uint8Array, instructions: number): Uint8Array | null
  /** What a verdict costs. */
  readonly verdictPrice: number
  verdict(module: Uint8Array, message: Uint8Array): Uint8Array | null
  /** Whether `program` is currently shown to keep `law` in the log's authority (`AuthorityRegisters.shown`). */
  lawShown(program: Uint8Array, law: Uint8Array): boolean
  /** Whether the fact's entry declares this content (`BatchFact.content`). It says nothing of what this device has. */
  declared(hash: Uint8Array): boolean
  /** Verifies a declared `wasm-native/v1` proof bundle (`certHash`) for `(place, program, flags)` and returns canonical CBOR or null. Everything that takes work is charged to `work` before it is done. */
  zkVerify(certHash: Uint8Array, place: Uint8Array, program: Uint8Array, flags: number, work: FuelMeter): Uint8Array | null
}

/** What the words need of the instance that says them. */
export interface Speaker {
  readonly host: WordHost | null
  /** A copy of some of its memory. */
  bytes(at: number, size: number): Uint8Array
  put(at: number, bytes: Uint8Array): void
  pay(instructions: number): void
  /** The instructions that it can still pay. */
  readonly left: number
  /** What the last word gave besides its number, until `answer` fetches it. */
  said: Uint8Array
}

type Word = (speaker: Speaker, host: WordHost, ...args: number[]) => number | void
const wrong = (what: string): Stopped => new Stopped('message', what)

function pathAt(speaker: Speaker, at: number, size: number): WordPath {
  speaker.pay(PRICE.word + PRICE.byte * size)
  const path = readPath(speaker.bytes(at, size))
  if (path === null) throw wrong('it asks for a path that is none')
  speaker.pay(PRICE.step * path.ends.length)
  return path
}
function valueAt(speaker: Speaker, path: WordPath, at: number, size: number): Uint8Array {
  speaker.pay(PRICE.byte * size)
  const value = speaker.bytes(at, size)
  if (path.ends.length === 0) throw wrong('it writes the whole of a topic')
  if (!isTreeValue(value, path.ends.length)) throw wrong('it writes something that is no value')
  return value
}
/** A path that something is written at. */
function writtenAt(speaker: Speaker, host: WordHost, at: number, size: number, leaving = false): WordPath {
  const path = pathAt(speaker, at, size)
  payWrite(speaker, path)
  if (path.ends.length === 0) throw wrong('it writes the whole of a topic')
  if (path.is !== 'row' && !host.tables.has(tableKey(path)) && !(leaving && host.leaving?.has(tableKey(path)) === true)) throw wrong('it writes in a table of amounts that it does not say it has')
  return path
}
const amountOnly = (path: WordPath, what: string): void => { if (path.is !== 'amount') throw wrong(`${what} something that is no amount`) }
const notConverting = (host: WordHost): void => { if (host.leaving !== null) throw wrong('a conversion only moves amounts') }
/** An amount as it is written. */
function amountAt(speaker: Speaker, at: number, size: number): Uint8Array {
  speaker.pay(PRICE.byte * (size >>> 0))
  const value = speaker.bytes(at, size)
  if (!isTreeValue(value, 0) || !isAmount(value)) throw wrong('it gives something for an amount that is no whole number from 0 to the largest')
  return value
}
/** Pays for the way to a place, but for the part of it that the program has paid for with this fact. */
function payWay(speaker: Speaker, host: WordHost, topic: number, { key, ends }: WordPath): void {
  if (host.shown === null) return
  for (const end of ends) {
    const at = `${topic} ${key.slice(0, end)}`
    if (!host.shown.has(at)) { speaker.pay(PRICE.evidence * WAY_BYTES); host.shown.add(at) }
  }
}
/** And for what stands there, once. */
function payShown(speaker: Speaker, host: WordHost, topic: number, path: WordPath, bytes: () => number): void {
  const at = `${topic} ${path.key} is`
  if (host.shown?.has(at) === false) { speaker.pay(PRICE.evidence * bytes()); host.shown.add(at) }
}
/** What evidence has of a value in CBOR: a short one as it is, all else opened with each item, and told once more. */
function shownBytes(value: Uint8Array): number {
  const major = value[0]! >> 5
  return major === 4 || major === 5 ? 2 * value.length + ITEM_BYTES * itemsIn(value) : value.length
}
/** The items of canonical CBOR, those within others too. A map's names count as well, which is more than need be. */
function itemsIn(bytes: Uint8Array): number {
  let n = 0
  for (let at = 0; at < bytes.length; n++) {
    const major = bytes[at]! >> 5, low = bytes[at]! & 31, head = low < 24 ? 0 : 1 << low - 24
    let size = low < 24 ? low : 0
    for (let i = 1; i <= head; i++) size = size * 256 + bytes[at + i]!
    at += 1 + head + (major === 2 || major === 3 ? size : 0)
  }
  return n
}
const payWrite = (speaker: Speaker, { ends }: WordPath): void => { speaker.pay(PRICE.write * (ends.length + 2)) }
/** Hands over an answer of some bytes. Its size, or -1 for null. */
function say(speaker: Speaker, answer: Uint8Array | null): number {
  if (answer === null) return -1
  speaker.pay(PRICE.byte * answer.length)
  speaker.said = answer
  return answer.length
}
/**
 * Work whose price shows only as it is done: it gets what the speaker can still pay, `most` at the highest, and the speaker pays what it took. Null: it would have
 * taken more than `most`, which is so for everybody. Where the speaker had less than that, its own fuel ran out.
 */
export function metered<T>(speaker: Pick<Speaker, 'pay' | 'left'>, most: number, use: (work: FuelMeter) => T): T | null {
  const given = Math.min(most, Math.floor(speaker.left / WASM_INSTRUCTIONS_PER_FUEL))
  // More than it has: that ends the call
  if (given < 1) speaker.pay(speaker.left + 1)
  const work = new FuelMeter(given)
  let result: T | null = null
  try { result = use(work) } catch (error) {
    if (!(error instanceof FuelExhaustedError)) throw error
    if (given < most) speaker.pay(speaker.left + 1)
  }
  speaker.pay(WASM_INSTRUCTIONS_PER_FUEL * (work.exhausted ? given : work.used))
  return result
}
/** A number of 64 bits comes as a `bigint`. */
const count = (n: number | bigint): number => typeof n === 'bigint' ? Number(BigInt.asUintN(64, n)) : n

/** The longest amount: a whole number up to 2^256 - 1. */
const AMOUNT_BYTES = 35
/** What stands at a place. Evidence has a short value there whole, also for somebody who only wants to know whether there is one. */
function placeAt(speaker: Speaker, host: WordHost, topic: number, path: WordPath): Place {
  const now = host.read(topic)
  payWay(speaker, host, topic, path)
  const place = now.place(path)
  // Of a long one there is only its digest, also if this device still has it whole
  payShown(speaker, host, topic, path, () => place.value === undefined || place.size > MAX_PLAIN_BYTES ? 0 : place.value.length)
  return place
}

const PATH = [I32, I32, I32]
const WORDS: Readonly<Record<string, readonly [parameters: readonly number[], results: readonly number[], word: Word]>> = {
  topic: [[I32, I32], [I32], (speaker, host, at, size) => {
    speaker.pay(PRICE.word)
    if (size >>> 0 > MAX_BATCH_NAME_BYTES) throw wrong('a name of a topic that is none')
    speaker.pay(PRICE.byte * size)
    let name: string
    try { name = decodeUtf8(speaker.bytes(at, size)) } catch (error) { throw error instanceof Stopped ? error : wrong('a name of a topic that is none') }
    return host.topic(name)
  }],
  get: [PATH, [I32], (speaker, host, topic, at, size) => {
    const path = pathAt(speaker, at, size)
    if (path.ends.length === 0 || path.is === 'amounts') throw wrong('it reads a whole table of amounts, or a whole topic')
    const now = host.read(topic)
    payWay(speaker, host, topic, path)
    const value = now.get(path)
    if (value !== null) payShown(speaker, host, topic, path, () => shownBytes(value))
    return say(speaker, value)
  }],
  answer: [[I32], [], (speaker, _, at) => { speaker.put(at, speaker.said) }],
  soon: [PATH, [], (speaker, host, topic, at, size) => {
    const path = pathAt(speaker, at, size)
    host.read(topic).soon(path)
  }],
  has: [PATH, [I32], (speaker, host, topic, at, size) => {
    const path = pathAt(speaker, at, size)
    return placeAt(speaker, host, topic, path).kind === 'nothing' ? 0 : 1
  }],
  size: [PATH, [I64], (speaker, host, topic, at, size) => {
    const path = pathAt(speaker, at, size), place = placeAt(speaker, host, topic, path)
    return place.kind === 'nothing' ? -1 : place.size
  }],
  list: [[...PATH, I32, I32, I32], [I32], (speaker, host, topic, at, size, most, after, afterSize) => {
    const path = pathAt(speaker, at, size)
    const now = host.read(topic)
    payWay(speaker, host, topic, path)
    // Both ends
    if (host.shown !== null) speaker.pay(2 * PRICE.evidence * WAY_BYTES)
    return names(speaker, most, after, afterSize, (n, from) => now.list(path, n, from), host.shown === null ? 0 : PRICE.evidence)
  }],
  differ: [[I32, I32, I32, I32, I32], [I32], (speaker, host, at, size, most, after, afterSize) => {
    const path = pathAt(speaker, at, size)
    return names(speaker, most, after, afterSize, (n, from) => host.differ(path, n, from))
  }],
  set: [[...PATH, I32, I32], [], (speaker, host, topic, at, size, value, valueSize) => {
    const path = writtenAt(speaker, host, at, size), to = host.write(topic)
    payWay(speaker, host, topic, path)
    if (path.is === 'row') { to.set(path, valueAt(speaker, path, value, valueSize)); return }
    amountOnly(path, 'it sets')
    notConverting(host)
    to.setAmount(path, amountAt(speaker, value, valueSize))
  }],
  drop: [PATH, [], (speaker, host, topic, at, size) => {
    const path = writtenAt(speaker, host, at, size, true), to = host.write(topic)
    payWay(speaker, host, topic, path)
    if (path.is === 'row') to.set(path, null)
    else if (path.is === 'amounts') to.dropTable(path)
    else { notConverting(host); to.setAmount(path, null) }
  }],
  move: [[...PATH, I32, I32], [], (speaker, host, topic, at, size, to, toSize) => {
    const from = writtenAt(speaker, host, at, size, true), into = writtenAt(speaker, host, to, toSize), now = host.write(topic)
    amountOnly(from, 'it moves')
    amountOnly(into, 'it moves to')
    for (const path of [from, into]) { payWay(speaker, host, topic, path); payShown(speaker, host, topic, path, () => AMOUNT_BYTES) }
    now.move(from, into)
  }],
  add: [[...PATH, I32, I32], [], (speaker, host, topic, at, size, value, valueSize) => {
    const path = writtenAt(speaker, host, at, size)
    amountOnly(path, 'it adds to')
    notConverting(host)
    payWay(speaker, host, topic, path)
    payShown(speaker, host, topic, path, () => AMOUNT_BYTES)
    host.add(topic, path, amountAt(speaker, value, valueSize))
  }],
  offer: [[...PATH, I32, I32], [], (speaker, host, topic, at, size, value, valueSize) => {
    const path = writtenAt(speaker, host, at, size)
    if (path.is !== 'row') throw wrong('it offers an amount')
    payWay(speaker, host, topic, path)
    const bytes = valueAt(speaker, path, value, valueSize), major = bytes[0]! >> 5
    if (major === 4 || major === 5) throw wrong('it offers a map or a list')
    host.add(topic, path, bytes)
  }],
  at_most: [[...PATH, I32, I32], [I32], (speaker, host, topic, at, size, value, valueSize) => {
    const path = pathAt(speaker, at, size)
    amountOnly(path, 'it compares')
    const most = wholeOf(amountAt(speaker, value, valueSize))!
    const { kind, value: held } = placeAt(speaker, host, topic, path), n = kind === 'nothing' ? 0n : held === undefined ? null : wholeOf(held)
    // It says nothing else of the number, and costs the same for each
    return n !== null && n <= most ? 1 : 0
  }],
  signed: [[I32, I32, I32, I32, I32], [I32], (speaker, host, by, message, size, signature, signatureSize) => {
    speaker.pay(PRICE.signature + PRICE.byte * ((size >>> 0) + (signatureSize >>> 0)))
    return host.signed(speaker.bytes(by, 32), speaker.bytes(message, size), speaker.bytes(signature, signatureSize)) ? 1 : 0
  }],
  ask: [[I32, I32, I32, I32, I64], [I32], (speaker, host, program, programSize, message, size, instructions) => {
    speaker.pay(PRICE.instance + PRICE.moduleByte * (programSize >>> 0) + PRICE.byte * (size >>> 0))
    // What it may take is paid, whether it takes it or not: nothing may depend on what this device has asked before
    speaker.pay(count(instructions))
    return say(speaker, host.ask(speaker.bytes(program, programSize), speaker.bytes(message, size), count(instructions)))
  }],
  verdict: [[I32, I32, I32], [I32], (speaker, host, module, message, size) => {
    speaker.pay(host.verdictPrice + PRICE.byte * (size >>> 0))
    return say(speaker, host.verdict(speaker.bytes(module, 32), speaker.bytes(message, size)))
  }],
  law_shown: [[I32, I32], [I32], (speaker, host, program, law) => {
    speaker.pay(PRICE.word)
    return host.lawShown(speaker.bytes(program, 32), speaker.bytes(law, 32)) ? 1 : 0
  }],
  declared: [[I32], [I32], (speaker, host, hash) => {
    speaker.pay(PRICE.word + PRICE.byte * 32)
    return host.declared(speaker.bytes(hash, 32)) ? 1 : 0
  }],
  zk_verify: [[I32, I32, I32, I32], [I32], (speaker, host, certHash, place, program, flags) => {
    speaker.pay(PRICE.word + PRICE.byte * 96)
    const [cert, where, which] = [certHash, place, program].map(at => speaker.bytes(at, 32)) as [Uint8Array, Uint8Array, Uint8Array]
    return say(speaker, metered(speaker, MOST_PROOF_FUEL, work => host.zkVerify(cert, where, which, flags, work)))
  }],
}

function names(speaker: Speaker, most: number, after: number, afterSize: number, list: (most: number, after: Uint8Array) => Uint8Array | null, shown = 0): number {
  speaker.pay(PRICE.byte * (afterSize >>> 0))
  if (most < 1 || most > MAX_LIST) throw wrong(`a list of ${most} names`)
  const from = speaker.bytes(after, afterSize)
  if (afterSize !== 0 && !isKey(from)) throw wrong('a list after a name that is none')
  const answer = list(most, from)
  if (answer === null) return -1
  const view = new DataView(answer.buffer, answer.byteOffset, answer.length)
  let n = 0
  for (let at = 0; at < answer.length; at += 4 + view.getUint32(at, true)) n++
  speaker.pay(PRICE.name * n + shown * (NAME_BYTES * n + answer.length))
  return say(speaker, answer)
}

/** What a batch program may import. */
export const BATCH_WORDS: NonNullable<PinnedWasmOptions['words']> = {
  module: 'state', functions: new Map(Object.entries(WORDS).map(([name, [parameters, results]]) => [name, [parameters, results]] as const)),
}

/** The words as `speaker` says them. */
export function importsOf(speaker: Speaker, guard: <T>(word: () => T) => T): WebAssembly.Imports {
  return { [BATCH_WORDS.module]: Object.fromEntries(Object.entries(WORDS).map(([name, [, results, word]]) => [name, (...args: number[]) => guard(() => {
    batchCounters.words++
    const { host } = speaker
    if (host === null) throw wrong(`nothing can be asked here (${name})`)
    const n = word(speaker, host, ...args)
    return results[0] === I64 ? BigInt(n!) : n
  })])) }
}
