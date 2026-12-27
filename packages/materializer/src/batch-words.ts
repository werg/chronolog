/**
 * The words by which a batch program asks its runner (docs/BATCH_PROGRAMS.md, "The words"): what it imports from the module `state`, and what each costs.
 *
 * A word is paid out of the same fuel as the program's own instructions, by what was asked and by the bytes of the answer, and before any more is done. So the price
 * says nothing of how a device keeps the state, and is the same on a warm one and a cold one. What isn't there ends the call (`Lacks`): that decides nothing.
 */
import { isTreeValue } from '@chronolog/state-tree'
import { batchCounters } from './batch-counters.js'
import { Stopped } from './batch-stopped.js'
import { isAmount, readPath, wholeOf, type TopicNow, type WordPath } from './batch-state.js'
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
  /** To start a program that is asked, and to take it in, for each of its bytes. */
  instance: 250_000, moduleByte: 400,
} as const

/** The most names that one `list` gives. */
export const MAX_LIST = 1_024

/** What the words of one call are about. What it throws ends the call. */
export interface WordHost {
  /** The number of a topic for this call. */
  topic(name: string): number
  /** One that this call may read. */
  read(topic: number): TopicNow
  /** One that it may write. */
  write(topic: number): TopicNow
  /** Adds a plain value. */
  add(topic: number, path: WordPath, value: Uint8Array): void
  /** The keys under which topic 0 differs from topic 1. */
  differ(path: WordPath, most: number, after: Uint8Array): Uint8Array
  signed(by: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean
  ask(program: Uint8Array, message: Uint8Array, instructions: number): Uint8Array | null
  /** What a verdict costs. */
  readonly verdictPrice: number
  verdict(module: Uint8Array, message: Uint8Array): Uint8Array | null
}

/** What the words need of the instance that says them. */
export interface Speaker {
  readonly host: WordHost | null
  /** A copy of some of its memory. */
  bytes(at: number, size: number): Uint8Array
  put(at: number, bytes: Uint8Array): void
  pay(instructions: number): void
  /** What the last word gave besides its number, until `answer` fetches it. */
  said: Uint8Array
}

type Word = (speaker: Speaker, host: WordHost, ...args: number[]) => number | void
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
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
const payWrite = (speaker: Speaker, { ends }: WordPath): void => { speaker.pay(PRICE.write * (ends.length + 2)) }
/** Hands over an answer of some bytes. Its size, or -1 for null. */
function say(speaker: Speaker, answer: Uint8Array | null): number {
  if (answer === null) return -1
  speaker.pay(PRICE.byte * answer.length)
  speaker.said = answer
  return answer.length
}
/** A number of 64 bits comes as a `bigint`. */
const count = (n: number | bigint): number => typeof n === 'bigint' ? Number(BigInt.asUintN(64, n)) : n

const PATH = [I32, I32, I32]
const WORDS: Readonly<Record<string, readonly [parameters: readonly number[], results: readonly number[], word: Word]>> = {
  topic: [[I32, I32], [I32], (speaker, host, at, size) => {
    speaker.pay(PRICE.word)
    if (size >>> 0 > MAX_BATCH_NAME_BYTES || size === 0) throw wrong('a name of a topic that is none')
    speaker.pay(PRICE.byte * size)
    let name: string
    try { name = utf8.decode(speaker.bytes(at, size)) } catch (error) { throw error instanceof Stopped ? error : wrong('a name of a topic that is none') }
    return host.topic(name)
  }],
  get: [PATH, [I32], (speaker, host, topic, at, size) => {
    const path = pathAt(speaker, at, size)
    return say(speaker, host.read(topic).get(path))
  }],
  answer: [[I32], [], (speaker, _, at) => { speaker.put(at, speaker.said) }],
  has: [PATH, [I32], (speaker, host, topic, at, size) => {
    const path = pathAt(speaker, at, size)
    return host.read(topic).place(path).kind === 'nothing' ? 0 : 1
  }],
  size: [PATH, [I64], (speaker, host, topic, at, size) => {
    const path = pathAt(speaker, at, size), place = host.read(topic).place(path)
    return place.kind === 'nothing' ? -1 : place.size
  }],
  list: [[...PATH, I32, I32, I32], [I32], (speaker, host, topic, at, size, most, after, afterSize) => {
    const path = pathAt(speaker, at, size)
    return names(speaker, most, after, afterSize, (n, from) => host.read(topic).list(path, n, from))
  }],
  differ: [[I32, I32, I32, I32, I32], [I32], (speaker, host, at, size, most, after, afterSize) => {
    const path = pathAt(speaker, at, size)
    return names(speaker, most, after, afterSize, (n, from) => host.differ(path, n, from))
  }],
  set: [[...PATH, I32, I32], [], (speaker, host, topic, at, size, value, valueSize) => {
    const path = pathAt(speaker, at, size), to = host.write(topic)
    payWrite(speaker, path)
    to.set(path, valueAt(speaker, path, value, valueSize))
  }],
  drop: [PATH, [], (speaker, host, topic, at, size) => {
    const path = pathAt(speaker, at, size), to = host.write(topic)
    payWrite(speaker, path)
    if (path.ends.length === 0) throw wrong('it writes the whole of a topic')
    to.set(path, null)
  }],
  add: [[...PATH, I32, I32], [], (speaker, host, topic, at, size, value, valueSize) => {
    const path = pathAt(speaker, at, size)
    payWrite(speaker, path)
    const bytes = valueAt(speaker, path, value, valueSize), major = bytes[0]! >> 5
    if (major === 4 || major === 5) throw wrong('it adds a map or a list')
    if (wholeOf(bytes) !== null && !isAmount(bytes)) throw wrong('it adds a number below zero or above the largest')
    host.add(topic, path, bytes)
  }],
  at_most: [[...PATH, I32, I32], [I32], (speaker, host, topic, at, size, value, valueSize) => {
    const path = pathAt(speaker, at, size)
    speaker.pay(PRICE.byte * (valueSize >>> 0))
    const bytes = speaker.bytes(value, valueSize), most = isTreeValue(bytes, 0) ? wholeOf(bytes) : null
    if (most === null) throw wrong('it compares with something that is no whole number')
    const { kind, value: held } = host.read(topic).place(path), n = kind === 'nothing' ? 0n : held === undefined ? null : wholeOf(held)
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
}

function names(speaker: Speaker, most: number, after: number, afterSize: number, list: (most: number, after: Uint8Array) => Uint8Array | null): number {
  speaker.pay(PRICE.byte * (afterSize >>> 0))
  if (most < 1 || most > MAX_LIST) throw wrong(`a list of ${most} names`)
  const from = speaker.bytes(after, afterSize)
  if (afterSize !== 0 && readPath(Uint8Array.of(1, 0, 0, 0, from.length & 255, from.length >>> 8 & 255, from.length >>> 16 & 255, from.length >>> 24, ...from)) === null) throw wrong('a list after a name that is none')
  const answer = list(most, from)
  if (answer === null) return -1
  const view = new DataView(answer.buffer, answer.byteOffset, answer.length)
  let n = 0
  for (let at = 0; at < answer.length; at += 4 + view.getUint32(at, true)) n++
  speaker.pay(PRICE.name * n)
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
