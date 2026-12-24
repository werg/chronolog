/**
 * Four digits that two devices show and a person compares: the same on both only if nobody in between changed what they told each other.
 *
 * Each side has something to say: the one that asks its key, the one that answers the id of a Home, say. A plain hash of both could be tried
 * until a false pair gives the same digits. So the order is the one of ZRTP's short authentication string (RFC 6189, 4.4.1.1), first analysed by
 * S. Vaudenay (CRYPTO 2005): the asker commits to its words and a random value before it hears the other's; the other answers with words and a
 * random value of its own; only then the asker opens. Whoever is in between has to choose before knowing what the digits depend on, and so has
 * one guess in 10,000.
 *
 * One guess stays one only if a failed exchange isn't simply tried again (`NumberAttempts`). Whoever is in between computes both numbers before
 * a person sees one, and would rather break off than let a wrong one be seen.
 */
import { bytesToHex, equalBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'

const VALUE_BYTES = 32
const COMMITMENT = utf8('chronolog/short-number/commitment/v1'), DIGITS = utf8('chronolog/short-number/digits/v1')

/** What the asker sends first. */
export interface NumberCommitment { readonly commitment: Uint8Array }
/** What the other side sends then: to this commitment and no other. */
export interface NumberAnswer { readonly commitment: Uint8Array; readonly says: Uint8Array; readonly value: Uint8Array }
/** What the asker sends last. */
export interface NumberOpening { readonly says: Uint8Array; readonly value: Uint8Array }

export class NumberError extends Error {
  constructor(readonly code: 'NUMBER_CHANGED' | 'NUMBER_USED' | 'NUMBER_INVALID' | 'NUMBER_LINK_ONLY', reason: string) { super(`${code}: ${reason}`) }
}

const isValue = (v: unknown): v is Uint8Array => v instanceof Uint8Array && v.length === VALUE_BYTES
const commitmentTo = (topic: string, { says, value }: NumberOpening): Uint8Array => sha256Sync(encodeKernelCbor([COMMITMENT, topic, says, value]))

/** The digits: a hash over everything both sides said, whose bias over 10,000 is far below one in 2^64. */
function digits(topic: string, opening: NumberOpening, answer: NumberAnswer): string {
  const hash = sha256Sync(encodeKernelCbor([DIGITS, topic, answer.commitment, opening.says, opening.value, answer.says, answer.value]))
  return String(BigInt(`0x${bytesToHex(hash)}`) % 10_000n).padStart(4, '0')
}

/** The device that asks: `says` is what the other is to know of it. `topic` names what the number is for, so that no exchange serves for another. */
export class NumberAsker {
  readonly #topic: string
  readonly #opening: NumberOpening
  readonly commitment: Uint8Array
  #done = false

  constructor(topic: string, says: Uint8Array) {
    this.#topic = topic
    this.#opening = { says: Uint8Array.from(says), value: crypto.getRandomValues(new Uint8Array(VALUE_BYTES)) }
    this.commitment = commitmentTo(topic, this.#opening)
  }

  /** Takes the answer, once: with a second one, whoever sent both could choose between two numbers. */
  open(answer: NumberAnswer): { readonly opening: NumberOpening; readonly heard: Uint8Array; readonly number: string } {
    if (this.#done) throw new NumberError('NUMBER_USED', 'this request has had its answer')
    this.#done = true
    if (!isValue(answer.value) || !(answer.says instanceof Uint8Array)) throw new NumberError('NUMBER_INVALID', 'the answer has another form')
    if (!equalBytes(answer.commitment, this.commitment)) throw new NumberError('NUMBER_CHANGED', 'the answer is to another request')
    return { opening: this.#opening, heard: answer.says, number: digits(this.#topic, this.#opening, answer) }
  }
}

/** The device that answers one request: `says` is what the asker is to know from it. */
export class NumberAnswerer {
  readonly #topic: string
  readonly answer: NumberAnswer
  #done = false

  constructor(topic: string, says: Uint8Array, { commitment }: NumberCommitment) {
    if (!isValue(commitment)) throw new NumberError('NUMBER_INVALID', 'the request has another form')
    this.#topic = topic
    this.answer = { commitment: Uint8Array.from(commitment), says: Uint8Array.from(says), value: crypto.getRandomValues(new Uint8Array(VALUE_BYTES)) }
  }

  /** Takes what the asker committed to, once, and nothing that differs from it. */
  check(opening: NumberOpening): { readonly heard: Uint8Array; readonly number: string } {
    if (this.#done) throw new NumberError('NUMBER_USED', 'this request is over')
    this.#done = true
    if (!isValue(opening.value) || !(opening.says instanceof Uint8Array)) throw new NumberError('NUMBER_INVALID', 'the opening has another form')
    if (!equalBytes(commitmentTo(this.#topic, opening), this.answer.commitment)) throw new NumberError('NUMBER_CHANGED', 'it opens to something else than it committed to')
    return { heard: opening.says, number: digits(this.#topic, opening, this.answer) }
  }
}

/** What an answering device remembers of earlier requests: a thing to store, so that opening the page anew gives nobody another guess. */
export interface NumberHistory {
  /** Commitments that were answered (hex). */
  readonly used: readonly string[]
  /** Exchanges in a row that broke off before a person had compared. */
  readonly broken: number
  /** A person saw two different numbers: somebody may be in between. */
  readonly mismatch: boolean
}
export const NO_NUMBERS: NumberHistory = { used: [], broken: 0, mismatch: false }
/** So many exchanges may break off in a row. Then only a link or a picture code goes. */
export const MAX_BROKEN_NUMBERS = 2
const MAX_USED = 256

/** The requests a device answers, one after another. Each counts as broken off until a person says what they saw. */
export class NumberAttempts {
  #history: NumberHistory
  #open: NumberAnswerer | null = null

  constructor(readonly topic: string, history: NumberHistory = NO_NUMBERS, readonly keep: (history: NumberHistory) => void = () => undefined) { this.#history = history }

  get history(): NumberHistory { return this.#history }
  /** Whether numbers are over here, and the person is offered the link or the picture code. */
  get linkOnly(): boolean { return this.#history.mismatch || this.#history.broken >= MAX_BROKEN_NUMBERS }

  /** Answers a request that the person began on the other device. One that is still open ends with it, unseen. */
  answer(says: Uint8Array, request: NumberCommitment): NumberAnswerer {
    if (this.linkOnly) throw new NumberError('NUMBER_LINK_ONLY', 'somebody may be in between: use the link or the picture code')
    const next = new NumberAnswerer(this.topic, says, request), name = bytesToHex(request.commitment)
    if (this.#history.used.includes(name)) throw new NumberError('NUMBER_USED', 'this request was answered before')
    this.#open = next
    this.#keep({ ...this.#history, used: [...this.#history.used, name].slice(-MAX_USED), broken: this.#history.broken + 1 })
    return next
  }

  /** The person compared the two numbers. */
  compared(attempt: NumberAnswerer, same: boolean): void {
    if (this.#open !== attempt) throw new NumberError('NUMBER_USED', 'this request is over')
    this.#open = null
    this.#keep({ ...this.#history, ...(same ? { broken: 0 } : { mismatch: true }) })
  }

  /** The person let the device in by the link or the picture code: numbers go again from here. */
  provenOtherwise(): void { this.#open = null; this.#keep({ ...this.#history, broken: 0, mismatch: false }) }

  #keep(history: NumberHistory): void { this.#history = history; this.keep(history) }
}
