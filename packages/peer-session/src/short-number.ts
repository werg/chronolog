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
 *
 * The three messages may take days, over a log say (`log-recovery.ts`). So the asker can be kept (`kept`), and an answerer given a secret of its
 * device answers the same request with the same value each time, on every device that holds the secret.
 */
import { bytesToHex, equalBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'

const VALUE_BYTES = 32
const COMMITMENT = utf8('chronolog/short-number/commitment/v1'), DIGITS = utf8('chronolog/short-number/digits/v1'), ANSWER = utf8('chronolog/short-number/answer/v1')

/** What the asker sends first. */
export interface NumberCommitment { readonly commitment: Uint8Array }
/** What the other side sends then: to this commitment and no other. */
export interface NumberAnswer { readonly commitment: Uint8Array; readonly says: Uint8Array; readonly value: Uint8Array }
/** What the asker sends last. */
export interface NumberOpening { readonly says: Uint8Array; readonly value: Uint8Array }

export class NumberError extends Error {
  constructor(readonly code: 'NUMBER_CHANGED' | 'NUMBER_USED' | 'NUMBER_INVALID' | 'NUMBER_LINK_ONLY' | 'NUMBER_AWAY', reason: string) { super(`${code}: ${reason}`) }
}

/** What an asker has to keep to go on after its page was opened anew: its value, and the answer it opened to, as a hash. */
export interface KeptAsker { readonly value: Uint8Array; readonly openedTo: Uint8Array | null }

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
  #openedTo: Uint8Array | null

  constructor(topic: string, says: Uint8Array, kept: KeptAsker = { value: crypto.getRandomValues(new Uint8Array(VALUE_BYTES)), openedTo: null }) {
    this.#topic = topic
    this.#opening = { says: Uint8Array.from(says), value: kept.value }
    this.#openedTo = kept.openedTo
    this.commitment = commitmentTo(topic, this.#opening)
  }

  /** To be kept before the opening is sent: an asker that forgot which answer it opened to would open to a second one. */
  get kept(): KeptAsker { return { value: this.#opening.value, openedTo: this.#openedTo } }

  /** Takes one answer: with a second one, whoever sent both could choose between two numbers. The same answer again gives the same number. */
  open(answer: NumberAnswer): { readonly opening: NumberOpening; readonly heard: Uint8Array; readonly number: string } {
    const to = sha256Sync(encodeKernelCbor([answer.commitment, answer.says, answer.value]))
    if (this.#openedTo !== null && !equalBytes(this.#openedTo, to)) throw new NumberError('NUMBER_USED', 'this request has had another answer')
    this.#openedTo = to
    if (!isValue(answer.value) || !(answer.says instanceof Uint8Array)) throw new NumberError('NUMBER_INVALID', 'the answer has another form')
    if (!equalBytes(answer.commitment, this.commitment)) throw new NumberError('NUMBER_CHANGED', 'the answer is to another request')
    return { opening: this.#opening, heard: answer.says, number: digits(this.#topic, this.#opening, answer) }
  }
}

/**
 * The device that answers one request: `says` is what the asker is to know from it. With a `secret` of the device its value follows from the
 * request, and is as good as a random one to whoever doesn't know the secret.
 */
export class NumberAnswerer {
  readonly #topic: string
  readonly answer: NumberAnswer

  constructor(topic: string, says: Uint8Array, { commitment }: NumberCommitment, secret?: Uint8Array) {
    if (!isValue(commitment)) throw new NumberError('NUMBER_INVALID', 'the request has another form')
    this.#topic = topic
    this.answer = { commitment: Uint8Array.from(commitment), says: Uint8Array.from(says), value: secret === undefined
      ? crypto.getRandomValues(new Uint8Array(VALUE_BYTES)) : sha256Sync(encodeKernelCbor([ANSWER, topic, commitment, says, secret])) }
  }

  /** Takes what the asker committed to, and nothing that differs from it. */
  check(opening: NumberOpening): { readonly heard: Uint8Array; readonly number: string } {
    if (!isValue(opening.value) || !(opening.says instanceof Uint8Array)) throw new NumberError('NUMBER_INVALID', 'the opening has another form')
    if (!equalBytes(commitmentTo(this.#topic, opening), this.answer.commitment)) throw new NumberError('NUMBER_CHANGED', 'it opens to something else than it committed to')
    return { heard: opening.says, number: digits(this.#topic, opening, this.answer) }
  }
}

/** What an answering device remembers of earlier requests: a thing to store, so that opening the page anew gives nobody another guess. */
export interface NumberHistory {
  /** Commitments that were answered (hex). */
  readonly used: readonly string[]
  /** The one a person hasn't compared yet. */
  readonly open: string | null
  /** Those a person found the same on both. */
  readonly same: readonly string[]
  /** Exchanges in a row that broke off before a person had compared. */
  readonly broken: number
  /** A person saw two different numbers: somebody may be in between. */
  readonly mismatch: boolean
}
export const NO_NUMBERS: NumberHistory = { used: [], open: null, same: [], broken: 0, mismatch: false }
/** So many exchanges may break off in a row. Then only a link or a picture code goes. */
export const MAX_BROKEN_NUMBERS = 2
const MAX_USED = 256

/** The requests a device answers, one after another. Each counts as broken off until a person says what they saw. */
export class NumberAttempts {
  #history: NumberHistory

  constructor(readonly topic: string, history: NumberHistory = NO_NUMBERS, readonly keep: (history: NumberHistory) => void = () => undefined) { this.#history = history }

  get history(): NumberHistory { return this.#history }
  /** Whether numbers are over here, and the person is offered the link or the picture code. */
  get linkOnly(): boolean { return this.#history.mismatch || this.#history.broken >= MAX_BROKEN_NUMBERS }

  /**
   * Answers a request that the person began on the other device. One that is still open ends with it, unseen. With a `secret` of the device
   * (`NumberAnswerer`) the request that is open, or was compared, can be taken up again: its answer is the one given before.
   */
  answer(says: Uint8Array, request: NumberCommitment, secret?: Uint8Array): NumberAnswerer {
    const next = new NumberAnswerer(this.topic, says, request, secret), name = bytesToHex(request.commitment), { used, open, broken, mismatch } = this.#history
    if (secret !== undefined && !mismatch && (name === open || this.foundSame(request))) return next
    if (this.linkOnly) throw new NumberError('NUMBER_LINK_ONLY', 'somebody may be in between: use the link or the picture code')
    if (used.includes(name)) throw new NumberError('NUMBER_USED', 'this request was answered before')
    this.#keep({ ...this.#history, used: [...used, name].slice(-MAX_USED), open: name, broken: broken + 1 })
    return next
  }

  /** The person compared the two numbers. */
  compared(attempt: NumberAnswerer, same: boolean): void {
    const name = bytesToHex(attempt.answer.commitment)
    if (this.#history.open !== name) throw new NumberError('NUMBER_USED', 'this request is over')
    this.#keep({ ...this.#history, open: null, ...(same ? { broken: 0, same: [...this.#history.same, name].slice(-MAX_USED) } : { mismatch: true }) })
  }

  /** Whether a person found the number of this request the same on both. */
  foundSame({ commitment }: NumberCommitment): boolean { return this.#history.same.includes(bytesToHex(commitment)) }

  /** The person let the device in by the link or the picture code: numbers go again from here. */
  provenOtherwise(): void { this.#keep({ ...this.#history, open: null, broken: 0, mismatch: false }) }

  #keep(history: NumberHistory): void { this.#history = history; this.keep(history) }
}
