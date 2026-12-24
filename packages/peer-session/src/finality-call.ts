/**
 * The finality verifier call in bytes (docs/SOVEREIGN_DOMAINS.md §3): what the runtime hands a
 * pinned verifier program and what it answers. The layout is specified in
 * `rust/core/finality-verifiers/src/lib.rs`; every verifier shares this envelope and puts its own
 * state, evidence, context and decision extra inside it.
 *
 * Times are integers; -Infinity and +Infinity travel as `i64::MIN` and `i64::MAX`. Ids are 32
 * bytes (64 lowercase hex characters here).
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'

export const I64_MIN = -(2n ** 63n)
export const I64_MAX = 2n ** 63n - 1n
/** The u64 that stands for "none" (`ByteWriter.u64`). */
export const U64_MAX = 0xffff_ffff_ffff_ffffn
const HEX32 = /^[0-9a-f]{64}$/u

/** A growable little-endian byte writer. */
export class ByteWriter {
  #buf = new Uint8Array(256)
  #view = new DataView(this.#buf.buffer)
  #len = 0

  #room(n: number): void {
    if (this.#len + n <= this.#buf.length) return
    let size = this.#buf.length * 2
    while (size < this.#len + n) size *= 2
    const next = new Uint8Array(size)
    next.set(this.#buf.subarray(0, this.#len))
    this.#buf = next
    this.#view = new DataView(next.buffer)
  }

  u8(v: number): this { this.#room(1); this.#buf[this.#len++] = v; return this }
  u32(v: number): this {
    if (!Number.isSafeInteger(v) || v < 0 || v > 0xffff_ffff) throw new Error('FINALITY_CALL_INVALID: u32')
    this.#room(4); this.#view.setUint32(this.#len, v, true); this.#len += 4; return this
  }
  /** A u64 below 2^53 (a weight or a weight quorum), or `U64_MAX` for "none". */
  u64(v: number | typeof U64_MAX): this {
    const b = v === U64_MAX ? U64_MAX : Number.isSafeInteger(v) && v >= 0 ? BigInt(v) : null
    if (b === null) throw new Error('FINALITY_CALL_INVALID: u64')
    this.#room(8); this.#view.setBigUint64(this.#len, b, true); this.#len += 8; return this
  }
  /** A time: an integer, or ±Infinity. */
  time(v: number): this {
    let b: bigint
    if (v === Number.NEGATIVE_INFINITY) b = I64_MIN
    else if (v === Number.POSITIVE_INFINITY) b = I64_MAX
    else if (Number.isSafeInteger(v)) b = BigInt(v)
    else throw new Error(`FINALITY_CALL_INVALID: time ${v}`)
    this.#room(8); this.#view.setBigInt64(this.#len, b, true); this.#len += 8; return this
  }
  id(hex: string): this {
    if (!HEX32.test(hex)) throw new Error('FINALITY_CALL_INVALID: id')
    this.#room(32); this.#buf.set(hexToBytes(hex), this.#len); this.#len += 32; return this
  }
  raw(bytes: Uint8Array): this { this.#room(bytes.length); this.#buf.set(bytes, this.#len); this.#len += bytes.length; return this }
  bytes(bytes: Uint8Array): this { return this.u32(bytes.length).raw(bytes) }
  done(): Uint8Array { return this.#buf.slice(0, this.#len) }
}

/** A little-endian byte reader that throws `FINALITY_OUTPUT_INVALID` past its end. */
export class ByteReader {
  readonly #bytes: Uint8Array
  readonly #view: DataView
  #at = 0

  constructor(bytes: Uint8Array) {
    this.#bytes = bytes
    this.#view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  }

  #take(n: number): number {
    if (this.#at + n > this.#bytes.length) throw new Error('FINALITY_OUTPUT_INVALID: truncated')
    const at = this.#at
    this.#at += n
    return at
  }
  u8(): number { return this.#bytes[this.#take(1)]! }
  u32(): number { return this.#view.getUint32(this.#take(4), true) }
  time(): number {
    const v = this.#view.getBigInt64(this.#take(8), true)
    if (v === I64_MIN) return Number.NEGATIVE_INFINITY
    if (v === I64_MAX) return Number.POSITIVE_INFINITY
    const n = Number(v)
    if (!Number.isSafeInteger(n)) throw new Error('FINALITY_OUTPUT_INVALID: time')
    return n
  }
  id(): string { const at = this.#take(32); return bytesToHex(this.#bytes.subarray(at, at + 32)) }
  bytes(): Uint8Array { const n = this.u32(); const at = this.#take(n); return this.#bytes.slice(at, at + n) }
  count(min: number): number {
    const n = this.u32()
    if (n * min > this.#bytes.length - this.#at) throw new Error('FINALITY_OUTPUT_INVALID: count')
    return n
  }
  done(): void { if (this.#at !== this.#bytes.length) throw new Error('FINALITY_OUTPUT_INVALID: trailing bytes') }
}

/** A held fact as a verifier sees it: id, author time (shown), every id it is known by. */
export interface VerifierHeldFact {
  readonly id: string
  readonly t: number
  readonly aliases: readonly string[]
}

export interface VerifierCallBytes {
  readonly state: Uint8Array
  /** One evidence item, or null (an evaluation without evidence). */
  readonly evidence: Uint8Array | null
  /** Whether to decide (the last call of an evidence batch, or an evaluation). */
  readonly decide: boolean
  readonly context: Uint8Array
  readonly ceiling: number
  readonly held: readonly VerifierHeldFact[]
  /** The held facts not decided yet, ascending. */
  readonly proposal: readonly string[]
  /** `settled-sequence` verifiers: judge the evidence alone, whatever the state (it decides nothing). */
  readonly check?: boolean
}

export function encodeVerifierCall(call: VerifierCallBytes): Uint8Array {
  const w = new ByteWriter().u8(1).u8((call.evidence !== null ? 1 : 0) | (call.decide ? 2 : 0) | (call.check === true ? 4 : 0))
  w.bytes(call.state).bytes(call.evidence ?? new Uint8Array()).bytes(call.context).time(call.ceiling)
  w.u32(call.held.length)
  for (const f of call.held) {
    w.id(f.id).time(f.t).u32(f.aliases.length)
    for (const a of f.aliases) w.id(a)
  }
  w.u32(call.proposal.length)
  for (const id of call.proposal) w.id(id)
  return w.done()
}

/** A verifier's decision about its proposal (the generic part every verifier answers). */
export interface VerifierDecision {
  /** Final through this author time; null while nothing is. */
  readonly finalThroughMs: number | null
  readonly accepted: readonly string[]
  readonly refused: readonly string[]
  /** A fact no evidence names, dated after this, is undecided and moves no cut. */
  readonly quietAboveMs: number
  /** The verifier's own extra answer (anchor-quorum: the signers waited on). */
  readonly extra: Uint8Array
}

export interface VerifierOutputBytes {
  readonly state: Uint8Array
  readonly decision: VerifierDecision | null
}

export function decodeVerifierOutput(bytes: Uint8Array): VerifierOutputBytes {
  const r = new ByteReader(bytes)
  const state = r.bytes()
  const decided = r.u8()
  if (decided === 0) { r.done(); return { state, decision: null } }
  if (decided !== 1) throw new Error('FINALITY_OUTPUT_INVALID: decided flag')
  const cut = r.time()
  const ids = (): string[] => { const n = r.count(32); const out: string[] = []; for (let i = 0; i < n; i++) out.push(r.id()); return out }
  const accepted = ids()
  const refused = ids()
  const quietAboveMs = r.time()
  const extra = r.bytes()
  r.done()
  return { state, decision: { finalThroughMs: Number.isFinite(cut) ? cut : null, accepted, refused, quietAboveMs, extra } }
}

export function encodeVerifierOutput(out: VerifierOutputBytes): Uint8Array {
  const w = new ByteWriter().bytes(out.state)
  const d = out.decision
  if (d === null) return w.u8(0).done()
  w.u8(1).time(d.finalThroughMs ?? Number.NEGATIVE_INFINITY)
  for (const ids of [d.accepted, d.refused]) {
    w.u32(ids.length)
    for (const id of [...ids].sort()) w.id(id)
  }
  return w.time(d.quietAboveMs).bytes(d.extra).done()
}
