/**
 * The records of docs/HOMOMORPHIC.md §11.1 and the rows of §12.3. Each name is a codec and the type of its value, which has no `v`:
 *
 * ```ts
 * const bytes = encode(HeCheck, { epoch: 7n, seat: 2, seen })
 * const check: HeCheck = decode(HeCheck, bytes)
 * ```
 *
 * What a reader cannot know from the bytes is for whoever knows the epoch: that a seat is below its `n`, a rank one of the seat's, a window below
 * `W`. Of ciphertexts, public keys and relinearisation keys only the frame is read here; whether each residue is canonical `he.wasm` checks, whenever one is used.
 */
import { anyBytes, b32, bstr, checked, type Codec, contentName, decode, decodeValue, either, HeFormatError, inBytes, int, kinds, list, map, nullable, oneOf, type Of, optional, pair, record, rising, text, u64, uint } from './codec.js'
import { type CborValue, encodeCanonicalCbor } from '@chronolog/canonical'

const DAY = 86_400_000
const none = (why: string): never => { throw new HeFormatError(why) }
/** What a set of parameters (§4.5) says about sizes. */
export const SETS = {
  B12: { n: 4096, primes: 4, bits: 26, decryptsAt: 4 },
  B13: { n: 8192, primes: 5, bits: 30, decryptsAt: 3 },
} as const
export type HeSet = keyof typeof SETS
const SUBSETS = [4, 21, 120, 715]
const L10_Q = 67_104_769

const set = oneOf('B12', 'B13')
const seat = uint(12)
const rank = uint(714)
/** `[[rank, 32 bytes]]`. */
const ranked = rising(pair(rank, b32), ([r]) => r)
const ranks = rising(rank, r => r)
const window = uint(DAY - 1)
/** A box of §5.3 with 1 to 715 seeds. */
const box = checked(bstr(1152, 1120 + 32 * 715), b => b.length % 32 === 0, 'the length of a box')
const windowMs = checked(uint(DAY, 1), ms => DAY % ms === 0, 'the length of a window')
const modulus = checked(uint(2 ** 32), t => t === 2 ** 16 || t === 2 ** 24 || t === 2 ** 32, 'a plaintext modulus')

/** `count` values of 26 bits, each below L10's prime. */
const residues = (count: number): Codec<Uint8Array> => checked(bstr(count * 26 / 8), b => {
  let held = 0, bits = 0
  for (const byte of b) {
    held += byte * 2 ** bits
    bits += 8
    if (bits < 26) continue
    if (held % 2 ** 26 >= L10_Q) return false
    held = Math.floor(held / 2 ** 26)
    bits -= 26
  }
  return true
}, 'a residue')

// An epoch and its ceremony

/** The check of FIPS 203 §7.2: each of the 768 numbers of 12 bits is below 3329. */
const encapsulationKey = checked(bstr(1184), ek => {
  for (let i = 0; i < 1152; i += 3) if ((ek[i]! | (ek[i + 1]! & 15) << 8) >= 3329 || (ek[i + 1]! >> 4 | ek[i + 2]! << 4) >= 3329) return false
  return true
}, 'an encapsulation key')
export const HeEpoch = record({
  number: u64(), eid: b32, f: uint(4, 1), seats: rising(map({ id: b32, ek: encapsulationKey }), s => s.id),
  startDay: u64(), days: uint(undefined, 1), tailDays: uint(), beginsMs: u64(), turnMs: uint(undefined, 60_000),
}, e => e.seats.length === 3 * e.f + 1 && e.beginsMs <= e.startDay * BigInt(DAY))
export type HeEpoch = Of<typeof HeEpoch>
export const HeConfig = record({
  epochs: rising(HeEpoch, e => e.number, 0), windows: list(map({ domain: text, windowMs })),
}, ({ epochs, windows }) => {
  const days = epochs.toSorted((a, b) => a.startDay < b.startDay ? -1 : 1)
  return new Set(windows.map(w => w.domain)).size === windows.length && days.every((e, i) => i === 0 || days[i - 1]!.startDay + BigInt(days[i - 1]!.days) <= e.startDay)
})
export type HeConfig = Of<typeof HeConfig>

export const HeDeal = record({ epoch: u64(), seat, deal: uint(), commits: ranked, boxes: rising(pair(seat, box), ([to]) => to) })
export type HeDeal = Of<typeof HeDeal>
export const HeCheck = record({ epoch: u64(), seat, seen: b32 })
export type HeCheck = Of<typeof HeCheck>
export const HeComplain = record({ epoch: u64(), seat, dealer: seat, deal: uint() })
export type HeComplain = Of<typeof HeComplain>
export const HeOpen = record({ epoch: u64(), dealer: seat, deal: uint(), to: seat, coins: b32, box })
export type HeOpen = Of<typeof HeOpen>
export const HePass = record({ epoch: u64(), seat, dealer: seat, on: either('ranks', map({ ranks }), map({ deal: uint(), to: seat })) })
export type HePass = Of<typeof HePass>
export const HeLack = record({ epoch: u64(), seat, ranks })
export type HeLack = Of<typeof HeLack>
export const HeHand = record({ epoch: u64(), seat, to: seat, ranks, box })
export type HeHand = Of<typeof HeHand>

// What programs ask, as rows of their own state

export const Scope = map({ domain: b32, topic: text, program: b32 })
export type Scope = Of<typeof Scope>
export const KeyRequest = record({
  eid: b32, set, scope: Scope, nonce: b32, dmax: uint(2 ** 24, 1), jobs: uint(undefined, 1), life: u64(1n, 30n * BigInt(DAY)), minContributions: uint(undefined, 1),
})
export type KeyRequest = Of<typeof KeyRequest>
export const LabelRequest = record({
  eid: b32, scope: Scope, label: bstr(1, 64),
  cond: kinds({ row: map({ kind: oneOf('row'), topic: text, path: anyBytes, digest: b32 }), final: map({ kind: oneOf('final'), domain: b32, at: u64() }) }),
})
export type LabelRequest = Of<typeof LabelRequest>

/** What a contributor's plaintext has to satisfy (§9.3). */
export const Predicate = kinds({
  range: record({ kind: oneOf('range'), lo: int(-32768, 32767), hi: int(-32768, 32767), count: uint(65535, 1) }, p => p.lo <= p.hi),
  choose: record({ kind: oneOf('choose'), k: uint(65535, 1), w: uint(32767, 1), least: uint(65535), most: uint(65535, 1) }, p => p.least <= p.most && p.most <= p.k),
  monotone: record({
    kind: oneOf('monotone'), levels: uint(65535, 1), limbs: uint(32, 1), bits: uint(15, 1), most: uint(), first: u64(), step: u64(), scale: u64(1n), budget: u64(),
  }, p => p.limbs * p.bits <= 32),
  square: record({ kind: oneOf('square'), bits: uint(31, 1), limbs: uint(31, 1) }, p => p.limbs <= p.bits && Math.ceil(p.bits / p.limbs) <= 15),
})
export type Predicate = Of<typeof Predicate>
export const Contribution = record({ ctx: b32, ctid: b32, pred: inBytes(Predicate), cas: contentName, proof: contentName })
export type Contribution = Of<typeof Contribution>

export const Plaintext = record({ set, t: modulus, coeffs: anyBytes }, ({ set, t, coeffs }) => {
  if (coeffs.length !== 4 * SETS[set].n) return false
  const view = new DataView(coeffs.buffer, coeffs.byteOffset, coeffs.length)
  for (let at = 0; at < coeffs.length; at += 4) if (view.getInt32(at, true) < -t / 2 || view.getInt32(at, true) >= t / 2) return false
  return true
})
export type Plaintext = Of<typeof Plaintext>

/** One operation of a circuit: its name, the register that it writes, and its arguments (§10.1). */
export type JobOp =
  | readonly ['sum', dst: number]
  | readonly ['input', dst: number, index: number]
  | readonly ['add' | 'sub' | 'mul', dst: number, a: number, b: number]
  | readonly ['scale', dst: number, a: number, k: number]
  /** The bytes of a `Plaintext`, or the name of content that has them. */
  | readonly ['pmul', dst: number, a: number, plaintext: Uint8Array | string]
  | readonly ['drop', dst: number, a: number, count: number]
const register = uint(65535)
const plaintext: Codec<Uint8Array | string> = {
  put: v => typeof v === 'string' ? contentName.put(v) : (decode(Plaintext, v), v),
  take: v => v instanceof Uint8Array ? (decode(Plaintext, v), v) : contentName.take(v),
}
const ARGS: Readonly<Record<JobOp[0], readonly Codec<unknown>[]>> = {
  sum: [], input: [uint()], add: [register, register], sub: [register, register], mul: [register, register],
  scale: [register, int(-32768, 32768)], pmul: [register, plaintext], drop: [register, uint(255)],
}
const argsOf = (name: unknown, count: number): readonly Codec<unknown>[] => {
  const args = typeof name === 'string' && Object.hasOwn(ARGS, name) ? [register, ...ARGS[name as JobOp[0]]] : []
  if (args.length === 0 || args.length !== count) throw new HeFormatError('an operation that is not known')
  return args
}
const jobOp: Codec<JobOp> = {
  put: ([name, ...args]) => [name, ...argsOf(name, args.length).map((codec, i) => codec.put(args[i]))],
  take(value) {
    const [name, ...args] = Array.isArray(value) ? value as readonly CborValue[] : []
    return [name, ...argsOf(name, args.length).map((codec, i) => codec.take(args[i]!))] as unknown as JobOp
  },
}
const places = (n: number): Codec<readonly number[]> => rising(uint(n - 1), j => j)
const source: Codec<number | 'each'> = { put: v => v === 'each' ? v : register.put(v), take: v => v === 'each' ? v : register.take(v) }
/** How the step after a prefix begins: bytes or a text, and not empty. */
const begins: Codec<Uint8Array | string> = {
  put: v => v.length > 0 ? v : none('an empty beginning'),
  take: v => (v instanceof Uint8Array || typeof v === 'string') && v.length > 0 ? v : none('the beginning of a step'),
}
export const JobInputs = either('prefix', map({ prefix: anyBytes, begins: optional(begins) }), map({ list: list(anyBytes) }))
export type JobInputs = Of<typeof JobInputs>
export const Job = record({
  kid: b32, inputs: JobInputs, circuit: list(jobOp),
  // Which set it is only the key says, so here the largest counts
  outputs: list(pair(source, places(SETS.B13.n)), 1),
})
export type Job = Of<typeof Job>

// What seats and members post

export const HeSeen = record({ seat, kind: oneOf('key', 'label', 'job'), domain: text, topic: text, path: anyBytes, row: anyBytes })
export type HeSeen = Of<typeof HeSeen>
const subsetKind = oneOf('lk-part', 'bgv-part', 'rkg1', 'rkg2', 'reseal')
export type SubsetKind = Of<typeof subsetKind>
export const HeSubsetMsg = record({ kind: subsetKind, ref: b32, seat, items: ranked, content: contentName })
export type HeSubsetMsg = Of<typeof HeSubsetMsg>
const confirmKind = oneOf('lk', 'bgv', 'rkg1', 'rlk')
export type ConfirmKind = Of<typeof confirmKind>
export const HeConfirm = record({ kind: confirmKind, ref: b32, seat, digest: b32, content: contentName })
export type HeConfirm = Of<typeof HeConfirm>
export const HeDayRoot = record({ epoch: u64(), seat, domain: b32, windowMs, day: u64(), root: b32 })
export type HeDayRoot = Of<typeof HeDayRoot>
/** `windowMs`: the length that the window was sealed under, which the config may not say any more. */
export const HeWant = record({ domain: b32, windowMs, day: u64(), window }, w => w.window < DAY / w.windowMs)
export type HeWant = Of<typeof HeWant>
export const HeReveal = record({ seat, labels: rising(pair(b32, ranked), ([lid]) => lid) })
export type HeReveal = Of<typeof HeReveal>
export const LkemCt = record({ lid: b32, c1: residues(1024), c0: residues(256) })
export type LkemCt = Of<typeof LkemCt>
export const HeUnseal = record({ kems: list(LkemCt, 1, 8) })
export type HeUnseal = Of<typeof HeUnseal>

/** One bit for each input, filled up with zeros to whole bytes, and just `included` of them are 1. */
function bitsFit({ inputs, included, bits }: { readonly inputs: number; readonly included: number; readonly bits: Uint8Array }): boolean {
  let ones = 0
  for (let byte of bits) for (; byte > 0; byte >>= 1) ones += byte & 1
  return inputs >= 1 && inputs <= 16_384 && bits.length === Math.ceil(inputs / 8) && (inputs % 8 === 0 || bits.at(-1)! >> inputs % 8 === 0) && ones === included
}
export const HeHeader = record({
  job: b32, seat, header: b32, content: contentName, inputs: uint(), included: uint(), bits: anyBytes, coefficients: uint(16_384, 1),
}, bitsFit)
export type HeHeader = Of<typeof HeHeader>
export const HeRefuse = record({ job: b32, seat })
export type HeRefuse = Of<typeof HeRefuse>
export const HeShare = record({ job: b32, seat, header: b32, items: ranked, content: contentName })
export type HeShare = Of<typeof HeShare>
export const HeResult = record({ job: b32, seat, header: b32, values: list(list(int(-32768, 65535))) })
export type HeResult = Of<typeof HeResult>

/** Every entry of the `he` domain by its name. */
export const ENTRIES = {
  HeDeal, HeCheck, HeComplain, HeOpen, HePass, HeLack, HeHand, HeSeen, HeSubsetMsg, HeConfirm, HeDayRoot, HeWant, HeReveal, HeUnseal, HeHeader, HeRefuse, HeShare, HeResult,
} as const
export type EntryName = keyof typeof ENTRIES
export type Entry = { readonly [K in EntryName]: { readonly name: K; readonly record: Of<(typeof ENTRIES)[K]> } }[EntryName]
/** An entry's payload: its name and its record. */
export const writeEntry = ({ name, record }: Entry): Uint8Array => encodeCanonicalCbor([name, (ENTRIES[name] as Codec<unknown>).put(record)])
export function readEntry(bytes: Uint8Array): Entry {
  const value = decodeValue(bytes)
  const [name, record] = Array.isArray(value) && value.length === 2 ? value as readonly CborValue[] : []
  if (typeof name !== 'string' || !Object.hasOwn(ENTRIES, name)) throw new HeFormatError('no entry of this domain')
  return { name, record: ENTRIES[name as EntryName].take(record!) } as Entry
}

// Cryptographic objects

export const PublicKey = record({ set, kid: b32, t: modulus, s: uint(715, 1), b: anyBytes }, k => k.b.length === SETS[k.set].n * SETS[k.set].primes * SETS[k.set].bits / 8)
export type PublicKey = Of<typeof PublicKey>
export const Ciphertext = record({ set, kid: b32, t: modulus, s: uint(715, 1), level: uint(5, 1), nu: bstr(16), c: anyBytes },
  c => c.level <= SETS[c.set].primes && c.c.length === 2 * SETS[c.set].n * c.level * SETS[c.set].bits / 8)
export type Ciphertext = Of<typeof Ciphertext>
export const SecretKey = record({ set, t: modulus, seed: b32 })
export type SecretKey = Of<typeof SecretKey>
export const SealedPayload = record({ day: u64(), window, kem: LkemCt, body: anyBytes })
export type SealedPayload = Of<typeof SealedPayload>
/** Content sealed to a label that is no window's. */
export const SealedContent = record({ kem: LkemCt, body: anyBytes })
export type SealedContent = Of<typeof SealedContent>
export const WindowOpen = record({ day: u64(), window, seeds: checked(list(b32), of => SUBSETS.includes(of.length), 'a list of seeds') })
export type WindowOpen = Of<typeof WindowOpen>
export const SealInput = record({ pk: anyBytes, m: anyBytes, seed: b32, pred: inBytes(Predicate), ctx: b32 })
export type SealInput = Of<typeof SealInput>

const HeaderOutput = map({ ctid: b32, nu: bstr(16), level: uint(4, 3), signed: uint(1), J: places(SETS.B13.n), c0: anyBytes }, o => {
  const { n, bits } = SETS[setAt(o.level)]
  return o.J.at(-1)! < n && o.c0.length === residueBytes(o.J.length, o.level, bits)
})
export type HeaderOutput = Of<typeof HeaderOutput>
export const JobHeader = record({ job: b32, kid: b32, inputs: uint(), included: uint(), inputsDigest: b32, bits: anyBytes, outputs: list(HeaderOutput, 1) }, bitsFit)
export type JobHeader = Of<typeof JobHeader>
/** The set whose ciphertexts are decrypted at this level. A header does not name it otherwise. */
export function setAt(level: number): HeSet { return level === SETS.B12.decryptsAt ? 'B12' : 'B13' }
/** How long the residues of one output are, of `count` coefficients (§11.2). */
export function residueBytes(count: number, level: number, bits: number): number { return Math.ceil(count * level * bits / 8) }

// The rows that others read (§12.3), by table. Their values have no `v`

const why = oneOf('scope', 'ended', 'bound', 'job', 'few', 'budget')
export const ROWS = {
  epoch: map({ eid: b32, f: uint(4, 1), n: uint(13, 4), startDay: u64(), days: uint(), tailDays: uint() }),
  failed: map({ why: oneOf('convicted', 'dealers') }),
  convicted: map({ dealer: seat, deal: uint(), to: seat }),
  root: map({ root: b32 }),
  key: map({ pkid: b32, cas: contentName, endsMs: u64(), rlk: optional(contentName) }),
  label: kinds({
    named: map({ kind: oneOf('named'), eid: b32, pkid: b32, cas: contentName, open: optional(b32) }),
    window: map({ kind: oneOf('window'), eid: b32, domain: b32, day: u64(), window, windowMs, endsMs: u64(), open: optional(b32) }),
  }),
  open: map({ lid: b32, key: nullable(b32) }),
  result: map({ kid: b32, header: b32, inputs: uint(), included: uint(), bits: anyBytes, count: uint() }, bitsFit),
  values: list(int(-32768, 65535), 0, 1024),
  refused: map({ why }),
  dissent: b32,
} as const
export type Rows = { readonly [K in keyof typeof ROWS]: Of<(typeof ROWS)[K]> }

/** The values of a result, one list for each output, from its rows `values` in their order. `lengths`: how many coefficients each output has. */
export function resultValues(rows: readonly Rows['values'][], lengths: readonly number[]): readonly (readonly number[])[] {
  const all = rows.flat()
  if (all.length !== lengths.reduce((a, b) => a + b, 0)) throw new HeFormatError('a result with values missing')
  let at = 0
  return lengths.map(length => all.slice(at, at += length))
}

// Matching (§10.4). Whether a shape is taken, with its flood, `he.wasm` decides (`matchBounds`); here only the ranges of each field

export const MatchShape = record({ t: modulus, d: uint(4096, 1), blocks: uint(4096, 1), most: uint(2 ** 31, 1), queryMost: uint(2 ** 31, 1) })
export type MatchShape = Of<typeof MatchShape>
export const MatchTally = record({ period: u64(), used: uint() })
export type MatchTally = Of<typeof MatchTally>
