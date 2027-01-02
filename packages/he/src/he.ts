/** What a person's device does (docs/HOMOMORPHIC.md §15.3): its own key, sealing, opening and contributions. */
import { concatBytes, encodeCanonicalCbor, equalBytes, hostFaultIn } from '@chronolog/canonical'
import { decryptEpochPayload, encryptEpochPayload } from '@chronolog/crypto'
import { beacon, type BeaconOptions, beaconRequest, type BeaconRequestOptions, beaconWindow, type EpochBeacon, type WindowAt } from './beacon.js'
import { decode, encode, HeFormatError } from './codec.js'
import { committeeOf } from './committee.js'
import { Keyholder, type KeyholderSeat } from './keyholder.js'
import { matchAnswer, type MatchBounds, matchBounds, matchOpen, matchQuery, type Opened } from './matching.js'
import { type HeModule, loadModule } from './module.js'
import { boxId, DAY_MS, windowLabelId } from './names.js'
import { Ciphertext, type HeEpoch, type HeSet, type LabelRequest, LkemCt, type MatchShape, Plaintext, type Predicate, PublicKey, SealedContent, SealedPayload, SealInput, SETS } from './records.js'

const NONCE = 24
const randomBytes = (length: number): Uint8Array<ArrayBuffer> => globalThis.crypto.getRandomValues(new Uint8Array(length))

export type { WindowAt }
/** A label's public key. `b` is packed, as content has it. */
export interface LabelKey { readonly lid: Uint8Array; readonly b: Uint8Array; readonly pkid: Uint8Array }
/** One subset's part of a window's key, and for `f + 1` of its members the root that each posted and the way to the part below it. */
export interface PartWithProofs { readonly part: Uint8Array; readonly proofs: readonly { readonly seat: number; readonly root: Uint8Array; readonly path: readonly Uint8Array[] }[] }
export interface Sealed { readonly payload: Uint8Array; readonly aad: Uint8Array }

/** The record of a plaintext, from its first coefficients: the others are zero. */
export function plaintext(set: HeSet, t: number, coefficients: ArrayLike<number>): Uint8Array {
  const { n } = SETS[set]
  if (coefficients.length > n) throw new HeFormatError(`${set} has ${n} coefficients`)
  const coeffs = new Uint8Array(4 * n), view = new DataView(coeffs.buffer)
  for (let i = 0; i < coefficients.length; i++) view.setInt32(4 * i, coefficients[i]!, true)
  return encode(Plaintext, { set, t, coeffs })
}

/** What is authenticated beside the payload: what the caller binds it to, and the encapsulation. */
const sealedWith = (aad: Uint8Array, kem: LkemCt): Uint8Array => encodeCanonicalCbor([aad, encode(LkemCt, kem)])

export class He {
  constructor(readonly wasm: HeModule) {}

  // A person's own key

  keygen({ set, t = 65536, seed }: { readonly set: HeSet; readonly t?: number; readonly seed?: Uint8Array }): { readonly secretKey: Uint8Array; readonly publicKey: Uint8Array } {
    const { sk, pk } = this.wasm.fields<{ sk: Uint8Array; pk: Uint8Array }>('single_keygen', { set, t, seed: seed ?? randomBytes(32) })
    return { secretKey: sk, publicKey: pk }
  }
  /** **A seed is for one plaintext under one key.** Two with the same one show the difference of what they encrypt. */
  encrypt(publicKey: Uint8Array, coefficients: Int32Array, seed: Uint8Array = randomBytes(32)): Uint8Array {
    const { set, t } = decode(PublicKey, publicKey)
    return this.wasm.record('encrypt', { pk: publicKey, m: plaintext(set, t, coefficients), seed })
  }
  /** `allowed`: refuses an answer whose noise has grown beyond it. That says nothing of a server that makes answers up (§8.9). */
  decrypt(secretKey: Uint8Array, ciphertext: Uint8Array, allowed?: bigint): { readonly values: BigInt64Array; readonly noise: bigint } {
    const most = allowed === undefined ? undefined : Uint8Array.from({ length: 16 }, (_, i) => Number(allowed >> BigInt(8 * (15 - i)) & 0xffn))
    const { values, noise } = this.wasm.fields<{ values: readonly bigint[]; noise: Uint8Array }>('decrypt_single', { sk: secretKey, ct: ciphertext, allowed: most })
    return { values: BigInt64Array.from(values), noise: noise.reduce((n, byte) => n << 8n | BigInt(byte), 0n) }
  }
  add(a: Uint8Array, b: Uint8Array): Uint8Array { return this.wasm.record('add', { a, b }) }
  mulPlain(a: Uint8Array, coefficients: Int32Array): Uint8Array {
    const { set, t } = decode(Ciphertext, a)
    return this.wasm.record('mul_plain', { a, p: plaintext(set, t, coefficients) })
  }

  // Matching and scoring under one's own key (§10.4): see matching.ts

  matchBounds(shape: MatchShape): MatchBounds { return matchBounds(this.wasm, shape) }
  matchQuery(opts: Parameters<typeof matchQuery>[1]): Uint8Array { return matchQuery(this.wasm, opts) }
  matchAnswer(opts: Parameters<typeof matchAnswer>[1]): readonly Uint8Array[] { return matchAnswer(this.wasm, opts) }
  matchOpen(opts: Parameters<typeof matchOpen>[1]): readonly Opened[] { return matchOpen(this.wasm, opts) }

  // Sealing

  windowOf(epoch: HeEpoch, domain: Uint8Array, windowMs: number, timeMs: bigint): WindowAt {
    const day = timeMs / BigInt(DAY_MS), window = Math.floor(Number(timeMs % BigInt(DAY_MS)) / windowMs)
    if (day < epoch.startDay || day >= epoch.startDay + BigInt(epoch.days)) throw new RangeError('HE_EPOCH: the time lies in another epoch')
    return { domain, windowMs, day, window, lid: windowLabelId(epoch.eid, domain, windowMs, day, window) }
  }
  /** `parts`: by rank, one for every subset. Refuses one without `f + 1` roots of different members. The roots are to come from the rows `root`. */
  windowKey(epoch: HeEpoch, at: WindowAt, parts: readonly PartWithProofs[]): LabelKey {
    const { n, f } = committeeOf(epoch), { domain, windowMs, day, window, lid } = at
    return {
      lid,
      ...this.wasm.fields<{ b: Uint8Array; pkid: Uint8Array }>('window_public', {
        n, f, eid: epoch.eid, domain, windowMs, day, window, parts: parts.map(({ part, proofs }) => [part, proofs.map(({ seat, root, path }) => [seat, root, path])]),
      }),
    }
  }
  /** For a field that is sealed (§7.5). `K` is for one use. */
  encaps({ lid, b }: LabelKey): { readonly kem: Uint8Array; readonly K: Uint8Array; readonly boxId: Uint8Array } {
    const { ct, K } = this.wasm.fields<{ ct: Uint8Array; K: Uint8Array }>('lk_encaps', { lid, b, m: randomBytes(32) })
    return { kem: ct, K, boxId: boxId(ct) }
  }
  private async seal(key: LabelKey, content: Uint8Array, aad: Uint8Array): Promise<SealedContent> {
    const { kem: bytes, K } = this.encaps(key), kem = decode(LkemCt, bytes)
    const { nonce, ciphertext } = await encryptEpochPayload(K, content, sealedWith(aad, kem))
    return { kem, body: concatBytes(nonce, ciphertext) }
  }
  /** Bytes of a `SealedPayload`. `aad`: the entry's header. */
  async sealEntry(key: LabelKey, at: WindowAt, payload: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
    if (!equalBytes(key.lid, at.lid)) throw new RangeError('HE_LABEL: the key is another window\'s')
    return encode(SealedPayload, { day: at.day, window: at.window, ...await this.seal(key, payload, aad) })
  }
  /** Bytes of a `SealedContent`. */
  async sealToLabel(key: LabelKey, content: Uint8Array, aad: Uint8Array): Promise<Uint8Array> { return encode(SealedContent, await this.seal(key, content, aad)) }

  /** `K` of each encapsulation (bytes of an `LkemCt`), from the seeds of all subsets for the label, by rank. Null: it opens for nobody. */
  openKems(lid: Uint8Array, seeds: readonly Uint8Array[], kems: readonly Uint8Array[]): readonly (Uint8Array | null)[] {
    return this.wasm.list<Uint8Array | null>('lk_decaps', { lid, seeds, cts: kems })
  }
  /** What was sealed to a window. Null is void: of another window, or it does not open. That is so for everybody alike. */
  openWindow(at: WindowAt, seeds: readonly Uint8Array[], sealed: readonly Sealed[]): Promise<readonly (Uint8Array | null)[]> {
    return this.openAll(at.lid, seeds, sealed, bytes => {
      const entry = decode(SealedPayload, bytes)
      return entry.day === at.day && entry.window === at.window ? entry : null
    })
  }
  /** What was sealed to another label with `sealToLabel`. */
  openLabel(lid: Uint8Array, seeds: readonly Uint8Array[], sealed: readonly Sealed[]): Promise<readonly (Uint8Array | null)[]> {
    return this.openAll(lid, seeds, sealed, bytes => decode(SealedContent, bytes))
  }
  private async openAll(lid: Uint8Array, seeds: readonly Uint8Array[], sealed: readonly Sealed[], read: (bytes: Uint8Array) => SealedContent | null): Promise<readonly (Uint8Array | null)[]> {
    const entries = sealed.map(({ payload }) => {
      try { return read(payload) } catch (error) {
        if (error instanceof HeFormatError) return null
        throw error
      }
    })
    const keys = this.openKems(lid, seeds, entries.map(entry => entry === null ? new Uint8Array() : encode(LkemCt, entry.kem)))
    return Promise.all(entries.map(async (entry, i) => {
      const key = keys[i]
      if (entry === null || key == null || entry.body.length < NONCE) return null
      try {
        return await decryptEpochPayload(key, { nonce: entry.body.slice(0, NONCE), ciphertext: entry.body.slice(NONCE) }, sealedWith(sealed[i]!.aad, entry.kem))
      } catch (error) {
        const fault = hostFaultIn(error)
        if (fault !== null) throw fault
        return null
      }
    }))
  }
  /** The old label's seeds, from what its subsets sealed to the next one (§6.7), once that is open. */
  openResealed(next: Uint8Array, seeds: readonly Uint8Array[], sealed: readonly Uint8Array[]): readonly (Uint8Array | null)[] {
    return this.wasm.list<Uint8Array | null>('reseal_open', { lid: next, seeds, sealed })
  }

  // Epoch beacons (§6.8)

  /** Read and verify an epoch's ungrindable beacon backed by a revealed label. */
  beacon(domain: Uint8Array, epoch: HeEpoch, options: BeaconOptions): Promise<EpochBeacon> { return beacon(domain, epoch, options) }
  /** Canonical `LabelRequest` for a named epoch beacon. */
  beaconRequest(options: BeaconRequestOptions): LabelRequest { return beaconRequest(options) }
  /** Window backing a window-based epoch beacon (defaults to the closing window of `epoch`). */
  beaconWindow(epoch: HeEpoch, domain: Uint8Array, windowMs: number, at?: { readonly day: bigint; readonly window: number } | bigint): WindowAt {
    return beaconWindow(epoch, domain, windowMs, at)
  }

  // Contributions

  /**
   * A ciphertext and what has to be proved of it: that `he-seal` gives `stdout` for `stdin`. **`stdin` has the plaintext and the coins,** and stays
   * on the device. Refuses a plaintext that does not satisfy the predicate.
   */
  contribution({ publicKey, coefficients, predicate, ctx }: { readonly publicKey: Uint8Array; readonly coefficients: Int32Array; readonly predicate: Predicate; readonly ctx: Uint8Array }):
  { readonly ciphertext: Uint8Array; readonly ctid: Uint8Array; readonly run: { readonly stdin: Uint8Array; readonly stdout: Uint8Array } } {
    const { set, t } = decode(PublicKey, publicKey)
    const stdin = encode(SealInput, { pk: publicKey, m: plaintext(set, t, coefficients), seed: randomBytes(32), pred: predicate, ctx })
    const { stdout, ct } = this.wasm.fields<{ stdout: Uint8Array; ct: Uint8Array }>('seal_statement', stdin)
    return { ciphertext: ct, ctid: stdout.slice(32, 64), run: { stdin, stdout } }
  }

  /** The duties of one seat in one epoch. */
  keyholder(epoch: HeEpoch, seat: KeyholderSeat): Keyholder { return new Keyholder(this.wasm, epoch, seat) }
}

export async function loadHe(module?: WebAssembly.Module): Promise<He> { return new He(await loadModule(module)) }
