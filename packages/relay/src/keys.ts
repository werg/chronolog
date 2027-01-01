import { MLKEM_PUBLIC_KEY_BYTES, MLKEM_SEED_BYTES, generateMlKemKeyPair } from '@chronolog/crypto'
import { concatBytes, digest, equalBytes, utf8 } from './bytes.js'
import { epochAt, epochKeyId, firstLiveEpoch, isLiveEpoch } from './epoch.js'
import { RelayError } from './problem.js'

const DOMAIN = utf8('chronolog/relay-key/v1\n')
/** ML-DSA-65 (FIPS 204). */
const SIGNER_BYTES = 1952, SIGNATURE_BYTES = 3309

/**
 * ML-DSA-65 comes from whoever uses this: `signMLDSA65Sync` and `verifyMLDSA65Sync` of `@chronolog/crypto` do it, and workerd, which compiles no WebAssembly
 * at run time, and a page have a copy of it already.
 */
export interface StatementSigner {
  readonly publicKey: Uint8Array
  readonly sign: (message: Uint8Array) => Uint8Array | Promise<Uint8Array>
}
export type VerifyStatement = (publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array) => boolean | Promise<boolean>

/** A gateway's word: this is my key for this day. It has nothing in it that could differ from one reader to the next but the key. */
export interface EpochKey { readonly gateway: string; readonly epoch: number; readonly publicKey: Uint8Array }
/** What a reader brings along. `signer`: the SHA-256 of the gateway's signing key, in hex. */
export interface ExpectedKey { readonly gateway: string; readonly signer: string; readonly epoch: number; readonly verify: VerifyStatement }

/** What is signed. The address stands last, so each part has one place. */
function signedPart(epoch: number, publicKey: Uint8Array, gateway: string): Uint8Array {
  return concatBytes(DOMAIN, Uint8Array.of(epoch >>> 24, epoch >>> 16 & 0xff, epoch >>> 8 & 0xff, epoch & 0xff), publicKey, utf8(gateway))
}

/** Signing key, signature, KEM key. Day and address are those the reader asked for, and the signature covers them. */
async function writeEpochKey({ gateway, epoch, publicKey }: EpochKey, signer: StatementSigner): Promise<Uint8Array> {
  return concatBytes(signer.publicKey, await signer.sign(signedPart(epoch, publicKey, gateway)), publicKey)
}

/** Reads and checks a statement. */
export async function readEpochKey(bytes: Uint8Array, { gateway, signer, epoch, verify }: ExpectedKey): Promise<EpochKey> {
  const invalid = (cause?: unknown) => new RelayError('RELAY_KEYS_INVALID', `no valid key of ${gateway} for day ${epoch}`, { cause })
  if (bytes.length !== SIGNER_BYTES + SIGNATURE_BYTES + MLKEM_PUBLIC_KEY_BYTES) throw invalid()
  const by = bytes.slice(0, SIGNER_BYTES), signature = bytes.slice(SIGNER_BYTES, SIGNER_BYTES + SIGNATURE_BYTES), publicKey = bytes.slice(SIGNER_BYTES + SIGNATURE_BYTES)
  let isValid: boolean
  try { isValid = await digest(by) === signer && await verify(by, signedPart(epoch, publicKey, gateway), signature) } catch (cause) { throw invalid(cause) }
  if (!isValid) throw invalid()
  return { gateway, epoch, publicKey }
}

/** Every statement must name the same key. Two that are signed and differ are the proof that the gateway marks its readers. */
export async function agreedEpochKey(statements: readonly Uint8Array[], expected: ExpectedKey): Promise<EpochKey> {
  const keys = await Promise.all(statements.map(bytes => readEpochKey(bytes, expected)))
  const other = keys.findIndex(key => !equalBytes(key.publicKey, keys[0]!.publicKey))
  if (other > 0) throw new RelayError('RELAY_KEYS_DIFFER', `${expected.gateway} signed two keys for day ${expected.epoch}`, { evidence: [statements[0]!, statements[other]!] })
  return keys[0]!
}

/** Where a gateway keeps its secret keys. All instances of one gateway share it. */
export interface KeyStore {
  get(epoch: number): Promise<Uint8Array | null>
  /** Keeps `value` unless the day has one, in one step, and gives back what stands then. */
  putIfAbsent(epoch: number, value: Uint8Array): Promise<Uint8Array>
  /** Deletes for good every day before `epoch`: what was sealed to those keys can't be opened afterwards. */
  deleteBefore(epoch: number): Promise<void>
}

/** For one process. After a restart the day gets another key, which looks like marking its readers: use a lasting store. */
export function memoryKeyStore(): KeyStore {
  const kept = new Map<number, Uint8Array>()
  return {
    get: async epoch => kept.get(epoch) ?? null,
    putIfAbsent: async (epoch, value) => { if (!kept.has(epoch)) kept.set(epoch, value); return kept.get(epoch)! },
    deleteBefore: async epoch => { for (const [of, value] of kept) if (of < epoch) { value.fill(0); kept.delete(of) } },
  }
}

interface KeptKey { readonly secretKey: Uint8Array; readonly statement: Uint8Array }

export interface GatewayKeysOptions {
  /** The gateway's address, which the statements name. */
  readonly gateway: string
  readonly signer: StatementSigner
  readonly store: KeyStore
  readonly now?: () => number
}

/** A gateway's keys: one a day, made when first needed, signed, and deleted soon after the day. */
export class GatewayKeys {
  /** Finished ones alone: in a Worker one request must not wait for what another has asked. Two that make a key at once both get the one the store kept. */
  readonly #keys = new Map<number, KeptKey>()
  readonly #now: () => number
  #cleared = -1
  readonly options: GatewayKeysOptions
  constructor(options: GatewayKeysOptions) {
    this.options = options
    this.#now = options.now ?? Date.now
  }

  /** Call it from a timer, every few minutes: a gateway that nobody asks would otherwise keep old keys. */
  async tend(): Promise<void> {
    await this.#clear()
    await this.#key(epochAt(this.#now()) + 1)
  }

  /** The signed statement for a day, or null where the day is over or too far off. */
  async statement(epoch: number): Promise<Uint8Array | null> {
    await this.#clear()
    return isLiveEpoch(epoch, this.#now()) ? (await this.#key(epoch)).statement : null
  }

  async secretKey(keyId: number): Promise<Uint8Array | null> {
    await this.#clear()
    const now = this.#now(), today = epochAt(now)
    for (const epoch of [today, today - 1, today + 1]) if (epochKeyId(epoch) === keyId && isLiveEpoch(epoch, now)) return (await this.#key(epoch)).secretKey
    return null
  }

  async #clear(): Promise<void> {
    const first = firstLiveEpoch(this.#now())
    if (first === this.#cleared) return
    for (const [epoch, key] of this.#keys) if (epoch < first) { this.#keys.delete(epoch); key.secretKey.fill(0) }
    await this.options.store.deleteBefore(first)
    this.#cleared = first
  }

  async #key(epoch: number): Promise<KeptKey> {
    const held = this.#keys.get(epoch)
    if (held) return held
    const key = await this.#load(epoch)
    this.#keys.set(epoch, key)
    return key
  }

  async #load(epoch: number): Promise<KeptKey> {
    const { gateway, signer, store } = this.options
    let kept = await store.get(epoch)
    if (!kept) {
      const pair = generateMlKemKeyPair()
      const statement = await writeEpochKey({ gateway, epoch, publicKey: pair.publicKey }, signer)
      kept = await store.putIfAbsent(epoch, concatBytes(pair.secretKey, statement))
      pair.secretKey.fill(0)
    }
    if (kept.length !== MLKEM_SEED_BYTES + SIGNER_BYTES + SIGNATURE_BYTES + MLKEM_PUBLIC_KEY_BYTES) throw new Error(`RELAY_KEY_STORE_INVALID: day ${epoch} holds ${kept.length} bytes`)
    return { secretKey: kept.slice(0, MLKEM_SEED_BYTES), statement: kept.slice(MLKEM_SEED_BYTES) }
  }
}
