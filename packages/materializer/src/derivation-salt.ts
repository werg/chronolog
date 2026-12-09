import { bytesToHex, equalBytes, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  isSaltedDerivationInput,
  parseCasRef,
  casRef,
  type ChronologDerivationNode,
  type DerivationInput,
  type DerivationSaltedInput,
} from '@chronolog/records'

/**
 * Salting of private derivation inputs.
 *
 * `salt = HKDF-SHA256(epochKey, info = "chronolog/drv-salt/v1:<group>:<epoch>")` and
 * `salted = sha256(salt ‖ hash)`: without the epoch key, a public node's salted input confirms
 * nothing about a guessed private object. `sealed` carries the hash for members: AES-256-GCM
 * under `HKDF(epochKey, "chronolog/drv-seal/v1:<group>:<epoch>")` with the nonce `salted[0..12]`
 * (synthetic IV: deterministic, unique per hash), so every member derives the same node bytes.
 * Members open with the epoch key (reachable for old epochs through the key chain) and recheck
 * `salted`.
 */

/** Key lookup for salted inputs: the epoch key of `group` at `epoch`, or null when not held. */
export type DerivationSaltKeys = (group: string, epoch: number) => Uint8Array | null | undefined

async function hkdf(epochKey: Uint8Array, label: string, group: string, epoch: number): Promise<Uint8Array> {
  if (epochKey.byteLength !== 32) throw new Error('DRV_SALT_KEY_INVALID')
  const base = await crypto.subtle.importKey('raw', new Uint8Array(epochKey), 'HKDF', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new Uint8Array(utf8(`${label}:${group}:${epoch}`)) },
    base, 256,
  )
  return new Uint8Array(bits)
}

function saltedHash(salt: Uint8Array, hash: string): string {
  const raw = hexToBytes(hash)
  const joined = new Uint8Array(salt.byteLength + raw.byteLength)
  joined.set(salt, 0)
  joined.set(raw, salt.byteLength)
  return bytesToHex(sha256Sync(joined))
}

async function aes(epochKey: Uint8Array, group: string, epoch: number): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', new Uint8Array(await hkdf(epochKey, 'chronolog/drv-seal/v1', group, epoch)), 'AES-GCM', false, ['encrypt', 'decrypt'])
}

/** Salt and seal one private input under `(group, epoch)`'s key. */
export async function saltDerivationInput(
  name: string, ref: string, key: { readonly group: string; readonly epoch: number; readonly epochKey: Uint8Array },
): Promise<DerivationSaltedInput> {
  const hash = parseCasRef(ref)
  const salt = await hkdf(key.epochKey, 'chronolog/drv-salt/v1', key.group, key.epoch)
  const salted = saltedHash(salt, hash)
  const iv = hexToBytes(salted).slice(0, 12)
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aes(key.epochKey, key.group, key.epoch), new Uint8Array(hexToBytes(hash))))
  return { name, salted, sealed: bytesToHex(sealed), group: key.group, epoch: key.epoch }
}

/** Open a salted input: its `cas:sha256-…` ref, verified against `salted`. Throws without the key. */
export async function openSaltedDerivationInput(input: DerivationSaltedInput, keys: DerivationSaltKeys | undefined): Promise<string> {
  const epochKey = keys?.(input.group, input.epoch)
  if (epochKey === null || epochKey === undefined) throw new Error(`DRV_SALT_KEY_MISSING:${input.group}:${input.epoch}`)
  let plain: Uint8Array
  try {
    const iv = hexToBytes(input.salted).slice(0, 12)
    plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, await aes(epochKey, input.group, input.epoch), new Uint8Array(hexToBytes(input.sealed))))
  } catch { throw new Error(`DRV_SALT_OPEN_FAILED:${input.name}`) }
  if (plain.byteLength !== 32) throw new Error(`DRV_SALT_OPEN_FAILED:${input.name}`)
  const hash = bytesToHex(plain)
  const salt = await hkdf(epochKey, 'chronolog/drv-salt/v1', input.group, input.epoch)
  if (!equalBytes(hexToBytes(saltedHash(salt, hash)), hexToBytes(input.salted))) throw new Error(`DRV_SALT_MISMATCH:${input.name}`)
  return casRef(hash)
}

/** Does `ref` match a salted input (for a member checking a guess or a known object)? */
export async function saltedInputMatches(input: DerivationSaltedInput, ref: string, epochKey: Uint8Array): Promise<boolean> {
  const salt = await hkdf(epochKey, 'chronolog/drv-salt/v1', input.group, input.epoch)
  return saltedHash(salt, parseCasRef(ref)) === input.salted
}

/** Every input's ref by name, opening salted inputs with `keys`. */
export async function resolveDerivationInputs(drv: ChronologDerivationNode, keys?: DerivationSaltKeys): Promise<Readonly<Record<string, string>>> {
  const entries: Array<readonly [string, string]> = []
  for (const input of drv.inputs) {
    entries.push([input.name, isSaltedDerivationInput(input) ? await openSaltedDerivationInput(input, keys) : input.ref])
  }
  return Object.fromEntries(entries)
}

/** Input spec for `buildDerivationNode`: public, or private (salted under the given group key). */
export interface DerivationInputSpec {
  readonly name: string
  readonly ref: string
  readonly private?: { readonly group: string; readonly epoch: number; readonly epochKey: Uint8Array }
}

/** Build a node's input list, salting each private input. */
export async function derivationInputs(specs: readonly DerivationInputSpec[]): Promise<DerivationInput[]> {
  const out: DerivationInput[] = []
  for (const spec of specs) {
    out.push(spec.private === undefined ? { name: spec.name, ref: casRef(parseCasRef(spec.ref)) } : await saltDerivationInput(spec.name, spec.ref, spec.private))
  }
  return out
}
