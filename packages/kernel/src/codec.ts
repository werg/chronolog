import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'

export const MLDSA65_PUBLIC_KEY_BYTES = 1952
export const MLDSA65_SIGNATURE_BYTES = 3309
export const MLKEM768_PUBLIC_KEY_BYTES = 1184
export const HASH_HEX_RE = /^[0-9a-f]{64}$/u

/** Who may read a domain's entries: everybody (`public`), or a key group, by its name. */
export type FactLabel = string

export interface UnifiedDerivationInputPublic {
  readonly name: string
  readonly ref: string
}

export interface UnifiedDerivationInputSalted {
  readonly name: string
  readonly salted: string
  readonly sealed: string
  readonly group: string
  readonly epoch: number
}

export type UnifiedDerivationInput = UnifiedDerivationInputPublic | UnifiedDerivationInputSalted

/** What a derivation is: its pinned function, inputs, parameters and limits. */
export interface DerivationRecord {
  readonly format: 'chronolog-drv/v2'
  readonly profile: 'quickjs-inline' | 'wasi-cas-v1' | 'wasi-proc-v3' | 'riscv-linux-v1' | 'wasm-continuation-v1' | 'external'
  readonly fn: string
  readonly inputs: readonly UnifiedDerivationInput[]
  readonly params: Readonly<Record<string, unknown>>
  readonly limits: {
    readonly maxMemoryBytes: number
    readonly maxFuel: number
  }
}

export class KernelCodecError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`)
    this.name = 'KernelCodecError'
  }
}

export function computeDerivationHash(record: DerivationRecord): string {
  if (record.format !== 'chronolog-drv/v2' || typeof record.fn !== 'string' || record.fn.length === 0) {
    throw new KernelCodecError('CODEC_INVALID_DERIVATION', 'Invalid chronolog-drv/v2 record')
  }
  const sortedInputs = [...record.inputs].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  return bytesToHex(sha256Sync(encodeKernelCbor({
    format: 'chronolog-drv/v2',
    profile: record.profile,
    fn: record.fn,
    inputs: sortedInputs,
    params: record.params,
    limits: record.limits,
  })))
}

export { bytesToHex, hexToBytes }
