import type { FuelMeter } from './wasm-sandbox.js'

export interface DeviceRegistryProjection {
  readonly format: 'chronolog-device-registry-projection/v2'
  readonly source: string
  readonly target: string
  readonly publicKey: string
  readonly wrapKey: string
  readonly coverage: readonly string[]
  readonly valid: boolean
}

/** Private signed replay witness is absent: only the transparent proof and public output travel. */
export interface DeviceRegistryProjectionProof {
  readonly receipt: Uint8Array
  readonly journal: Uint8Array
}

export interface DeviceRegistryProofLimits {
  /** Supply the target invocation meter to account proof verification in the same budget. */
  readonly fuel?: FuelMeter
  readonly maxMemoryBytes?: number
}

export interface DeviceRegistryProjectionRequirement {
  readonly source: string
  readonly target: string
  readonly publicKey: string
  readonly wrapKey: string
  /** Union of independently learned covered operation IDs. This is not a wall-clock freshness test. */
  readonly coverage: readonly string[]
}

/** Experimental ML-DSA guest execution is not a qualified proof backend. */
export const DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED = false
export class UnsupportedDeviceRegistryProofError extends Error {
  readonly code = 'DEVICE_PROOF_PROFILE_UNSUPPORTED'
  readonly profile = 'risc0-device-registry/v2'
  constructor() {
    super('DEVICE_PROOF_PROFILE_UNSUPPORTED: the ML-DSA device-registry proof backend is not qualified; use independently verified full replay')
    this.name = 'UnsupportedDeviceRegistryProofError'
  }
}

/** No caller-supplied bytes, receipt or static module can enable this unqualified profile. */
export function rejectDeviceRegistryProofProfile(): never {
  throw new UnsupportedDeviceRegistryProofError()
}

export interface DeviceRegistryProofVerifierOptions {
  /** Inactive experimental configuration. Supplied modules cannot enable an unqualified backend. */
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
}

/** This optional backend remains unavailable until a newly qualified ML-DSA guest is pinned. */
export async function createDeviceRegistryProofVerifier(_wasm: Uint8Array | undefined, _options: DeviceRegistryProofVerifierOptions = {}): Promise<{
  verify(proof: DeviceRegistryProjectionProof, requirement: DeviceRegistryProjectionRequirement, limits?: DeviceRegistryProofLimits): DeviceRegistryProjection
}> {
  return rejectDeviceRegistryProofProfile()
}
