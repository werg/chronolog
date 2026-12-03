import type { FuelMeter } from './wasm-sandbox.js'

export interface DeviceRegistryProjection {
  readonly format: 'chronolog-device-registry-projection/v1'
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

/** The retained RISC Zero image verifies classical Ed25519/X25519 semantics only. */
export const DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED = false
export class UnsupportedDeviceRegistryProofError extends Error {
  readonly code = 'DEVICE_PROOF_PROFILE_UNSUPPORTED'
  readonly profile = 'risc0-device-registry/v1'
  constructor() {
    super('DEVICE_PROOF_PROFILE_UNSUPPORTED: the classical device-registry proof profile is retired; use independently verified full replay')
    this.name = 'UnsupportedDeviceRegistryProofError'
  }
}

/** No caller-supplied bytes, static module or historical receipt can enable this profile. */
export function rejectDeviceRegistryProofProfile(): never {
  throw new UnsupportedDeviceRegistryProofError()
}

export interface DeviceRegistryProofVerifierOptions {
  /** Inactive historical configuration. A supplied module cannot enable the retired profile. */
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
}

/** This optional backend remains unavailable until a newly qualified ML-DSA guest is pinned. */
export async function createDeviceRegistryProofVerifier(_wasm: Uint8Array | undefined, _options: DeviceRegistryProofVerifierOptions = {}): Promise<{
  verify(proof: DeviceRegistryProjectionProof, requirement: DeviceRegistryProjectionRequirement, limits?: DeviceRegistryProofLimits): DeviceRegistryProjection
}> {
  return rejectDeviceRegistryProofProfile()
}
