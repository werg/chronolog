import type { FuelMeter } from './wasm-sandbox.js'
import { createPinnedDeviceRegistryProofVerifier } from './device-registry-proof-runtime.js'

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

/** Qualified ML-DSA-65 registry proof profile with a pinned succinct STARK verifier. */
export const DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED = true

export interface DeviceRegistryProofVerifierOptions {
  /** Trusted build-time host imports, keyed by DEVICE_REGISTRY_METERED_VERIFIER_SHA256.
   * Never populate this map from an observation or transport message. As with WasiCasRunner,
   * the host build must import the corresponding pinned instrumented WASM artifact. */
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
}

/** Verify the exact pinned program, complete statement and resolved STARK proof. */
export async function createDeviceRegistryProofVerifier(wasm: Uint8Array | undefined, options: DeviceRegistryProofVerifierOptions = {}): Promise<{
  verify(proof: DeviceRegistryProjectionProof, requirement: DeviceRegistryProjectionRequirement, limits?: DeviceRegistryProofLimits): DeviceRegistryProjection
}> {
  return createPinnedDeviceRegistryProofVerifier(wasm, options)
}
