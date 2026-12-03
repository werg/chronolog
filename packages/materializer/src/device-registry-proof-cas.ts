import type { ContentAddressedStore } from '@chronolog/records'
import { rejectDeviceRegistryProofProfile, type DeviceRegistryProjection, type DeviceRegistryProjectionProof, type DeviceRegistryProjectionRequirement, type DeviceRegistryProofLimits, type DeviceRegistryProofVerifierOptions } from './device-registry-proof.js'

export interface DeviceRegistryProofRefs {
  readonly receiptRef: string
  readonly journalRef: string
}

/** The retired classical profile cannot publish proof material as a supported capability. */
export async function putDeviceRegistryProjectionProof(_cas: ContentAddressedStore, _proof: DeviceRegistryProjectionProof): Promise<DeviceRegistryProofRefs> {
  return rejectDeviceRegistryProofProfile()
}

/** Fail before loading CAS blobs or compiling a historical verifier. Strict replay remains available. */
export async function createDeviceRegistryCasProofVerifier(_options: DeviceRegistryProofVerifierOptions & {
  readonly cas: ContentAddressedStore
  readonly wasm?: Uint8Array
}): Promise<{
  verify(refs: DeviceRegistryProofRefs, requirement: DeviceRegistryProjectionRequirement, limits?: DeviceRegistryProofLimits): Promise<DeviceRegistryProjection>
}> {
  return rejectDeviceRegistryProofProfile()
}
