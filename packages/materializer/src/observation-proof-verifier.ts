import type { ContentAddressedStore } from '@chronolog/records'
import { rejectDeviceRegistryProofProfile } from './device-registry-proof.js'
import type { ProofObservationCertificate } from './observations.js'
import type { QuickJsSandboxOptions } from './quickjs-sandbox.js'

/** Historical classical receipts never grant a predicate, membership or a trusted context. */
export async function verifyProofObservation(_certificate: ProofObservationCertificate, _options: {
  readonly cas: ContentAddressedStore
  readonly fuelBudget: number
  readonly maxMemoryBytes: number
  readonly sandboxOptions?: QuickJsSandboxOptions
}): Promise<void> {
  return rejectDeviceRegistryProofProfile()
}
