import { DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED, rejectDeviceRegistryProofProfile } from './device-registry-proof.js'
import { OBSERVATION_LIMITS } from './observation-limits.js'
import { canonicalJson } from '@chronolog/protocol'
import { parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { createDeviceRegistryCasProofVerifier } from './device-registry-proof-cas.js'
import { DEVICE_REGISTRY_VERIFIER_CAS_REF } from './device-registry-proof-artifact.js'
import { normalizeObservationCertificate, type ProofObservationCertificate } from './observations.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { FuelMeter } from './wasm-sandbox.js'

/** Fixed supported semantics: a publisher cannot supply a different verifier or program. */
export async function verifyProofObservation(raw: ProofObservationCertificate, options: {
  readonly cas: ContentAddressedStore
  readonly fuelBudget: number
  readonly maxMemoryBytes: number
  readonly sandboxOptions?: QuickJsSandboxOptions
}): Promise<void> {
  if (!DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED) return rejectDeviceRegistryProofProfile()
  const certificate = normalizeObservationCertificate(raw)
  if (!('proof' in certificate)) throw new Error('OBSERVATION_INVALID')
  if (certificate.proof.verifierRef !== DEVICE_REGISTRY_VERIFIER_CAS_REF) throw new Error('OBSERVATION_PROOF_VERIFIER_MISMATCH')
  const hash = parseCasRef(certificate.proof.verifierRef)
  const node = await options.cas.get(hash, 'public')
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  const modules = options.sandboxOptions?.observationProofModules
  const verifier = await createDeviceRegistryCasProofVerifier({cas:options.cas,wasm:node.bytes,
    ...(modules === undefined ? {} : {precompiledModules:modules})})
  const statement = await verifier.verify(certificate.proof, {source:certificate.source,
    target:certificate.projection.target,publicKey:certificate.projection.publicKey,wrapKey:certificate.projection.wrapKey,
    coverage:certificate.coverage}, {fuel:new FuelMeter(Math.min(options.fuelBudget,OBSERVATION_LIMITS.maxProofFuel)),maxMemoryBytes:options.maxMemoryBytes})
  if (canonicalJson(statement.coverage) !== canonicalJson(certificate.coverage) || certificate.result.value !== statement.valid) throw new Error('OBSERVATION_STATEMENT_MISMATCH')
}
