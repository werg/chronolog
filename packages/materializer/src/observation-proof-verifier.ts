import { OBSERVATION_LIMITS } from './observation-limits.js'
import { canonicalJson } from '@chronolog/protocol'
import { parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { createSequenceCasProofVerifier } from './sequence-proof-cas.js'
import { SEQUENCE_VERIFIER_CAS_REF } from './sequence-proof-artifact.js'
import { normalizeObservationCertificate, observationSequenceProgram, type ProofObservationCertificate } from './observations.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { FuelMeter } from './wasm-sandbox.js'

/** Pinned sequence semantics; every authentication receipt must link to the projection. */
export async function verifyProofObservation(raw: ProofObservationCertificate, options: {
  readonly cas: ContentAddressedStore
  readonly fuelBudget: number
  readonly maxMemoryBytes: number
  readonly sandboxOptions?: QuickJsSandboxOptions
}): Promise<number> {
  const certificate = normalizeObservationCertificate(raw)
  if (!('proof' in certificate)) throw new Error('OBSERVATION_INVALID')
  if (certificate.proof.verifierRef !== SEQUENCE_VERIFIER_CAS_REF) throw new Error('OBSERVATION_PROOF_VERIFIER_MISMATCH')
  const hash = parseCasRef(certificate.proof.verifierRef), node = await options.cas.get(hash, 'public')
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  const modules = options.sandboxOptions?.observationProofModules
  const verifier = await createSequenceCasProofVerifier({ cas: options.cas, wasm: node.bytes,
    ...(modules === undefined ? {} : { precompiledModules: modules }) })
  const fuel = new FuelMeter(Math.min(options.fuelBudget, OBSERVATION_LIMITS.maxProofFuel))
  const statement = await verifier.verifyEvidence(certificate.proof, { source: certificate.source,
    program: observationSequenceProgram(certificate.projection) }, {
    fuel, maxMemoryBytes: options.maxMemoryBytes,
  })
  if (canonicalJson(statement.coverage) !== canonicalJson(certificate.coverage) ||
      canonicalJson(statement.output) !== canonicalJson(certificate.result.value)) throw new Error('OBSERVATION_STATEMENT_MISMATCH')
  return fuel.used
}
