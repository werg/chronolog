import { authorityPolicyOf, type AuthorityQuery } from '@chronolog/protocol'
import { createSequenceObservation, type CreateSequenceObservationOptions } from './observation-sequence-verifier.js'
import { reconcileReplayObservations } from './observation-reconcile.js'
import { putObservationCertificate, type AuthorityObservationCertificate, type ObservationCertificate, type ObservationVerifierOptions } from './observations.js'
import type { ContentAddressedStore } from '@chronolog/records'

/** Friendly projection factory over the one complete pinned application replay. */
export async function createAuthorityObservation(options: Omit<CreateSequenceObservationOptions, 'projection' | 'maxMemoryBytes'> & {
  readonly query: AuthorityQuery
  readonly maxMemoryBytes?: number
}): Promise<AuthorityObservationCertificate> {
  if (authorityPolicyOf(options.genesis) === undefined) throw new Error('AUTHORITY_PROFILE_REQUIRED')
  const certificate = await createSequenceObservation({ ...options,
    maxMemoryBytes: options.maxMemoryBytes ?? options.genesis.limits.maxMemoryBytes,
    partition: options.partition ?? (options.genesis.privateLog ? 'public' : 'log'),
    projection: { kind: 'authority', query: options.query } })
  return { ...certificate, projection: { kind: 'authority', query: options.query } }
}

/** No separate authority verifier or incomplete endorsement-only witness. */
export async function verifyAuthorityObservation(certificate: AuthorityObservationCertificate, options: {
  readonly cas: ContentAddressedStore
  readonly fuelBudget: number
  readonly maxMemoryBytes?: number
}): Promise<AuthorityObservationCertificate> {
  const { verifyPublicObservation } = await import('./observation-verifier.js')
  const ref = await putObservationCertificate(options.cas, certificate)
  await verifyPublicObservation({ ...options, ref, maxMemoryBytes: options.maxMemoryBytes ?? 256 * 1024 * 1024 })
  return certificate
}

/** Any witness holder can union original full cuts through the same replay reconciliation. */
export async function reconcileAuthorityObservations(certificate: AuthorityObservationCertificate, support: readonly ObservationCertificate[],
  options: ObservationVerifierOptions & { readonly fuelBudget: number; readonly maxMemoryBytes: number }): Promise<AuthorityObservationCertificate> {
  const merged = await reconcileReplayObservations([certificate], { ...options, support })
  if (merged === null) return certificate
  return { ...merged, projection: certificate.projection }
}
