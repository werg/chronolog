/** Optional shared input-settlement helpers; no driver, executor or transport initialization. */
export * from '@chronolog/authority/settlement'
export { isSettledReadView, type SettledReadView, type SettledReadViewResult } from './settled-view.js'

import { utf8 } from '@chronolog/canonical'
import { computeCasHash } from '@chronolog/records'
import { normalizeConsensusContract, type ConsensusContract } from '@chronolog/authority/settlement'
import { QUORUM_SETTLEMENT_SOURCE } from './settlement-program.js'
export const QUORUM_SETTLEMENT_MODULE = 'cas:sha256-' + computeCasHash(utf8(QUORUM_SETTLEMENT_SOURCE))
/** A new owner may reuse this exact log-independent policy; certificates are never inherited. */
export function recreateConsensusContract(contract: ConsensusContract): ConsensusContract {
  const normalized = normalizeConsensusContract(contract)
  if (normalized.verifier.module !== QUORUM_SETTLEMENT_MODULE || normalized.verifier.export !== 'default') throw new Error('CUSTOM_CONSENSUS_OVERRIDE_REQUIRED')
  return normalizeConsensusContract({ ...normalized, epoch: 0 })
}
