/**
 * Which proof verifier a page proof certificate runs under: the source's `risc0-sequence` registry
 * entry (docs/SOVEREIGN_DOMAINS.md §4), never a constant. Kept apart from page-observation.ts so a
 * page resolves it without loading the observation verifier.
 */
import { registryAt } from './datalog-authority.js'
import { GENESIS_POSITION } from './domain-records.js'
import type { RegistrySegment } from './program-registry.js'

/** The registry name page proofs are verified under. */
export const PAGE_PROOF_VERIFIER = 'risc0-sequence'

/**
 * The `risc0-sequence` entry of `registers` at `position` (clamped to the genesis, which seeds the
 * standard entry): it must be a proof verifier (`REGISTRY_NAME_UNKNOWN` otherwise).
 */
export function proofVerifierAt(registers: Parameters<typeof registryAt>[0], position: number): Omit<RegistrySegment, 'from'> {
  const entry = registryAt(registers, PAGE_PROOF_VERIFIER, Math.max(position, GENESIS_POSITION))
  if (entry === undefined || entry.registry !== 'proof') throw new Error('REGISTRY_NAME_UNKNOWN')
  return entry
}
