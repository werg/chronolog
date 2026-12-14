import { resolveSettlement, type ResolvedSettlement } from './log-anchors.js'
import { epochKeyCommitment } from '@chronolog/crypto'
import { importedFactOf, type FactTarget, type SignedFact } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, genesisLogId, type AuthorityGenesis } from './datalog-authority.js'
import { pseudonymHash } from './log-session-identity.js'
import type { DomainSpec, DomainLogGenesis } from './log-session-types.js'

/**
 * The fork family a log belongs to (REDESIGN §8.5): the root log a copy descends from, or the log
 * itself when it is no copy. A `family`-targeted command fact is valid in every log of the family.
 */
export function familyRootOf(genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): string {
  return genesis.origin?.familyRootLogId ?? genesis.origin?.parentLogId ?? genesis.logId
}

/**
 * Whether a fact's target admits it to this log as itself: its own log, its lineage (this log or
 * the log it was copied from) or its family. A family command enters as itself only its home (the
 * copy its target names, else the root); every other log of the family takes it as an import
 * (`familyAdmission`). A copy made before imports (`origin.imports` absent) still takes an untagged
 * family command as itself, as it always did. Authority facts are always `log`-targeted
 * (`authorityFactTargetOk`).
 */
export function targetMatchesLog(target: FactTarget, genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): boolean {
  if (target.kind === 'log') return target.logId === genesis.logId
  if (target.kind === 'lineage') return target.logId === genesis.logId || target.logId === genesis.origin?.parentLogId
  if (target.rootLogId !== familyRootOf(genesis)) return false
  return familyHomeOf(target) === genesis.logId || (target.logId === undefined && genesis.origin !== undefined && genesis.origin.imports === undefined)
}

/**
 * The target of a family command written in this log: valid in every log of its fork family, with
 * this log as its home (named when this log is a copy, `familyHomeOf`).
 */
export function familyTarget(genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): Extract<FactTarget, { kind: 'family' }> {
  const rootLogId = familyRootOf(genesis)
  return rootLogId === genesis.logId ? { kind: 'family', rootLogId } : { kind: 'family', rootLogId, logId: genesis.logId }
}

/** The log a family command was written in: the copy its target names, else the family's root. */
export function familyHomeOf(target: Extract<FactTarget, { kind: 'family' }>): string {
  return target.logId ?? target.rootLogId
}

/** Why a log does not take a fact (`familyAdmission`). */
export type FamilyRefusal = 'UNAUTHORIZED' | 'FAMILY_NOT_HOME' | 'FAMILY_IMPORT_TARGET' | 'FAMILY_IMPORT_OWN' | 'BEFORE_GENESIS'

/**
 * Why this log does not take `fact` (null: it does): its target (`targetMatchesLog`), or for an
 * import (`importedFactOf`) the family fact it carries. A log imports a family command of its own
 * family written in another log (`FAMILY_IMPORT_TARGET`, `FAMILY_IMPORT_OWN`), never one dated
 * before it was created: a copy's base holds those already (`BEFORE_GENESIS`).
 */
export function familyAdmission(
  fact: Pick<SignedFact, 'target' | 'parts' | 'label'>,
  genesis: Pick<DomainLogGenesis, 'logId' | 'origin' | 'createdAtMs'>,
): { readonly code: FamilyRefusal; readonly reason: string } | null {
  if (!targetMatchesLog(fact.target, genesis)) {
    return fact.target.kind === 'family' && fact.target.rootLogId === familyRootOf(genesis)
      ? { code: 'FAMILY_NOT_HOME', reason: 'a family command written in another log enters this one only as an import' }
      : { code: 'UNAUTHORIZED', reason: 'the fact\'s target does not match this log' }
  }
  const inner = importedFactOf(fact)
  if (inner === null) return null
  if (inner.target.kind !== 'family' || inner.target.rootLogId !== familyRootOf(genesis)) {
    return { code: 'FAMILY_IMPORT_TARGET', reason: 'the imported fact does not target this log\'s fork family' }
  }
  if (familyHomeOf(inner.target) === genesis.logId) {
    return { code: 'FAMILY_IMPORT_OWN', reason: 'the imported fact was written in this log' }
  }
  if ((inner.authorTime ?? 0) < genesis.createdAtMs) {
    return { code: 'BEFORE_GENESIS', reason: `BEFORE_GENESIS: the imported fact was authored at ${inner.authorTime ?? 0}, before the log was created at ${genesis.createdAtMs}` }
  }
  return null
}

/** Whether this log takes `fact` (`familyAdmission`). */
export function admitsFact(fact: Pick<SignedFact, 'target' | 'parts' | 'label'>, genesis: Pick<DomainLogGenesis, 'logId' | 'origin' | 'createdAtMs'>): boolean {
  return familyAdmission(fact, genesis) === null
}

/** One epoch of a key group as its `group_epoch` fact names it: public values derived from the epoch key. */
export interface GroupEpochSpec {
  readonly group: string
  readonly epoch: number
  readonly keyCommitment: string
  /** Sorted pseudonym hashes (`pseudonymHash`) of the epoch's hidden senders. */
  readonly pseudonyms: readonly string[]
}

/**
 * The on-log spec of `group`'s epoch `epoch` under `epochKey`, for `createLog` or a rotation.
 * `pseudonyms` are the public keys of the epoch's hidden senders (one per member, plus any spares
 * for members admitted later); each member's seed goes in its lockbox. The spec lists only their
 * sorted hashes, so the service cannot tell whose is whose.
 */
export function groupEpoch(
  group: string,
  epochKey: Uint8Array,
  epoch = 1,
  pseudonyms: readonly Uint8Array[] = [],
): GroupEpochSpec {
  return {
    group,
    epoch,
    keyCommitment: epochKeyCommitment(epochKey),
    pseudonyms: [...new Set(pseudonyms.map(pseudonymHash))].sort(),
  }
}

/** A log's id: the hash of its whole genesis, so no field can be swapped under the same id. */
export function computeGenesisLogId(genesis: Omit<DomainLogGenesis, 'logId'> | DomainLogGenesis): string {
  return genesisLogId(genesis as unknown as { readonly [field: string]: unknown })
}

export function authorityGenesisOf(genesis: DomainLogGenesis): AuthorityGenesis {
  return {
    logId: genesis.logId,
    creatorPublicKeyHex: genesis.creatorPublicKeyHex,
    ...(genesis.creatorAccountId !== undefined ? { creatorAccountId: genesis.creatorAccountId } : {}),
    admissionPreset: genesis.admissionPreset,
    trustedIssuers: genesis.trustedIssuers,
    defaultSelfAdmitRole: genesis.defaultSelfAdmitRole,
    openRoles: genesis.openRoles,
    maxAttestationSkewMs: genesis.maxAttestationSkewMs,
  }
}

export const AUTHORITY_SPEC: DomainSpec = {
  domain: AUTHORITY_DOMAIN,
  label: 'public',
  isDefaultDomain: true,
  topics: ['authority'],
}

/** The settlement policy of `domain` (the authority domain follows the genesis's). */
export function settlementOf(genesis: Pick<DomainLogGenesis, 'settlement' | 'domains'>, domain: string): ResolvedSettlement | null {
  const spec = genesis.domains.find(d => d.domain === domain)
  return resolveSettlement(spec?.settlement ?? genesis.settlement)
}
