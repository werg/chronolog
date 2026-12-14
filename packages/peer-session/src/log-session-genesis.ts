import { resolveSettlement, type ResolvedSettlement } from './log-anchors.js'
import { epochKeyCommitment } from '@chronolog/crypto'
import type { FactTarget } from '@chronolog/kernel'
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
 * Whether a fact's target admits it to this log: its own log, its lineage (this log or the log it
 * was copied from) or its family. Authority facts are always `log`-targeted (`authorityFactTargetOk`).
 */
export function targetMatchesLog(target: FactTarget, genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): boolean {
  if (target.kind === 'log') return target.logId === genesis.logId
  if (target.kind === 'lineage') return target.logId === genesis.logId || target.logId === genesis.origin?.parentLogId
  return target.rootLogId === familyRootOf(genesis)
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
/**
 * A log's creator must hold an ML-DSA-65 key (1952 bytes, hex): the log is post-quantum from its
 * genesis, so a classical or malformed key is refused when the log is built and when a service opens it.
 */
export function assertCreatorKey(hex: unknown): void {
  if (typeof hex !== 'string' || !/^[0-9a-f]{3904}$/u.test(hex)) throw new Error('GENESIS_CREATOR_KEY_INVALID: the creator key must be an ML-DSA-65 public key')
}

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
