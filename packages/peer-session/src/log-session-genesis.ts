import { resolveSettlement, type ResolvedSettlement } from './log-anchors.js'
import { epochKeyCommitment } from '@chronolog/crypto'
import type { FactTarget } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, AuthorityRegisters, domainFinalityAt, genesisLogId, type AuthorityGenesis } from './datalog-authority.js'
import { DEFAULT_DOMAIN_PRIVACY } from './domain-records.js'
import { STANDARD_USES } from './program-registry.js'
import { pseudonymHash } from './log-session-identity.js'
import type { DomainLogGenesis, DomainPrivacy, DomainRecord, ForkBase } from './log-session-types.js'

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

/**
 * Refuse a genesis of any version but 2 (`GENESIS_INVALID`), as the service does at `openLog` and
 * `beginRestore`: a session never folds an older log's records as if they were v2.
 */
export function assertGenesisV2(genesis: unknown): void {
  if (genesis === null || typeof genesis !== 'object' || (genesis as { readonly v?: unknown }).v !== 2) {
    throw Object.assign(new Error('GENESIS_INVALID: only a v2 genesis opens a session'), { code: 'GENESIS_INVALID' })
  }
  assertForkBaseBeforeGenesis(genesis as DomainLogGenesis)
}

/**
 * The newest author time among a fork base's facts (`ForkBase`): its last tail fact's, else its
 * final cut. Null when the base names no fact.
 */
export function forkBaseThroughMs(base: ForkBase): number | null {
  return base.tailThrough?.authorTimeMs ?? base.finalThroughMs
}

/**
 * A copy is created after every fact of its base: its genesis is dated past the newest of them
 * (`forkBaseThroughMs`). The base is every parent fact through its last tail fact in authored
 * order, so each one is dated before the copy and refused there as any fact dated before its
 * genesis (`BEFORE_GENESIS`): a base fact the copy folded into its initial bindings never enters it
 * again, by a family import or by direct delivery. Refused at `openLog`, `beginRestore` and by
 * every session (`FORK_BASE_AFTER_GENESIS`).
 */
export function assertForkBaseBeforeGenesis(genesis: Pick<DomainLogGenesis, 'createdAtMs' | 'origin'>): void {
  const base = genesis.origin?.base
  if (base === undefined) return
  const through = forkBaseThroughMs(base)
  if (through !== null && !(genesis.createdAtMs > through)) {
    throw Object.assign(new Error(`FORK_BASE_AFTER_GENESIS: the base names a fact at ${through}, not before the copy's genesis at ${genesis.createdAtMs}`), { code: 'FORK_BASE_AFTER_GENESIS' })
  }
}

export function computeGenesisLogId(genesis: Omit<DomainLogGenesis, 'logId'> | DomainLogGenesis): string {
  return genesisLogId(genesis as unknown as { readonly [field: string]: unknown })
}

export function authorityGenesisOf(genesis: DomainLogGenesis): AuthorityGenesis {
  return {
    logId: genesis.logId,
    creatorPublicKeyHex: genesis.creatorPublicKeyHex,
    ...(genesis.creatorAccountId !== undefined ? { creatorAccountId: genesis.creatorAccountId } : {}),
    authorityRules: genesis.authorityRules,
    roles: genesis.roles,
    grants: genesis.grants,
    trustedIssuers: genesis.trustedIssuers,
    maxAttestationSkewMs: genesis.maxAttestationSkewMs,
    domains: [authorityRecordOf(genesis), ...genesis.domains],
  }
}

/** The authority domain's record: public, in authored order, final under the genesis's `authorityFinality`. */
export function authorityRecordOf(genesis: Pick<DomainLogGenesis, 'authorityFinality'>): DomainRecord {
  return {
    domain: AUTHORITY_DOMAIN,
    topics: ['authority'],
    isDefaultDomain: true,
    lane: 'authored-order',
    finality: genesis.authorityFinality,
    privacy: DEFAULT_DOMAIN_PRIVACY,
    uses: STANDARD_USES,
  }
}

/** Every domain's initial record, the authority domain's first. */
export function logRecordsOf(genesis: Pick<DomainLogGenesis, 'authorityFinality' | 'domains'>): DomainRecord[] {
  return [authorityRecordOf(genesis), ...genesis.domains]
}

/** The initial record of `domain` as the genesis states it (the authority domain's included). */
export function genesisRecordOf(genesis: Pick<DomainLogGenesis, 'authorityFinality' | 'domains'>, domain: string): DomainRecord | undefined {
  return domain === AUTHORITY_DOMAIN ? authorityRecordOf(genesis) : genesis.domains.find(d => d.domain === domain)
}

const GENESIS_REGISTERS = new WeakMap<DomainLogGenesis, AuthorityRegisters>()

/** The authority registers the genesis seeds, before any authority fact (cached per genesis). */
export function genesisRegistersOf(genesis: DomainLogGenesis): AuthorityRegisters {
  let regs = GENESIS_REGISTERS.get(genesis)
  if (regs === undefined) GENESIS_REGISTERS.set(genesis, regs = AuthorityRegisters.initial(authorityGenesisOf(genesis)))
  return regs
}

/**
 * The finality policy in force for `domain` at `position`, from the `domain_finality` register (the
 * genesis seeds it): null for `'none'` (nothing is ever final) or a domain the registers do not know.
 */
export function finalityOf(registers: Pick<AuthorityRegisters, 'domainFinality'>, domain: string, position = Number.MAX_SAFE_INTEGER): ResolvedSettlement | null {
  const binding = domainFinalityAt(registers, domain, position)
  return binding === undefined ? null : resolveSettlement(binding.policy)
}

/** What can say a domain's privacy at a position: a session (`LogSession.privacyAt`) or an authority view. */
export interface PrivacySource {
  privacyAt(domain: string, position: number): DomainPrivacy | undefined
}

/** Whether `domain` seals author times at `t` (`DomainPrivacy.authorTime`): envelopes hide them and sync items carry 0. */
export function metadataHiddenAt(session: PrivacySource, domain: string, t: number): boolean {
  return session.privacyAt(domain, t)?.authorTime === 'sealed'
}
