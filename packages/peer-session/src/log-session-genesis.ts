import { settlementOf, type ResolvedSettlement } from './log-anchors.js'
import { epochKeyCommitment } from '@chronolog/crypto'
import { computeFactId, GenesisError, importedFactOf, type FactTarget, type SignedFact } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, AuthorityRegisters, domainFinalityAt, type AuthorityGenesis } from './datalog-authority.js'
import { DEFAULT_DOMAIN_PRIVACY, domainLabel } from './domain-records.js'
import { votedOn, votesRecord } from './entry-log.js'
import { isGenesisOf } from './genesis-parts.js'
import { STANDARD_USES } from './program-registry.js'
import { pseudonymHash } from './log-session-identity.js'
import type { DomainLogGenesis, DomainPrivacy, DomainRecord, ForkBase } from './log-session-types.js'

/**
 * The fork family a log belongs to (docs/FORKS.md): the root log a copy descends from, or the log
 * itself when it is no copy. A `family`-targeted command fact is valid in every log of the family.
 */
export function familyRootOf(genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): string {
  return genesis.origin?.familyRootLogId ?? genesis.origin?.parentLogId ?? genesis.logId
}

/**
 * Whether a fact's target admits it to this log as itself: its own log, its lineage (this log or
 * the log it was copied from) or its family. A family command enters as itself only its home (the
 * copy its target names, else the root); every other log of the family takes it as an import
 * (`familyAdmission`). Authority facts are always `log`-targeted (`authorityFactTargetOk`).
 */
export function targetMatchesLog(target: FactTarget, genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): boolean {
  if (target.kind === 'log') return target.logId === genesis.logId
  if (target.kind === 'lineage') return target.logId === genesis.logId || target.logId === genesis.origin?.parentLogId
  if (target.rootLogId !== familyRootOf(genesis)) return false
  return familyHomeOf(target) === genesis.logId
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
 * How a fact of this log is offered to its family (`familyFacts`): a family command written here at
 * its author time; an import as the family command it carries, at the import's author time (its
 * place here); anything else not at all.
 */
export function familyListing(fact: SignedFact, factId: string): { authorTimeMs: number; factId: string; fact: SignedFact } | null {
  const t = fact.authorTime ?? 0
  if (fact.target.kind === 'family') return { authorTimeMs: t, factId, fact }
  const inner = importedFactOf(fact)
  return inner === null ? null : { authorTimeMs: t, factId: computeFactId(inner), fact: inner }
}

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

/**
 * A log's creator must hold an ML-DSA-65 key (1952 bytes, hex): the log is post-quantum from its
 * genesis, so a classical or malformed key is refused when the log is built and when a service opens it.
 */
export function assertCreatorKey(hex: unknown): void {
  if (typeof hex !== 'string' || !/^[0-9a-f]{3904}$/u.test(hex)) throw new Error('GENESIS_CREATOR_KEY_INVALID: the creator key must be an ML-DSA-65 public key')
}

/** Refuse what is not the genesis of the log `logId`, or none a session can work with. */
export function assertGenesis(genesis: DomainLogGenesis, logId: string): void {
  if (!isGenesisOf(genesis, logId)) throw new GenesisError('it is not this log\'s')
  if (!genesis.domains.some(d => d.domain === genesis.signals)) throw new GenesisError('signals name none of its domains')
  if (genesis.domains.filter(d => d.isDefaultDomain).length !== 1) throw new GenesisError('one of its domains is the default')
  assertForkBaseBeforeGenesis(genesis)
}

/** The domain that stands for whoever names none. */
export const defaultDomainOf = (genesis: Pick<DomainLogGenesis, 'domains'>): DomainRecord => genesis.domains.find(d => d.isDefaultDomain)!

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

const AUTHORITY_GENESES = new WeakMap<DomainLogGenesis, AuthorityGenesis>()

/** What the authority reads of a genesis: one object for each, since what the rules make of it is kept with that. */
export function authorityGenesisOf(genesis: DomainLogGenesis): AuthorityGenesis {
  let own = AUTHORITY_GENESES.get(genesis)
  if (own === undefined) AUTHORITY_GENESES.set(genesis, own = {
    logId: genesis.logId,
    creatorPublicKeyHex: genesis.creatorPublicKeyHex,
    ...(genesis.creatorAccountId !== undefined ? { creatorAccountId: genesis.creatorAccountId } : {}),
    authorityRules: genesis.authorityRules,
    roles: genesis.roles,
    grants: genesis.grants,
    signers: genesis.signers,
    trustedIssuers: genesis.trustedIssuers,
    maxAttestationSkewMs: genesis.maxAttestationSkewMs,
    domains: [authorityRecordOf(genesis), ...genesis.domains],
  })
  return own
}

/** The authority domain's record: public, in authored order, final under the genesis's `authorityFinality`. */
export function authorityRecordOf(genesis: { readonly authorityFinality: DomainRecord['finality'] }): DomainRecord {
  return {
    domain: AUTHORITY_DOMAIN,
    topics: ['authority'],
    isDefaultDomain: true,
    finality: genesis.authorityFinality,
    privacy: DEFAULT_DOMAIN_PRIVACY,
    uses: STANDARD_USES,
  }
}

/** Every domain's initial record, the authority domain's first. */
export function logRecordsOf(genesis: Pick<DomainLogGenesis, 'authorityFinality' | 'domains'>): DomainRecord[] {
  return [authorityRecordOf(genesis), ...genesis.domains]
}

/** The initial record of `domain` as the genesis states it (the authority domain's included), or as it follows from that for a domain of votes. */
export function genesisRecordOf(genesis: Pick<DomainLogGenesis, 'authorityFinality' | 'domains'>, domain: string): DomainRecord | undefined {
  const on = votedOn(domain)
  if (on !== null) { const record = genesisRecordOf(genesis, on); return record && votesRecord(record) }
  return domain === AUTHORITY_DOMAIN ? authorityRecordOf(genesis) : genesis.domains.find(d => d.domain === domain)
}

/**
 * Whether anybody may read `domain`: a public one, and the rights (`authority`) of a log with a public domain. Where none is
 * public, who is on the log and what they may do is as private as what they write. The votes on a domain are as open as it is.
 */
export function isOpen(genesis: Pick<DomainLogGenesis, 'domains'>, domain: string = AUTHORITY_DOMAIN): boolean {
  const on = votedOn(domain) ?? domain
  return genesis.domains.some(d => (on === AUTHORITY_DOMAIN || d.domain === on) && domainLabel(d) === 'public')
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
  return binding === undefined ? null : settlementOf(binding)
}

/** What can say a domain's privacy at a position: a session (`LogSession.privacyAt`) or an authority view. */
export interface PrivacySource {
  privacyAt(domain: string, position: number): DomainPrivacy | undefined
}

/** Whether `domain` seals author times at `t` (`DomainPrivacy.authorTime`): envelopes hide them and sync items carry 0. */
export function metadataHiddenAt(session: PrivacySource, domain: string, t: number): boolean {
  return session.privacyAt(domain, t)?.authorTime === 'sealed'
}
