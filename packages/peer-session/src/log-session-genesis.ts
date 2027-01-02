import { settlementOf, type ResolvedSettlement } from './log-anchors.js'
import { bytesToHex, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { epochKeyCommitment } from '@chronolog/crypto'
import { encodeEntry, GenesisError, type LogEntry } from '@chronolog/kernel'
import { AuthorityRegisters, domainFinalityAt, genesisGroupsProblem, genesisPowersProblem, type GroupEpochRegister } from './authority-registers.js'
import type { AuthorityGenesis } from './authority-statements.js'
import { domainLabel, domainsOf, type Domains } from './domain-records.js'
import { signerKeys, votedOn, votesRecord } from './entry-log.js'
import type { KeyOf } from './log-keys.js'
import type { FamilyEntry } from './log-session-family.js'
import { isGenesisOf } from './genesis-parts.js'
import { pseudonymHash } from './log-session-identity.js'
import type { DomainLogGenesis, DomainPrivacy, DomainRecord, ForkBase } from './log-session-types.js'

/**
 * The fork family a log belongs to (docs/FORKS.md): the root log a copy descends from, or the log
 * itself when it is no copy. An entry that names it as its `family` may be taken over by every log of the family.
 */
export function familyRootOf(genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): string {
  return genesis.origin?.familyRootLogId ?? genesis.origin?.parentLogId ?? genesis.logId
}

/** Why a log does not take an entry (`familyAdmission`). */
export type FamilyRefusal = 'FAMILY_OTHER' | 'FAMILY_IMPORT_TARGET' | 'FAMILY_IMPORT_OWN' | 'BEFORE_GENESIS'

/**
 * How an entry of this log is offered to its family (`familyFacts`): one written here for the family, at
 * its time; one taken over as the entry it carries, at the time of the taking over (its
 * place here); anything else not at all.
 */
export function familyListing(entry: LogEntry, bytes: Uint8Array, keyOf: KeyOf): FamilyEntry | null {
  const { takes } = entry, said = takes?.entry ?? (entry.family === null ? null : entry)
  if (said === null) return null
  const given = takes === null ? bytes : encodeEntry(takes.signed)
  return { authorTimeMs: entry.head.at!, factId: said.id, said, entry: given, keys: signerKeys([given], keyOf) }
}

/**
 * Why this log does not take `entry`, which names this log (null: it does). It may offer itself to the log's own family
 * only. One that takes another over (`takes`) carries a family entry written in another log of the family, never one dated
 * before this log was created: a copy's base holds those already.
 */
export function familyAdmission(
  { family, takes }: Pick<LogEntry, 'family' | 'takes'>,
  genesis: Pick<DomainLogGenesis, 'logId' | 'origin' | 'createdAtMs'>,
): { readonly code: FamilyRefusal; readonly reason: string } | null {
  const root = familyRootOf(genesis)
  if (family !== null && family !== root) return { code: 'FAMILY_OTHER', reason: 'the entry offers itself to another fork family' }
  if (takes === null) return null
  const { entry } = takes, at = entry.head.at ?? 0
  if (entry.family !== root) return { code: 'FAMILY_IMPORT_TARGET', reason: 'the entry taken over does not offer itself to this log\'s fork family' }
  if (bytesToHex(entry.head.log) === genesis.logId) return { code: 'FAMILY_IMPORT_OWN', reason: 'the entry taken over was written in this log' }
  if (at < genesis.createdAtMs) return { code: 'BEFORE_GENESIS', reason: `BEFORE_GENESIS: the entry taken over was written at ${at}, before the log was created at ${genesis.createdAtMs}` }
  return null
}

/** One epoch of a key group as its `group_epoch` statement starts it: public values derived from the epoch key. */
export interface GroupEpochSpec {
  readonly group: string
  /** The commitment to its key: its name. */
  readonly epoch: string
  /** Sorted pseudonym hashes (`pseudonymHash`) of the epoch's hidden senders. */
  readonly pseudonyms: readonly string[]
  /** Who had left the group when it was made (`GroupEpochRegister.left`). None: nobody. */
  readonly left?: string
  /** Which one it is, for the first one of a copy (`fork`), where it isn't 1. */
  readonly number?: number
}

/**
 * The on-log spec of the epoch of `group` that `epochKey` starts, for `createLog` or a rotation.
 * `pseudonyms` are the public keys of the epoch's hidden senders (one per member, plus any spares
 * for members admitted later); each member's seed goes in its lockbox. The spec lists only their
 * sorted hashes, so the service cannot tell whose is whose. `before`: the group as its author knows it.
 */
export function groupEpoch(group: string, epochKey: Uint8Array, pseudonyms: readonly Uint8Array[] = [], before?: Pick<GroupEpochRegister, 'left'>): GroupEpochSpec {
  return {
    group,
    epoch: epochKeyCommitment(epochKey),
    pseudonyms: [...new Set(pseudonyms.map(pseudonymHash))].sort(),
    ...(before === undefined || before.left === '' ? {} : { left: before.left }),
  }
}

/**
 * A log's creator must hold an ML-DSA-65 key (1952 bytes, hex): the log is post-quantum from its
 * genesis, so a classical or malformed key is refused when the log is built. The genesis names it by its id.
 */
export function assertCreatorKey(hex: unknown): void {
  if (typeof hex !== 'string' || !/^[0-9a-f]{3904}$/u.test(hex)) throw new Error('GENESIS_CREATOR_KEY_INVALID: the creator key must be an ML-DSA-65 public key')
}

/** Refuse what is not the genesis of the log `logId`, or none a session can work with. */
export function assertGenesis(genesis: DomainLogGenesis, logId: string): void {
  if (!isGenesisOf(genesis, logId)) throw new GenesisError('it is not this log\'s')
  const wrong = genesisGroupsProblem(genesis) ?? genesisPowersProblem(genesis)
  if (wrong !== null) throw new GenesisError(wrong)
  assertForkBaseBeforeGenesis(genesis)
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
 * again, by a family import or by direct delivery. Refused at `openLog`, `giveCopy` and by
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
    creator: genesis.creator,
    ...(genesis.creatorAccountId !== undefined ? { creatorAccountId: genesis.creatorAccountId } : {}),
    rights: genesis.rights,
    words: genesis.words,
    interpreter: genesis.interpreter,
    builtins: genesis.builtins,
    groups: genesis.groups,
    powers: genesis.powers,
    signers: genesis.signers,
    maxAttestationSkewMs: genesis.maxAttestationSkewMs,
    settings: genesis.settings,
  })
  return own
}

/** The domains of a log: those it starts with, by its genesis, or all that have begun, by its rules (`AuthorityRegisters.began`). */
type DomainsOf = Pick<DomainLogGenesis, 'settings'> | Domains
const domainsIn = (of: DomainsOf): Domains => ('settings' in of ? domainsOf(of) : of)

/** The record of `domain` as it began (that of the rules included), or as it follows from that for a domain of votes. */
export function domainRecordOf(of: DomainsOf, domain: string): DomainRecord | undefined {
  const on = votedOn(domain), record = domainsIn(of).get(on ?? domain)
  return on === null ? record : record && votesRecord(record)
}

/**
 * Whether anybody may read `domain`: a public one, and the rights (`authority`) of a log with a public domain. Where none is
 * public, who is on the log and what they may do is as private as what they write: no public domain begins in such a log. The votes on a domain are as open as it is.
 */
export function isOpen(of: DomainsOf, domain: string = AUTHORITY_DOMAIN): boolean {
  const on = votedOn(domain) ?? domain, domains = domainsIn(of)
  return on === AUTHORITY_DOMAIN ? domains.open : domainLabel(domains.get(on)) === 'public'
}

const GENESIS_REGISTERS = new WeakMap<DomainLogGenesis, AuthorityRegisters>()

/** The authority registers the genesis seeds, before any authority fact (cached per genesis). */
export function genesisRegistersOf(genesis: DomainLogGenesis): AuthorityRegisters {
  let regs = GENESIS_REGISTERS.get(genesis)
  if (regs === undefined) GENESIS_REGISTERS.set(genesis, regs = AuthorityRegisters.initial(authorityGenesisOf(genesis)))
  return regs
}

/**
 * The finality policy in force for `domain` at `position`, from the rules' register (the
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

/** Whether `domain` seals author times at `t` (`DomainPrivacy.authorTime`): entries hide them, and their rows carry 0. */
export function metadataHiddenAt(session: PrivacySource, domain: string, t: number): boolean {
  return session.privacyAt(domain, t)?.authorTime === 'sealed'
}
