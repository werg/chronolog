import { assertDeriveOptions, captureLogDeriveOptions } from './log-derive-options.js'
import type { LogServiceApi } from './log-service-runtime.js'
import { SessionAsks } from './log-session-asks.js'
import { SessionAuthority } from './log-session-authority-state.js'
import { SessionBases } from './log-session-bases.js'
import { SessionBatchLanes } from './log-session-lanes.js'
import { SessionBatchReads } from './log-session-batch-reads.js'
import { SessionBinds } from './log-session-binds.js'
import { SessionChanges } from './log-session-changes.js'
import { SessionChecking } from './log-session-checking.js'
import { SessionClaims } from './log-session-claims.js'
import { SessionCommands } from './log-session-commands.js'
import { SessionCommittees } from './log-session-committees.js'
import { SessionContent } from './log-session-content.js'
import { SessionCopies } from './log-session-copies.js'
import { SessionDecisions } from './log-session-decisions.js'
import { SessionDomains } from './log-session-domains.js'
import { SessionFinalReads } from './log-session-final-reads.js'
import { SessionFoldSaving } from './log-session-fold-saving.js'
import { SessionFoldWork } from './log-session-fold-work.js'
import { SessionFolding } from './log-session-folding.js'
import { SessionGivenUp } from './log-session-given-up.js'
import { SessionGuests } from './log-session-guests.js'
import { SessionHost } from './log-session-host.js'
import { SessionIdle } from './log-session-idle.js'
import { SessionJudging } from './log-session-judging.js'
import { SessionKeyring } from './log-session-keyring.js'
import { SessionLaws } from './log-session-laws.js'
import { SessionLife } from './log-session-life.js'
import { SessionLiveFolds } from './log-session-live-folds.js'
import { SessionOutbox } from './log-session-outbox.js'
import { SessionOwnBases } from './log-session-own-bases.js'
import { SessionOwnWrites } from './log-session-own-writes.js'
import { SessionPast } from './log-session-past.js'
import { SessionPeerAccess } from './log-session-peer-access.js'
import { SessionPrograms } from './log-session-programs.js'
import { SessionPublishing } from './log-session-publishing.js'
import { SessionReads } from './log-session-reads.js'
import { SessionRefolding } from './log-session-refolding.js'
import { SessionRewriting } from './log-session-rewriting.js'
import { SessionRoots } from './log-session-roots.js'
import { SessionRulesDecided } from './log-session-rules-decided.js'
import { SessionSeats } from './log-session-seats.js'
import { SessionSending } from './log-session-sending.js'
import { SessionStanding } from './log-session-standing.js'
import { SessionStatus } from './log-session-status.js'
import { SessionSteps } from './log-session-steps.js'
import { SessionSyncing } from './log-session-syncing.js'
import { SessionTables } from './log-session-tables.js'
import { SessionTimes } from './log-session-times.js'
import { SessionVoting } from './log-session-voting.js'
import { SessionWriting } from './log-session-writing.js'
import { AuthorityRoots } from './authority-roots.js'
import { domainsOf } from './domain-records.js'
import { EntryLogs } from './entry-log.js'
import { CostMeter } from './log-costs.js'
import { type KeyOf, LogKeys } from './log-keys.js'
import type { ModulePrograms } from './log-programs.js'
import type { LogSessionDerivationsAccess } from './log-session-derivations.js'
import { assertGenesis } from './log-session-genesis.js'
import type { LogPrincipalIdentity, OrderingKey } from './log-session-identity.js'
import type { SessionMembers } from './log-session-members.js'
import type { DomainStates } from './log-session-states.js'
import { LogSessionStore } from './log-session-store.js'
import type { DomainLogGenesis, LogSessionOptions } from './log-session-types.js'
import { SessionVotes } from './log-session-votes.js'
import { TopicAffinityController } from './log-topic-affinity.js'
import type { SeatSecrets } from './seat-secrets.js'
import { assertKnownOptions, hexToBytes, optionKeys } from '@chronolog/canonical'
import type { VerifierJetRegistry } from '@chronolog/kernel'
import type { BytesStore } from '@chronolog/records'

export type SessionModules = NonNullable<LogSessionOptions['modules']>
const LOG_SESSION_OPTIONS = optionKeys<LogSessionOptions>()([
  'residentTopics', 'topicAffinity', 'logId', 'identity', 'orderingKey', 'gatherMs', 'validates', 'engine', 'tagsFrom', 'host', 'genesis', 'begins', 'programs', 'initialBindings', 'now', 'after', 'computePool', 'finalityJets', 'modules', 'onBindings', 'store', 'signing', 'idlePrefetch',
])
const SESSION_MODULES_OPTIONS = optionKeys<SessionModules>()(['cas', 'sandbox', 'maxMemoryBytes', 'derive'])
/** Refuse `LogSession` options with a key they do not know (`OPTION_UNKNOWN:<key>`), at each level. */
function assertLogSessionOptions(options: LogSessionOptions): void {
  assertKnownOptions(options, LOG_SESSION_OPTIONS, 'LogSession')
  assertKnownOptions(options.modules, SESSION_MODULES_OPTIONS, 'LogSession modules')
  assertDeriveOptions(options.modules?.derive, 'LogSession modules.derive')
}

/** A session that another one makes to read the log beside itself (`SessionChecking`). */
export interface ReadingBeside {
  /** It holds the rules and no other domain. */
  readonly rulesAlone?: boolean
  /** The pages it takes before another goes on, and up to when each domain is wanted. No own base of it stands later. */
  readonly piece?: { readonly until: ReadonlyMap<string, number>; pages: number }
  /** The host it reads at, where that is another than the one the log was opened at (`LogSessionOptions.host`): its places in the store say so. */
  readonly readAt?: LogServiceApi
}

/** What a session has beside its parts. */
export interface SessionBase {
  readonly options: LogSessionOptions
  readonly logId: string
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  /** The key this session signs batches and committee votes with (`LogSessionOptions.orderingKey`); null when it orders nothing. */
  readonly orderingKey: OrderingKey | null
  readonly now: () => number
  /** What this session paid since it opened (`costs()`). */
  readonly meter: CostMeter
  readonly interests: TopicAffinityController
  /** Where the session keeps what it has, and what that writes to. */
  readonly store: LogSessionStore | null
  readonly bytes: BytesStore | null
  /** The keys of this log's people, by their ids. */
  readonly keys: LogKeys
  /** The whole key behind an id, as the signatures want it. */
  readonly keyOf: KeyOf
  /** What this device shows its person's rights with, and hands on to their other devices. */
  readonly seatSecrets: SeatSecrets
  readonly authorityRoots: AuthorityRoots
  /** The programs of the log, over the content this device has; null without `LogSessionOptions.modules`. */
  readonly modulePrograms: ModulePrograms | null
  readonly deriveOptions: SessionModules['derive']
  /** The registry finality verifier jets are asked from first (`LogSessionOptions.finalityJets`). */
  readonly finalityJets: VerifierJetRegistry | null | undefined
  /** The entries of every domain, and the votes on them: entries in a form of their own (docs/ENTRY_FORMAT.md, `entry-log.ts`). */
  readonly entries: EntryLogs
  /** The domains' states as trees, and where their parts are. */
  readonly states: DomainStates
  /** What was voted on each domain (the authority domain included), and this device's own chains. */
  readonly votes: SessionVotes
  /** What only voting members need, loaded when the log asks for it. */
  readonly members: SessionMembers
  /** Where the content that claims name is looked for. */
  readonly claimed: LogSessionDerivationsAccess['claimed']
  readonly rulesAlone: boolean
  readonly piece: NonNullable<ReadingBeside['piece']> | null
  readonly readAt: LogServiceApi | null
  /** Make the parts of another session, which reads this log beside this one. */
  readonly another: (options: LogSessionOptions, reading: ReadingBeside) => SessionParts
}

/** The parts of a session. Each names in its own interface (`…Parts`) what of the others it uses. */
export interface SessionParts extends SessionBase {
  readonly host: SessionHost
  readonly standing: SessionStanding
  readonly guests: SessionGuests
  readonly claims: SessionClaims
  readonly tables: SessionTables
  readonly steps: SessionSteps
  readonly idle: SessionIdle
  readonly content: SessionContent
  readonly publishing: SessionPublishing
  readonly programs: SessionPrograms
  readonly reads: SessionReads
  readonly batches: SessionBatchReads
  readonly final: SessionFinalReads
  readonly commands: SessionCommands
  readonly laws: SessionLaws
  readonly binds: SessionBinds
  readonly keyring: SessionKeyring
  readonly changes: SessionChanges
  readonly copies: SessionCopies
  readonly outbox: SessionOutbox
  readonly authority: SessionAuthority
  readonly seats: SessionSeats
  readonly bases: SessionBases
  readonly roots: SessionRoots
  readonly checking: SessionChecking
  readonly judging: SessionJudging
  readonly lanes: SessionBatchLanes
  readonly committees: SessionCommittees
  readonly givenUp: SessionGivenUp
  readonly decisions: SessionDecisions
  readonly rules: SessionRulesDecided
  readonly status: SessionStatus
  readonly voting: SessionVoting
  readonly asks: SessionAsks
  readonly own: SessionOwnWrites
  readonly rewriting: SessionRewriting
  readonly times: SessionTimes
  readonly work: SessionFoldWork
  readonly folding: SessionFolding
  readonly live: SessionLiveFolds
  readonly saving: SessionFoldSaving
  readonly earlier: SessionOwnBases
  readonly refolding: SessionRefolding
  readonly past: SessionPast
  readonly peers: SessionPeerAccess
  readonly sending: SessionSending
  readonly sync: SessionSyncing
  readonly writing: SessionWriting
  readonly domains: SessionDomains
  readonly life: SessionLife
}

/**
 * Make the parts of a session. Each gets this one object, and may use of the others only once all are there: so not in
 * its constructor, which has `options`, the identity, the clock, the stores and the keys.
 */
export function sessionParts(options: LogSessionOptions, { rulesAlone = false, piece, readAt }: ReadingBeside = {}): SessionParts {
  assertLogSessionOptions(options)
  const { genesis, logId, identity, orderingKey = null } = options
  assertGenesis(genesis, logId)
  if (orderingKey?.publicKeyHex === identity.publicKeyHex) throw new Error('ORDERING_KEY_IN_USE: the session orders with a key of its own, not with its identity')
  const modules = options.modules === undefined ? undefined : { ...options.modules }
  const store = options.store === undefined ? null : new LogSessionStore(options.store, logId)
  const keys = new LogKeys((id, key) => store?.putKey(id, key), hexToBytes(identity.publicKeyHex))
  const parts = {
    options, logId, genesis, identity, orderingKey, store, keys, rulesAlone,
    now: options.now ?? Date.now,
    meter: new CostMeter(),
    interests: new TopicAffinityController(options.topicAffinity),
    bytes: options.store ?? null,
    keyOf: id => {
      const key = keys.get(id)
      if (key !== null) return key
      parts.judging.learnPolicyKeys_()
      return keys.get(id)
    },
    authorityRoots: new AuthorityRoots(),
    modulePrograms: null,
    deriveOptions: captureLogDeriveOptions(modules?.derive),
    finalityJets: options.finalityJets,
    piece: piece ?? null,
    readAt: readAt ?? null,
    another: sessionParts,
  } as { -readonly [K in keyof SessionParts]: SessionParts[K] }
  parts.host = new SessionHost(parts)
  parts.standing = new SessionStanding(parts)
  parts.guests = new SessionGuests(parts)
  parts.claims = new SessionClaims(parts)
  parts.tables = new SessionTables(parts)
  parts.steps = new SessionSteps(parts)
  parts.idle = new SessionIdle(parts)
  parts.content = new SessionContent(parts)
  parts.publishing = new SessionPublishing(parts)
  parts.programs = new SessionPrograms(parts)
  parts.reads = new SessionReads(parts)
  parts.batches = new SessionBatchReads(parts)
  parts.final = new SessionFinalReads(parts)
  parts.commands = new SessionCommands(parts)
  parts.laws = new SessionLaws(parts)
  parts.binds = new SessionBinds(parts)
  parts.keyring = new SessionKeyring(parts)
  parts.changes = new SessionChanges(parts)
  parts.copies = new SessionCopies(parts)
  parts.outbox = new SessionOutbox(parts)
  parts.authority = new SessionAuthority(parts)
  parts.seats = new SessionSeats(parts)
  parts.bases = new SessionBases(parts)
  parts.roots = new SessionRoots(parts)
  parts.checking = new SessionChecking(parts)
  parts.judging = new SessionJudging(parts)
  parts.lanes = new SessionBatchLanes(parts)
  parts.committees = new SessionCommittees(parts)
  parts.givenUp = new SessionGivenUp(parts)
  parts.decisions = new SessionDecisions(parts)
  parts.rules = new SessionRulesDecided(parts)
  parts.status = new SessionStatus(parts)
  parts.voting = new SessionVoting(parts)
  parts.asks = new SessionAsks(parts)
  parts.own = new SessionOwnWrites(parts)
  parts.rewriting = new SessionRewriting(parts)
  parts.times = new SessionTimes(parts)
  parts.work = new SessionFoldWork(parts)
  parts.folding = new SessionFolding(parts)
  parts.live = new SessionLiveFolds(parts)
  parts.saving = new SessionFoldSaving(parts)
  parts.earlier = new SessionOwnBases(parts)
  parts.refolding = new SessionRefolding(parts)
  parts.past = new SessionPast(parts)
  parts.peers = new SessionPeerAccess(parts)
  parts.sending = new SessionSending(parts)
  parts.sync = new SessionSyncing(parts)
  parts.writing = new SessionWriting(parts)
  parts.domains = new SessionDomains(parts)
  parts.life = new SessionLife(parts)
  parts.states = parts.domains.makeStates_()
  const { states, host, life, refolding } = parts
  parts.claimed = { cas: () => parts.modulePrograms?.options.cas, states, get hostHolds() { return host.at_.holds } }
  parts.entries = new EntryLogs(parts.judging.entryHost_())
  parts.votes = new SessionVotes(parts.voting.votesHost_(parts.bytes), identity.id)
  parts.members = parts.voting.makeMembers_(options)
  parts.entries.on((domain, votes) => { refolding.takenVotes_(domain, votes) })
  parts.seatSecrets = parts.keyring.makeSeatSecrets_()
  parts.interests.onChange(() => {
    if (life.closing_ === null && refolding.deferredFoldDomains_.size > 0) void refolding.flushDeferredFolds().catch(() => undefined)
  })
  store?.putGenesis(genesis, options.begins)
  parts.authority.ensureAuthorityView_()
  // Two small reads, of which nobody waits here: the first content asked for is then not looked for in vain
  modules?.cas.loadWhole()?.catch(() => {})
  if (modules !== undefined) parts.modulePrograms = parts.programs.makePrograms_(modules)
  for (const { topic, programHash, initialState } of options.initialBindings ?? []) parts.programs.initialBindings_.push({ domain: parts.domains.domainOf(topic), topic, programHash, initialState: structuredClone(initialState ?? {}) })
  parts.domains.holdDomains_(domainsOf(genesis).records)
  if (parts.lanes.rulesOrdered_()) parts.lanes.readyOrders_().catch(() => undefined)
  return parts
}
