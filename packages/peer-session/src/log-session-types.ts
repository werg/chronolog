import type { BatchBound } from '@chronolog/materializer/batch-program'
import type { BlobReference } from './content-bytes.js'
import type { LogStanding } from './authority-standing.js'
import type { PrincipalId } from '@chronolog/canonical'
import type { EarlierVotes } from './log-session-checkpoint-format.js'
import type { ShownEntry, ShownStep } from '@chronolog/state-tree/signers'
import type { ResolvedSettlement, SettlementPolicy, DomainDecisions } from './log-anchors.js'
import type { VoteFork } from './vote-book.js'
import type { CommitteeKind } from './sequence-member.js'
import type { PackedCertificate, SequencePolicy } from './settled-sequence.js'
import type { SequenceConflict, SequenceWait } from './sequence-runtime.js'
import type { CleanForkReconstructionResult } from '@chronolog/derivations/clean-fork'
import type { ComputeRunner, DomainFoldEngine, GuestLimits, VerifierJetRegistry } from '@chronolog/kernel'
import type { Lacks, WhoMay, ShownRows, WriteResult, CommandOutcomeRecord, DomainProgram, EntryExpectation, EntryRequest, EntryStatement, FactLabel, DomainFoldHeads, LogEntry } from '@chronolog/kernel'
import type { NegentropyMessage } from '@chronolog/kernel/negentropy'
import type { KeptEntry } from './entry-log.js'
import type { WholeKey } from './log-keys.js'
import type { SqliteBuiltinDriver, ReducerSandbox } from '@chronolog/materializer'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import type { ContentAddressedStore } from '@chronolog/records'
import type { BytesStore } from '@chronolog/records'
import type { GenesisSigners } from './authority-signers.js'
import type { Power, RowId } from '@chronolog/authority'
import type { AuthorityRegisters, BindRegister, AuthorityRejection } from './authority-registers.js'
import type { AuthorityAssertion, GenesisGroup, JoinAttestation } from './authority-statements.js'
import type { SignedHostRequest } from './authority-fold.js'
import type { StateRef } from './domain-tree.js'
import type { ResultNode } from './log-result-nodes.js'
import type { LogProgram } from './log-programs.js'
import type { DerivationTableOptions, DerivePolicy } from '@chronolog/materializer/derivation-table'
import type {
  LogPrincipalIdentity,
  OrderingKey,
  GroupLockbox,
} from './log-session-identity.js'
import type { FamilyRefusal, GroupEpochSpec } from './log-session-genesis.js'
import type { LogReader, LogServiceApi } from './log-service-runtime.js'
import type { IdlePrefetchBudget } from './idle-prefetch.js'
import type { TopicAffinityOptions } from './log-topic-affinity.js'
import type { CommitteeClock } from './clock.js'

/** One authority fact a service took, as `LogService.authorityListener` sees it. */
export interface AuthorityChange {
  readonly before: AuthorityRegisters
  readonly after: AuthorityRegisters
  readonly factId: string
  readonly authorTimeMs: number
}

/**
 * How a domain is ordered (docs/SOVEREIGN_DOMAINS.md §2): in authored order `(authorTime, factId)`,
 * final by its signers' votes; or by the certified batches of its verifier (`settled-sequence`), with
 * the facts none has settled yet on top in authored order.
 */
export type OrderingLane = 'authored-order' | 'settled-sequence'

/**
 * What makes a domain final (§3): a verifier and its policy. An anchor policy finalizes authored
 * order, a sequence policy (`sequencerPolicy`, `bftPolicy`, `crashQuorumPolicy`) certifies batches.
 */
export interface VerifierBinding {
  /** A 'finality' registry name (`anchor-quorum`, the standard one), resolved where the binding starts. */
  readonly verifier: string
  readonly policy: SettlementPolicy | SequencePolicy
}

/** A binding that finalizes authored order. */
export interface AnchorBinding extends VerifierBinding {
  readonly policy: SettlementPolicy
}

/** What a domain exposes, one field per concern (§6). */
export interface DomainPrivacy {
  /** `public`, or sealed under a key group's epochs (ML-KEM-768 lockboxes). */
  readonly content: 'public' | { readonly group: string }
  /** `sealed`: envelopes seal the author time and sync items carry time 0. */
  readonly authorTime: 'shown' | 'sealed'
}

/**
 * What a topic sets for itself and all topics below it, down to the next one that says otherwise (docs/ONE_TREE.md). One that sets `order` or
 * `readers` begins a domain: its own history, which goes by the name of that topic. What it leaves out is that of the nearest such topic above it.
 * What stands under `game/*` is for each domain that begins right below `game`, between its own and that of the topic above; it begins none itself.
 */
export interface TopicSettings {
  /** Who orders and signs what is below, and when it is final. */
  readonly order?: VerifierBinding
  /** `public`, or sealed under a key group's epochs (ML-KEM-768 lockboxes). */
  readonly readers?: DomainPrivacy['content']
  readonly authorTime?: DomainPrivacy['authorTime']
  readonly limits?: TopicLimits
  /**
   * The registry names that may be used below: a replica loads only these programs, and a finality binding or a topic binding's
   * interpreter names only these. A topic below can allow fewer, and never others.
   */
  readonly allows?: readonly string[]
  /**
   * How far behind their own time the rules may be that a batch below goes by. If the rules stop, an order goes on for so long and then stops, so
   * that nobody orders by rights from long ago. Absent: the window of the order itself (`SequencePolicy.windowMs`).
   */
  readonly rulesMs?: number
}

/** What one command, and whoever has not joined, may use. What it leaves out is that of the topic above, and a topic below can only have less. */
export interface TopicLimits {
  /** Most fuel one fact may spend folding (`ctx.meter` units); for the root by default `DEFAULT_FACT_FUEL`. */
  readonly fuel?: number
  /** How much guests may write in each domain (`spendGuest`); for the root by default `DEFAULT_GUEST_LIMITS`. */
  readonly guests?: Partial<GuestLimits>
  /** Most open proposals at all places below this one together, 1,024 unless it says otherwise. It takes nothing from the places' own shares. */
  readonly proposals?: number
}

/** A log's settings by topic: `/` is the root, which says at least `order` and `allows`, and `authority` stands for the rules, which have an `order` and nothing else. */
export type LogSettings = Readonly<Record<string, TopicSettings>>

/** A domain as it follows from the settings (`domainsOf`), those of the genesis or as the rules changed them (`settings`): nobody writes it down. */
export interface DomainRecord {
  /** The name of the topic that begins it. */
  readonly domain: string
  readonly finality: VerifierBinding
  readonly privacy: DomainPrivacy
  readonly limits: TopicLimits
  /** `TopicSettings.rulesMs`, where a topic at or above says it. */
  readonly rulesMs?: number
  readonly uses: readonly string[]
}

/** A topic's settings as `createLog` takes them. */
export interface TopicOptions extends Omit<TopicSettings, 'order'> {
  /** Who votes, or certifies the order; for the root and the rules (`authority`) by default the log's `finality`. */
  readonly order?: SettlementPolicy | SequencePolicy
}

export interface ForkOriginMetadata {
  readonly parentLogId: string
  /** The root of the fork family (`familyRootOf` of the parent); absent when the parent is the root. */
  readonly familyRootLogId?: string
  readonly parentThroughMs: number
  readonly forkMode: 'full-history' | 'clean-fork'
  readonly inheritedGroups?: readonly string[]
  /** What the child forked from, so every participant starts from the same base (`ForkBase`). */
  readonly base?: ForkBase
}

/**
 * A fork's base, named: the parent domain's final prefix through `finalThroughMs`, then the tail of
 * facts its creator's fold held beyond it, every fact of the domain in authored order up to
 * `tailThrough`. `tailCount` and `tailDigest` (`forkBaseTailDigest` of their ids) let a participant
 * check it holds exactly that tail, fetch what it lacks, or refuse; never fork from another base.
 */
export interface ForkBase {
  readonly domain: string
  /** The parent domain's final cut (null: nothing was final there). */
  readonly finalThroughMs: number | null
  /** The last tail fact in authored order (null: no tail). */
  readonly tailThrough: { readonly authorTimeMs: number; readonly factId: string } | null
  readonly tailCount: number
  readonly tailDigest: string
}

/** Where a session's change came from: its own work (writes, sync), or another session's store writes. */
export type LogChangeSource = 'local' | 'store'

export interface DomainLogGenesis {
  /** Over the parts all the others are (`genesisLogId`). */
  readonly logId: string
  /** 32 random bytes (hex) that the parts' salts are made of: whoever is shown one part learns nothing of the others. */
  readonly seed: string
  readonly creator: PrincipalId
  readonly createdAtMs: number
  /** The program that says who may do what in the log (a CAS ref: `RIGHTS_REF`). */
  readonly rights: string
  /** The roles that `/` has at the start (a CAS ref: `STANDARD_WORDS_REF`). */
  readonly words: string
  /**
   * The interpreter of the log's JavaScript reducers (a CAS ref): the build that the device which made it came with, whose body the log
   * holds like that of any other program (docs/SOVEREIGN_DOMAINS.md §4). It is the entry `quickjs` of the registry until another one replaces it.
   */
  readonly interpreter: string
  /**
   * Heavy builtin modules the log starts with (name -> CAS ref of the carried body, e.g. `{ sqlite: SQLITE_BUILTIN_REF }`).
   * Each entry seeds a `'builtin'` registry entry at genesis until a `registry_entry` replaces it.
   */
  readonly builtins: Readonly<Record<string, string>>
  /** The groups it starts with (`AuthorityGenesis.groups`). */
  readonly groups: readonly GenesisGroup[]
  /** The powers it starts with, the creator's first (`AuthorityGenesis.powers`). */
  readonly powers: readonly Power[]
  /** Whose keys change who signs for the log, and who counts the days (docs/AUTHORITY_MODEL.md §2.11). */
  readonly signers: GenesisSigners
  /** What topics set from the start, by name. Whoever reads the root gets the log's live signals too. */
  readonly settings: LogSettings
  readonly creatorAccountId?: string
  readonly maxAttestationSkewMs: number
  /** Most writes per principal per tumbling window of `windowMs` (default `DEFAULT_INGRESS_WINDOW_MS`). */
  readonly ingressRateLimit?: { readonly maxPerWindow: number; readonly windowMs?: number }
  readonly origin?: ForkOriginMetadata
}

export interface CreateDomainLogOptions {
  /**
   * Who votes on the rules and on the root where `settings` doesn't say it
   * (default `DEFAULT_SETTLEMENT`: the log's owners and admins, a majority).
   */
  readonly finality?: SettlementPolicy
  readonly creator: LogPrincipalIdentity
  /** Whose keys change who signs: the creator's device and, for the days, the service, unless something else is said (`GenesisSigners`). */
  readonly signers?: Partial<GenesisSigners>
  /**
   * The account the creator signs in as (`genesis.creatorAccountId`): the account owns the log
   * with the creator's key, so its other devices join as owners.
   */
  readonly creatorAccountId?: string
  readonly createdAtMs?: number
  /** What topics set, by name (`/` is the root, `authority` the rules). Default: everybody reads all of it, in one history. */
  readonly settings?: Readonly<Record<string, TopicOptions>>
  /** Initial `'builtin'` registry entries (defaults to `{ sqlite: SQLITE_BUILTIN_REF }`). */
  readonly builtins?: Readonly<Record<string, string>>
  /** Whole keys of the services that say whose a key is: each gets `vouch` at `/` by a power of the genesis. */
  readonly trustedIssuers?: readonly string[]
  /** The groups it starts with, besides `grp:accounts` of whoever signs in (`ACCOUNTS`), unless one of these has that name. */
  readonly groups?: readonly GenesisGroup[]
  /**
   * The powers it starts with, besides the creator's own, which the builder puts first, and those of `trustedIssuers` (default: on a page whose root anybody reads,
   * `role:writer` for `grp:accounts`, every account that these attest. Where `settings['/'].readers` is a key group: none, so a sign-in alone lets nobody in). Whoever is let in on
   * purpose has what that act gives (`app.admit`, `app.createInvite`, `app.answerJoin`: `role:admin` unless they say less). An open page has one for `@anyone` (`openPowers`).
   */
  readonly powers?: readonly Power[]
  readonly maxAttestationSkewMs?: number
  /** Most writes per principal per tumbling window of `windowMs` (default `DEFAULT_INGRESS_WINDOW_MS`). */
  readonly ingressRateLimit?: { readonly maxPerWindow: number; readonly windowMs?: number }
  readonly origin?: ForkOriginMetadata
  /** Key groups the creator starts, each at its first epoch (`groupEpoch`). */
  readonly initialGroups?: readonly GroupEpochSpec[]
  readonly initialLockboxes?: readonly GroupLockbox[]
  /**
   * Authority assertions the creator states in its first fact, before its group epochs: who reads
   * each key group (a power at `keys <group>`), say, so no group is ever without its holders.
   */
  readonly initialAuthority?: readonly AuthorityAssertion[]
}

/** One copy of an entry (docs/ENTRY_FORMAT.md) as a service and a device store it. */
export interface StoredLogEntry {
  readonly pruned?: true
  readonly domain: string
  readonly label: FactLabel
  /** The entry, and the digest of these bytes of it: in a private domain one entry can be sealed more than once. Hex. */
  readonly id: string
  readonly copy: string
  /** The author's date, 0 where the author is hidden. */
  readonly at: number
  /** `encodeEntry`, or `encodeSentEntry` in a private domain. Missing: the log took it back, or a checkpoint stands for it. */
  readonly entry?: Uint8Array
}

/** An entry as it is given to a service. */
export interface GivenEntry {
  readonly entry: Uint8Array
  /** The whole keys of those who signed it and of an entry in it, its author's first: the entry names them by their ids alone. */
  readonly keys: readonly WholeKey[]
}

/** Facts a session learned (`LogSession.onPeerFacts`): the copies of one domain's entries, and where they came from. */
export interface PeerFactEvent {
  readonly domain: string
  /** The copies of the entries it took. */
  readonly copies: readonly string[]
  /** `author`: this device's new writes; `service`: pulled or acknowledged; `peer`: from a link; `store`: reopened. */
  readonly source: 'author' | 'service' | 'peer' | 'store'
  /** For `peer`: the link they came by, when the caller named one; the fabric does not send them back over it. */
  readonly from?: object
}

/** What a session took of a peer's entries: the copies it holds now (`accepted`), those new to it (`added`), and how many it refused. */
export interface PeerIngestResult {
  readonly accepted: readonly string[]
  readonly added: readonly string[]
  readonly rejected: number
  /** Of the rejected those that only the group's members could tell: a link that brought one did nothing wrong. */
  readonly broken: number
}

/** How many hex digits of a hash `BootRequest.has` gives: enough to tell one program from another, at a third of the bytes. */
export const HAS_DIGITS = 16

export interface BootRequest {
  readonly logId: string
  /** Who asks, signed for this request alone (`boot`): a member's answer holds what it may read. Without it, or from someone who may read nothing, the public part. */
  readonly reader?: SignedHostRequest<null>
  /** The service cursor this device holds per domain: the answer's delta starts after it. */
  readonly cursors?: Readonly<Record<string, string>>
  /** `false`: the reader replays from the genesis, so the answer offers no checkpoints (and its delta starts where the reader stands). */
  readonly checkpoints?: boolean
  /** `true`: the page draws from pictures, so the answer brings those beside its checkpoints, before what the checkpoints consist of. */
  readonly pictures?: boolean
  /** The standard programs of the device's build, which the answer then leaves out: the first `HAS_DIGITS` digits of each hash. */
  readonly has?: readonly string[]
}

/**
 * A state of a domain that others start from: its root as the log's signers signed it, in their votes, and where to find what goes along with it.
 * Who takes it checks the votes first (`checkRoot`), and all else against the root.
 */
export interface LogCheckpoint {
  readonly domain: string
  /** Up to when the state has everything: who starts there needs the entries dated later. Nobody signs it here, it stands under the root as well. */
  readonly throughMs: number
  /** One of each signer, enough of them, all with the same root. */
  readonly votes: readonly ShownEntry[]
  /** Votes from before the state's cut that who starts there still needs: the service gives them with the later ones. */
  readonly before: EarlierVotes
  /** The authority's comes with the log's steps, from the genesis to the one these votes stand under. */
  readonly steps?: readonly ShownStep[]
  /** Where its hints are (`encodeCheckpointBundle`), and what goes along with them. */
  readonly bundle?: CheckpointParts
  /** Where readers get the answers a page draws from before it has the state (`Picture`). Gone once one of the domain's entries is withdrawn or hidden: it may show it. */
  readonly picture?: BlobReference
}
/**
 * `roots`, `refs`: the hints, as content. The rest is content the log has anyway, under its own names, so a checkpoint sends only what is new and a reader
 * fetches only what it lacks. Nobody relies on these names: what doesn't come along is loaded when it is needed.
 */
export interface CheckpointParts {
  readonly roots: readonly string[]
  readonly refs: readonly unknown[]
  /** The parts of the state to have first (`LogCheckpointBundle.first`). */
  readonly first?: readonly string[]
  /** What the domain's programs are made of. */
  readonly programs?: readonly string[]
}
/** A checkpoint as a signer hands it to the service. */
export interface PublishedCheckpoint extends LogCheckpoint {
  /** The top part of its state, which leads to all others and to the content they name: the service goes on handing it out when the entries that brought it are gone. Null for the authority. */
  readonly state: string | null
}
export type BootCheckpoint = LogCheckpoint
/** A checkpoint in an answer that has votes of its domain as well: those that are in both stand there, whole, and only their copies' names here (`checkpointWhole`). */
export interface OfferedCheckpoint extends LogCheckpoint {
  readonly among?: readonly string[]
}
export interface BootResponse {
  /** The whole keys of who signed the entries and votes here, each once. */
  readonly keys: readonly WholeKey[]
  /**
   * The domains answered from their beginning: how many entries and votes this answer
   * carries of them (an answer cut short on its way is not taken for the page), and whether more
   * follow `cursors` and `voteCursors`.
   */
  readonly firstPages: Readonly<Record<string, { readonly entries: number; readonly votes: number; readonly more: boolean; readonly since?: number }>>
  readonly deltaEntries: Readonly<Record<string, readonly StoredLogEntry[]>>
  /** Where each domain's delta ended (pass back as `BootRequest.cursors` or to `pullAfter`). */
  readonly cursors: Readonly<Record<string, string>>
  /**
   * The votes on each domain (the authority domain included), the first page, and where it ended
   * (`pullAfter`'s `votesAfter`). None for a domain where the answer goes on from the device's cursor: a pull brings them.
   * Those of a domain it starts from its signed state are from the cut on, and so are its entries. So it does for a device without
   * a cursor of this service, and for one that lacks more than `SIGNED_AHEAD_ENTRIES` entries under that state.
   */
  readonly votes: Readonly<Record<string, readonly StoredLogEntry[]>>
  readonly voteCursors: Readonly<Record<string, string>>
  readonly bestCheckpoints: Readonly<Record<string, OfferedCheckpoint | null>>
  /** The content those checkpoints consist of, as `getContent` answers for it, for the domains a device has no cursor in: it starts from them without asking again. What is missing here is fetched as any content. */
  readonly content: readonly TransferredCasNode[]
  /** Programs that would have come along but for the request's `has`: who asked takes them from what it has. */
  readonly omitted?: readonly string[]
  readonly authenticated: boolean
  readonly principalHex: string | null
  readonly genesis: DomainLogGenesis
  /** The service's clock when it answered, so a device with a wrong clock signs requests it accepts. */
  readonly nowMs: number
  /** The current epoch of each key group. */
  readonly groupEpochs: Readonly<Record<string, string>>
  readonly lockboxes: readonly GroupLockbox[]
  /**
   * Heavy builtins the hosting service expects this log's page to use (`chronolog:sqlite`):
   * the client prefetches their code at low priority (`BuiltinRuntime`).
   * A hint, never a grant: what programs may use is what their bindings say.
   */
  readonly prefetch?: readonly string[]
  /** Domains that this copy has from a signed state on (`CopiesCompared.since`), with no such state here that a new device could start from: who signs states makes the next at once. */
  readonly startless?: readonly string[]
  /** The service has public content that belongs to no log, and gives it to whoever asks without naming one (`getContent`). */
  readonly givesContent?: true
  /** As in `PullAfterResponse`. */
  readonly restored?: string
}

/** What the service says of an entry it holds: enough to know it by. Whoever handed it in has the rest. */
export type EntryReceipt = Pick<StoredLogEntry, 'id' | 'copy' | 'at'> & {
  /** Of a vote that counts: the entries it lists that the service took from nobody so far, at most `MAX_WANTED`. Its voter gives them. */
  readonly wants?: readonly string[]
}

/** The entry declares content of which these nodes are nowhere on the service: whoever has them sends them (`putContent`), and the entry again. */
export interface ContentUnavailable {
  readonly ok: false
  readonly code: 'CONTENT_UNAVAILABLE'
  readonly missing: readonly string[]
  readonly reason: string
  /** The device that handed it in found one of them nowhere either. No service says that. */
  readonly nowhere?: true
}

/** An entry handed to a service. `lockboxes`: of the epochs that an entry of the authority starts or lists. They are kept with it, and it is taken only with all of them. */
export interface SubmittedEntry extends GivenEntry {
  readonly lockboxes?: readonly GroupLockbox[]
}

export interface SubmitEntriesParams {
  readonly domain: string
  readonly items: readonly SubmittedEntry[]
  /** Small public content that they name, stored with them. */
  readonly content?: PutContentRequest
  /** Of the authority: what the log has past these cursors is answered along with the last one taken (`page`). */
  readonly after?: { readonly entries: string; readonly votes: string } & LogReader
}

/** Why a service did not take an entry. */
export type SubmitRefusal = Extract<SubmitEntryResult, { readonly ok: false }>
/** What comes with `AUTHORITY_RULE_ASKS`: whose agreement a change takes (docs/POWERS.md §5). */
export interface RuleAsks {
  /** The rules that it doesn't meet. */
  readonly rules?: readonly RowId[]
  /** Each of them can be met by signatures in the entry itself: an approval, say. */
  readonly together?: true
  /** What to propose for the same change. */
  readonly assertions?: readonly AuthorityAssertion[]
}
/** Why the authority has none of a change. */
export type AuthorityRefusal =
  | { readonly ok: false; readonly code: AuthorityRejection | 'ENTRY_INVALID' | 'INVALID_SIGNATURE' | 'PRINCIPAL_SUSPENDED' | 'LOCKBOX_REJECTED' | 'BEFORE_GENESIS'; readonly reason: string; readonly lacks?: Pick<Lacks, 'word' | 'at'> } & RuleAsks
  | ContentUnavailable
  | { readonly ok: false; readonly code: 'FACT_FROM_FUTURE'; readonly retryAtMs: number; readonly reason: string }
  /** By a key that is not on the page, whose clock is behind (`LogService.selfAdmit`): it dates the entry by `nowMs` and sends it again. */
  | { readonly ok: false; readonly code: 'FACT_STALE'; readonly nowMs: number; readonly reason: string }

/** What a device from outside gets for its change (`LogService.selfAdmit`). */
export interface SelfAdmitted {
  readonly ok: true
  readonly entry: EntryReceipt
  readonly lockboxes: readonly GroupLockbox[]
  readonly genesis: DomainLogGenesis | null
  readonly standing: LogStanding | null
  /** Optional first boot answer piggybacked onto `selfAdmit` when the caller supplied a `BootRequest` and became readable. */
  readonly boot?: BootResponse
}

/** `deduplicated`: the log says it already, in another entry, and this one was not stored. */
export type SubmitEntryResult =
  /** `clock`: what the service's clock said when the entry came, where its date is another; `by`: it votes on the domain, by this name (`LogSession.noteVoterClock`). */
  | { readonly ok: true; readonly entry: EntryReceipt; readonly page?: PullAfterResponse; readonly deduplicated?: true; readonly clock?: { readonly by?: PrincipalId; readonly at: number } }
  | AuthorityRefusal
  | {
      readonly ok: false
      readonly code: 'EPOCH_ROTATION_REQUIRED'
      readonly group: string
      readonly currentEpoch: string
      readonly epoch: string
    }
  /** Sealed under an epoch that the service has not heard of (yet). */
  | { readonly ok: false; readonly code: 'EPOCH_UNKNOWN'; readonly reason: string }
  | {
      readonly ok: false
      readonly code: 'INGRESS_RATE_LIMITED'
      readonly principalHex: string
      readonly bucket: bigint
    }
  | {
      readonly ok: false
      /** `KEY_NEEDED`: it came without the key of somebody who signed it, and doesn't hold with what the service has. It is to come again with the keys. */
      readonly code: 'UNAUTHORIZED' | 'PRINCIPAL_SUSPENDED' | 'ENTRY_INVALID' | 'INVALID_SIGNATURE' | 'KEY_NEEDED' | 'UNKNOWN_DOMAIN' | 'UNKNOWN_LOG' | 'BEFORE_GENESIS'
        | FamilyRefusal
      readonly reason: string
    }
  | ContentUnavailable
  /**
   * Its author's key has no right in a domain whose programs decide themselves what a key may do. The service runs none and keeps no such entry
   * by itself: it handed it on to so many voters, and takes it once one of them names it. The author's session keeps it queued.
   */
  | { readonly ok: false; readonly code: 'VOTERS_JUDGE'; readonly voters: number; readonly reason: string }
  /**
   * Dated further ahead of the service's clock than the domain allows. Nothing is wrong with the
   * entry: replicas hold it until due, and the author's session keeps it queued and sends it again.
   */
  | { readonly ok: false; readonly code: 'FACT_FROM_FUTURE'; readonly retryAtMs: number; readonly reason: string }
  /**
   * Sealed under a key-group epoch a reader's `until` passed before the fact's author time
   * (`epochReaderExpired`): the author's session keeps it queued, starts the next epoch and sends it
   * again under the new key.
   */
  | { readonly ok: false; readonly code: 'EPOCH_EXPIRED'; readonly group: string; readonly epoch: string; readonly reason: string }

/** What one copy of a log asks another as they compare (`LogService.compareCopies`), by domain, or by the domain of the votes on one. */
export type CopyMessages = Readonly<Record<string, NegentropyMessage>>

export interface CopyCompared {
  /** Null: this one is compared. */
  readonly nextMessage: NegentropyMessage | null
  /** Copies there that are missing here. */
  readonly haveIds: readonly string[]
  /** Copies here that are missing there. */
  readonly needIds: readonly string[]
}

export interface CopiesCompared {
  readonly domains: Readonly<Record<string, CopyCompared>>
  /** The cursor where everything there ends, of each domain. */
  readonly next: string
  /** Content that the log names and that isn't there, some of it where that is much (`MAX_LACKS_NAMED`). */
  readonly lacks: readonly string[]
  /**
   * The domains that aren't there from their beginning, since whoever gave the log there started from a signed state: what is
   * dated later than this is there, and the state stands for the rest. All of the authority is there always.
   */
  readonly since?: Readonly<Record<string, number>>
}

/** What a `give_copy` request says of the page beside it: its domain, and what ends with it. `domain`: the giver has no more entries of it; `log`: it has given all. */
export interface CopyStep {
  readonly domain: string
  readonly end: 'page' | 'domain' | 'log'
  /** With the end of a domain: now all is there that is dated later than this (`CopiesCompared.since`), or simply all (-1). */
  readonly since?: number
}

/** Some of what one copy of a log has of a domain, for another (`LogService.giveCopy`). */
export interface CopyPage {
  /** Where the other doesn't have the log yet. */
  readonly genesis?: DomainLogGenesis
  readonly domain: string
  readonly entries?: readonly StoredLogEntry[]
  /** Votes on `domain`, as they were given. */
  readonly votes?: readonly Uint8Array[]
  /** The whole keys of who signed these, each once. */
  readonly keys: readonly WholeKey[]
}

/** A CAS node in transit between services. */
/**
 * A scratchpad's content for a fold: what the fold fetches (read-ahead included) goes into this
 * overlay, never into the session's store, and stops once `signal` aborts.
 */
export interface FoldScratch {
  readonly cas: ContentAddressedStore
  readonly signal: AbortSignal
}

export interface TransferredCasNode {
  readonly hash: string
  readonly encoded: Uint8Array
  readonly partition: 'public' | 'private'
  /** What it links, in an answer to who asked for that (`getContent`'s `links`). */
  readonly links?: readonly string[]
}

export interface PutContentBody {
  readonly nodes: readonly TransferredCasNode[]
  readonly roots: readonly string[]
  /** Roots that the claims of a stored entry name (`claimedContent`), by its domain and copy: they are kept as long as its contents are. */
  readonly results?: readonly (readonly [domain: string, copy: string, roots: readonly string[]])[]
  readonly credential?: { readonly accountId: string } & JoinAttestation
}

export type PutContentRequest = SignedHostRequest<PutContentBody>

/** An admitted entry waiting to be stored. */
export interface PendingEntry {
  readonly pendingIndex: number
  readonly row: StoredLogEntry
  /** What it says, where it is in clear. */
  readonly said: LogEntry | null
  /** The whole keys of those who signed it. */
  readonly keys: readonly WholeKey[]
  /** What it names, as a vote, that isn't here. */
  readonly wants: readonly string[]
}

/** A relayed signal as a reader receives it. */
export interface RelayedSignal {
  /** Live delivery only. Entries as the service took them (and optional small inline public CAS diff nodes), already
   * available by unauthenticated public pull. Never advances a service cursor or supplies evidence of settlement. */
  readonly publicBatch?: {
    readonly domain: string
    readonly entries: readonly GivenEntry[]
    readonly results?: readonly ResultNode[]
  }
  readonly seq: number
  /**
   * The id of the sender's key, as the relay read it from the
   * frame; or the service's own, for its notices. Receivers verify the frame, never this field.
   */
  readonly from: string
  /** The recipient's key id, or null for every reader. */
  readonly to: string | null
  readonly topic: string
  readonly payload: unknown
  readonly sentAtMs: number
}

/** What a service offers a log creator: its clock, the key it votes with and its guest-attestation issuer key, when it has them. */
export interface LogServiceInfo {
  readonly nowMs: number
  /** The key the service votes with, for logs whose settlement policy lists it (`notaryPolicy`). */
  readonly voterId?: string
  /** The key the service signs guest join attestations with (a log's default `trustedIssuers`). */
  readonly issuerPublicKeyHex?: string
}

/** A genesis the creator built (`createLog`), with the signed entries that settle with it. */
export interface OpenLogParams {
  readonly genesis: DomainLogGenesis
  /** The log's first entries (say, the `group_epoch` of its first key groups, then what it seals under it), stored with it or not at all. */
  readonly entries?: readonly JointEntry[]
  /** Content those entries name. */
  readonly content?: PutContentRequest
}

/** One entry of a joint write (`LogService.submitTogether`), of any domain, `authority` too. */
export interface JointEntry extends SubmittedEntry {
  readonly domain: string
}

/** The receipts of all entries of a joint write, in order; or which one was refused and why, and nothing is stored. */
export type SubmitTogetherResult =
  | { readonly ok: true; readonly entries: readonly EntryReceipt[] }
  | { readonly ok: false; readonly index: number; readonly refusal: SubmitRefusal }

/** The key of an epoch a `group_epoch` assertion starts, with this member's pseudonym seed of it (`LogSession.submitAuthority`'s `epochKeys`). */
export interface StartingEpochKey {
  readonly group: string
  readonly key: Uint8Array
  readonly pseudonymSeed?: Uint8Array
}

/**
 * What became of a change of the authority (`LogSession.submitAuthority`). `sent`: a service has it. Without that only this device does, and those linked
 * to it: it goes on by itself (`LogSession.ownChanges`).
 */
export type AuthorityFactResult =
  | { readonly ok: true; readonly entry: EntryReceipt; readonly factId: string; readonly sent: boolean; readonly deduplicated?: true }
  | AuthorityRefusal

/** A change of the authority made on this device that is not in force for everybody yet, or never will be (`LogSession.ownChanges`). */
export interface OwnChange {
  readonly id: string
  readonly atMs: number
  readonly says: readonly AuthorityAssertion[]
  /**
   * - `here`: this device has it, and who is linked to it. No service does;
   * - `sent`: a service has it, and those who sign for the log haven't closed its time yet;
   * - `late`: they closed it without this one. It is about to be written again;
   * - `refused`: it has no effect, and isn't written again (`refusal`), until its person has seen that (`LogSession.dismissChange`).
   */
  readonly state: 'here' | 'sent' | 'late' | 'refused'
  readonly refusal?: { readonly code: string; readonly reason?: string }
}

/** A change made here that came too late. `says`: what is to be said again; the keys of `groups` came with it. `moot`: nothing is, and why its person should hear. */
export interface LateChange {
  readonly id: string
  readonly says: readonly AuthorityAssertion[]
  readonly groups: readonly string[]
  /** What it showed of other logs (docs/SHOWN.md): it goes along. */
  readonly shown?: ShownWithKeys
  readonly moot?: { readonly code: string; readonly reason?: string }
}

/**
 * What `LogSession.bindTopic` did: the `bind` fact it submitted, or for an upgrade of a bound topic
 * what `rebindTopic` did (`submitted: false` when the topic already ran that program).
 */
export type BindTopicResult = Exclude<AuthorityFactResult, { readonly ok: false }> | RebindTopicResult

/** What a command of a batch program may do, by its bytes alone (`LogSession.boundOf`). */
export interface BatchPayloadBound {
  readonly fuel: number
  readonly topics: readonly { readonly name: string; readonly how: 'read' | 'write' | 'add' }[]
}

/** What a program says of an input that it is to be asked below another one (`LogSession.boundBelow`). */
export type BatchBoundBelow = Pick<BatchBound, 'fuel' | 'uses' | 'signers'>

export interface BatchFinalState {
  readonly state: StateRef
  readonly topicsRoot: Uint8Array
  readonly cut: FinalCut
  readonly binding: BindRegister
}

/**
 * What the device that binds a batch program finds before it writes anything: the program can't take over what the topics hold now, or it doesn't take what it is
 * to begin with (or can't run at all). In the log the first would leave the program before in place, and the second a program that begins with nothing.
 */
export interface BatchBindRefused { readonly ok: false; readonly code: 'BATCH_PROGRAM_NOT_FOLLOWED' | 'BATCH_GENESIS_REFUSED'; readonly reason: string }

/**
 * What `LogSession.rebindTopic` did: `submitted: false` when the topic already ran the program (no
 * fact), else the `rebind` fact it submitted. `programHash` is the program's `bindingProgramHash`.
 */
export type RebindTopicResult =
  | { readonly ok: true; readonly submitted: false; readonly programHash: string }
  | { readonly ok: true; readonly submitted: true; readonly programHash: string; readonly factId: string }
  | BatchBindRefused
  /** Where a rule asks (`RuleAsks`), the program is at the service already. */
  | Extract<AuthorityFactResult, { readonly ok: false }>

/** The state of one domain at a moment, of the log or of a branch: all that a read of it goes by. */
export interface DomainCut {
  readonly label: string
  readonly stateRoot: string
  readonly states: ReadonlyMap<string, unknown>
  /** The program hash each bound topic runs. */
  readonly topicPrograms: ReadonlyMap<string, string>
  /** The program a topic runs, if this device can run it. */
  programOf(topic: string): LogProgram | undefined
  /** Each topic's cryptographic state commitment digest (changes on any state mutation, including out-of-order concurrent inserts). */
  readonly topicRoots: ReadonlyMap<string, string>
  /** The fold's topic and author heads at the capture, as programs read them: `topics` has each written topic's last accepted write, as `LogEntry.expects` names it. */
  readonly foldHeads: DomainFoldHeads
  /** The results each topic keeps at the capture. */
  readonly results: (topic: string) => readonly WriteResult[]
}

/** What a read view shows. */
export interface StateSnapshot {
  readonly stateRoot: string
  readonly authorityRoot: string | null
  readonly bindingsRoot: string
  readonly domains: ReadonlyMap<string, DomainCut>
  /** Who may do what, as of the capture. Undefined: nobody has read the log's authority here. */
  readonly whoMay: WhoMay | undefined
}

/** A snapshot of the log itself, which also knows what it folded and how final that is. */
export interface LogSessionSnapshot extends StateSnapshot {
  readonly domains: ReadonlyMap<string, DomainCut & {
    /** The commands this state folded, in fold order (`LogSession.foldedCommands`). */
    readonly folded: FoldedCut
    /** What this state rests on (`LogReadView.evidenceForDomain`), as of the capture. */
    readonly evidence: DomainReadEvidence
  }>
}

/**
 * What a read of one domain rests on (`LogReadView.evidenceForDomain`, docs/FINALITY.md "Read
 * evidence"): the facts its state folds and how final they are, how that state was computed, and
 * how much of the domain's history this device holds. It reports the decisions `factStatus`,
 * `finality`, `whenFinal` and `queryFinal` make, as of the capture; it is no finality API of its own.
 */
export interface DomainReadEvidence {
  readonly domain: string
  readonly ordering: {
    /** `final`: the state folds final facts only; `provisional`: facts not final yet show on top of them. */
    readonly state: 'final' | 'provisional'
    /** The domain's final cut (author time); `null` while nothing is final. */
    readonly finalThroughMs: number | null
    /** Final facts the state folds, a checkpoint's included (`DomainFinality.finalCount`). */
    readonly final: number
    /** Facts it folds on top of them that are not final yet: each `accepted` or `provisional` in `factStatus`. */
    readonly provisional: number
    /** Facts refused (late or before the genesis): out of the state (`DomainFinality.refused`). */
    readonly refused: number
    /** On the `settled-sequence` lane: the settled height the final facts end at. */
    readonly sequence?: SequenceCut
  }
  /**
   * `local-replay`: this device folded every fact itself (with the derivation answers and claims its
   * replica policy takes). `checkpoint-trusted`: it started from a checkpoint whose claim a principal
   * entitled to vote on the domain signed, and folded the facts after it.
   */
  readonly computation:
    | { readonly kind: 'local-replay' }
    | { readonly kind: 'checkpoint-trusted'; readonly throughMs: number; readonly stateRoot: string; readonly entryCount: number }
  /**
   * `history-complete`: this device holds the domain's facts from its genesis. `checkpoint`: none
   * at or before the checkpoint it started from. `pruned`: the service dropped history this device
   * had not read yet; the state stops before it until a newer checkpoint is installed.
   */
  readonly availability:
    | { readonly kind: 'history-complete' }
    | { readonly kind: 'checkpoint'; readonly throughMs: number }
    | { readonly kind: 'pruned' }
}

/** Where a read of the past stops (`LogSession.snapshotAt`): just after a fact in this device's fold order, or at a time. */
export type LogMomentTarget = { readonly factId: string } | { readonly atMs: number }

/** A step a read of the past cannot answer without running it: its domain shows the state before its fact. */
export interface LogMomentPending {
  readonly domain: string
  readonly factId: string
  /** Why it waits (`DERIVATION_AWAITING_ATTESTATION:<drv>`, missing content, ...). */
  readonly reason: string
}

/** The moment a read of the past shows. */
export interface LogMoment {
  /** The last fact at or before it in this device's fold order (`null`: none). */
  readonly factId: string | null
  readonly authorTimeMs: number
  /** Whether every domain it shows is final through it: no fact can still change what it shows. */
  readonly final: boolean
  /** Steps it could not answer without running them, one per domain at most. */
  readonly pending: readonly LogMomentPending[]
  /** Private domains it leaves out: this device could not read them then (`then`) or cannot now (`now`). */
  readonly withheld: readonly { readonly domain: string; readonly access: 'then' | 'now' }[]
}

/** What a read of the past cost: facts reused from engines this device kept, and facts folded again. */
export interface LogMomentCost {
  /** Facts the engines it started from had already folded (kept copies, the live or settled fold). */
  readonly reused: number
  /** Facts it folded on top of them, with recorded answers and trusted claims only. */
  readonly folded: number
}

/** A read of the past (`LogSession.snapshotAt`): a snapshot of that moment, never pinned. */
export interface LogMomentSnapshot {
  readonly snapshot: LogSessionSnapshot
  readonly at: LogMoment
  readonly cost: LogMomentCost
}

/** What one domain's captured state folded: immutable references, read lazily. */
export interface FoldedCut {
  /** The final records; the state folded the first `settledCount`. */
  readonly settled: readonly SettledCommandRecord[]
  readonly settledCount: number
  /** The provisional facts folded after them, in fold order. */
  readonly provisional: readonly LogEntry[]
  /**
   * What its votes had decided when this was folded: the one record of how far this device has worked the domain out.
   * Whatever a reader can ask goes by it, so that what counts as final is in the state too. `null`: nobody decides there.
   */
  readonly decided: DomainDecisions | null
  /** The engine holding their outcomes (outcomes of folded facts never change in it). */
  readonly engine: DomainFoldEngine
}

/** A domain state an isolated candidate reads (`LogSession.openCandidate`). */
export interface CandidateState {
  topicState(topic: string): unknown
  /** The fact id of `topic`'s last accepted write; `null` while none changed it. */
  topicLastOp(topic: string): string | null
  /** The topic's `query(state, input, ctx)` against this state. */
  query(topic: string, input: unknown): Promise<unknown>
}

/** A program a candidate runs a topic under instead of its binding's (`LogSession.openCandidate`). */
export type CandidateProgram = Pick<BindRegister, 'module' | 'exportName' | 'imports' | 'builtins' | 'config'>

/** What a candidate runs in place of what the log has now (`LogSession.openCandidate`). */
export interface CandidateOptions {
  /** Topics it runs under other JavaScript programs, with their state as it is. */
  readonly programs?: Readonly<Record<string, CandidateProgram>>
  /**
   * It goes on as if these acts of the log's authority had just been carried out, such as those of a proposal that waits: programs of every kind take the state
   * over as they would in the log. Only the `bind` and `rebind` of its domain count, and what else they change, such as who may do what, stays as it is.
   * `CANDIDATE_BIND_REFUSED`: the program can't take over, and in the log the one before it would go on.
   */
  readonly after?: readonly AuthorityAssertion[]
}

/** What an entry shows of other logs, and the whole keys behind the words in it (they go beside it, `signersOf`, or into what is sealed). */
export interface ShownWithKeys { readonly rows: readonly ShownRows[]; readonly keys: readonly WholeKey[] }

export interface CandidateSimulationOptions {
  readonly authorTimeMs?: number
  readonly request?: EntryRequest
  /** The family's root log, if its other logs may take the write over. */
  readonly family?: string | null
  readonly expects?: readonly EntryExpectation[]
  /** Content ids the write declares beyond its parts' references (`LogSubmission.content`): what its programs may read. */
  readonly content?: readonly string[]
  readonly shown?: ShownWithKeys
  /** Whose write it is, and what the entry says of that: this device's, if nothing is said. */
  readonly by?: { readonly id: PrincipalId; readonly notes: readonly EntryStatement[] }
  /** Stops a one-shot run of this simulation on a run lane at once (`modules.derive.runLane`); it then rejects with the reason. */
  readonly signal?: AbortSignal
}

/** What a write would do (`LogSession.simulateCommand`). */
export interface CommandSimulation {
  readonly outcomes: readonly CommandOutcomeRecord[]
  /** Those of the topics that the caller named (`states`). */
  readonly topicStates: Readonly<Record<string, unknown>>
  /** Each command was accepted, kept the state it found (`keep: true`) and sent nothing to another topic: it answers, and changes nothing. */
  readonly onlyRead: boolean
}

/** An isolated candidate of one domain (`LogSession.openCandidate`): its base state, and what writes do to it. */
export interface DomainCandidate extends CandidateState {
  readonly domain: string
  /** Fold `parts` as one write signed here onto a fresh copy of the base: the outcome and the state after it. */
  simulate(
    parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[],
    options?: CandidateSimulationOptions,
  ): Promise<CandidateState & { readonly factId: string; readonly outcomes: readonly CommandOutcomeRecord[]; readonly onlyRead: boolean }>
}

/** A command a state folded (`LogSession.foldedCommands`): final or provisional. */
/** The family command an import carries (`SettledCommand.imported`). */
export interface ImportedCommand {
  readonly factId: string
  readonly authorTimeMs: number | null
  readonly importerHex: PrincipalId
}

export interface FoldedCommand {
  readonly domain: string
  readonly factId: string
  /** Who wrote it, by the id of their key. */
  readonly authorHex: PrincipalId
  readonly authorTimeMs: number | null
  /** The request it carries, as programs see it (`tx.operationId`). */
  readonly operationId: string
  /** The log hid its content (`SettledCommand.hidden`). */
  readonly hidden?: true
  /** Present on an import (`SettledCommand.imported`). */
  readonly imported?: ImportedCommand
  /** Whether it is final (`LogSession.factStatus`). */
  readonly final: boolean
  readonly parts: SettledCommand['parts']
}

/** Claims a session found contradicted (`LogSession.derivationEvidence`). */
export type DerivationEvidence =
  | { readonly kind: 'dispute'; readonly domain: string; readonly topic: string; readonly drvHash: string; readonly outputs: readonly { readonly outputRoot: string; readonly readsRoot: string; readonly signers: readonly string[] }[] }
  | { readonly kind: 'equivocation'; readonly domain: string; readonly topic: string; readonly drvHash: string; readonly signerHex: string; readonly readsRoot: string }
  /** `pinned`: the contradicted build is the one a run's pinned packages name (`tool.builds`); no signer claimed it (`claimers` is empty). */
  | { readonly kind: 'overturn'; readonly domain: string; readonly topic: string; readonly drvHash: string; readonly claimedOutputRoot: string; readonly executedOutputRoot: string; readonly claimers: readonly string[]; readonly pinned?: true }

/**
 * Which claimed answers a replica runs itself: `never`; `always`; or `{ sample: n }`, about one in
 * `n`, picked by `seed` (default: this replica's key) and the derivation, so replicas audit
 * different answers and one replica audits the same ones after a reopen.
 */
export type VerificationPolicy = 'never' | 'always' | { readonly sample: number; readonly seed?: string }

/** A verification policy, or one per topic and per domain (`modules.derive.verify`): topic, then domain, then default. */
export type VerifySetting = VerificationPolicy | {
  readonly default?: VerificationPolicy
  readonly domains?: Readonly<Record<string, VerificationPolicy>>
  readonly topics?: Readonly<Record<string, VerificationPolicy>>
}

export interface LogSessionOptions {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  /**
   * The key this session orders with, when a domain's sequence policy names it: it signs the batches of
   * a sequencer, or a committee member's votes, and nothing else. It is no device of the log and holds
   * no role (`ORDERING_KEY_IN_USE`). `identity` signs everything else and reads the facts, so in a
   * private domain it has to be a member that holds the group's key.
   */
  readonly orderingKey?: OrderingKey
  /**
   * How long this device gathers what others hold before its first batch, once a step of the log's signers makes it an
   * orderer in place of another (default: ten minutes). What it isn't shown by then falls away.
   */
  readonly gatherMs?: number
  /**
   * Whether this device votes where members vote while they are there (docs/FINALITY.md#members-who-validate-while-present), as far as it may. Default true. Say false on a
   * battery or mobile data, say; `LogSession.validates` changes it at any time.
   */
  readonly validates?: boolean
  /**
   * How to load what voters agree by, for closings (docs/FINALITY.md): `loadCommitteeEngine` of `./native`, or
   * `createCommitteeEngine` over bytes the caller fetches. Asked for only when a domain of this device needs a closing.
   * Without it this device counts closings and votes, and leaves the agreeing on them to other voters.
   */
  readonly engine?: (kind: CommitteeKind) => Promise<ProtocolEngineFactory>
  /** From how many voters on a group's votes go by tag (docs/FINALITY.md, "Votes by tag"). For tests. */
  readonly tagsFrom?: number
  readonly host?: LogServiceApi | null
  /** The log's genesis (checked against `logId`). */
  readonly genesis: DomainLogGenesis
  /**
   * The first entries of a log that this device made itself (`buildLogGenesis`), with nobody asked. It works on it at once. The first
   * time its host answers and doesn't have the log, the session opens it there with these and hands over what was written since. A
   * session over a store that has the log already pays no attention to them.
   */
  readonly begins?: readonly GivenEntry[]
  readonly programs?: readonly DomainProgram[]
  readonly initialBindings?: readonly { readonly topic: string; readonly programHash: string; readonly initialState?: unknown }[]
  /** This device's wall clock (author times, request and boot-proof issue times); defaults to `Date.now`. */
  readonly now?: () => number
  /** How voters wait for each other in an agreement; whoever gives a `now` that stands still gives this too. Defaults to the system's timers. */
  readonly after?: CommitteeClock['after']
  /**
   * The device's compute pool (`@chronolog/kernel` compute-pool.ts). While its workers run, the
   * signatures of a batch of peer or service facts are checked there first
   * and the session's own checks find the receipts. Nothing it accepts or rejects changes.
   */
  readonly computePool?: ComputeRunner | null
  /**
   * The registry finality verifier jets are asked from first (default: the process default; null:
   * no jets, every verifier program runs in the sandbox). Jets only accelerate: decisions are the
   * same without them. The standard verifiers' jets answer from the finality runtime's own registry
   * and are never registered here (`LogSession.finalityJetDiagnostics`).
   */
  readonly finalityJets?: VerifierJetRegistry | null
  /**
   * Run topics bound on-log (`bind` assertions) to pinned modules: the content store holding (and
   * receiving) their code, and the reducer sandbox that runs it. Without them, only `programs`
   * given here run.
   */
  readonly modules?: {
    readonly cas: ContentAddressedStore
    readonly sandbox: ReducerSandbox
    readonly maxMemoryBytes?: number
    /**
     * Whom this replica believes about derivation outputs (`chronolog:derive`, granted to a binding
     * whose config names the descriptors it may run as `derive: { descriptors: [...] }`). Without
     * it every derivation runs here.
     */
    readonly derive?: {
      readonly policy: DerivePolicy
      /** Which hidden programs, and which roots of modules, this replica trusts when it takes a process proof in place of a run. The verifier itself is a part of this package and loads when something needs it. */
      readonly processProofs?: NonNullable<DerivationTableOptions['processProofs']>
      /**
       * Which answers taken from claims this replica runs itself (`VerificationPolicy`), before a
       * final read (`queryFinal`, so an effect released from it) or a checkpoint leaves it. One
       * policy, or one per topic and per domain, the most specific winning. Unset: every one
       * before a final read (`always`: an effect is irreversible), none before a checkpoint
       * (`never`: a reader checks what it uses). A contradicted answer is reported
       * (`derivationEvidence`) and the domain folds again. Display never waits on verification.
       */
      readonly verify?: VerifySetting
      /**
       * Where a write this device prepares with an `AbortSignal` runs its one-shot derivations
       * (`createWasiRunLane`): on a thread an abort ends at once. Without it such a run finishes
       * before the abort takes effect.
       */
      readonly runLane?: NonNullable<DerivationTableOptions['runLane']>
    }
  }
  /**
   * The log's bindings changed (`bindings()`): called after the authority is pulled or a checkpoint
   * installed, before the domains fold under the new bindings.
   */
  readonly onBindings?: () => void
  /**
   * The device's local store: the session keeps its facts, settlements, cursors, outbox, authority
   * and keys there, and `LogSession.open` restores them, so it authors offline and survives reloads.
   */
  readonly store?: BytesStore
  /**
   * What `orderingKey` signed, opened for this log and that key. A sequencer's batches and the votes in
   * every committee are written there before anyone sees them, and none is signed that the journal can't
   * answer for. `joinCommittee` needs it. A key found in use elsewhere, or a journal that is a copy from
   * before, makes `publishBatches` throw (`CONSENSUS_SIGNED_ELSEWHERE`, `CONSENSUS_JOURNAL_BEHIND`), and
   * nothing is signed. A sequencer without a journal has only `store` to remember what was signed, so a
   * copy of it that is started again can sign twice.
   */
  readonly signing?: ProtocolStepJournal
  /**
   * Idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch): while nothing else runs, fetch at full speed
   * what this replica will likely need (the rest of an image it resumed, the working sets of
   * processes and machines it follows, their programs, the content recent facts name, and what
   * `prefetch` asks for). Any demand read or fold preempts it at once. Changes only what the store
   * holds. `false` turns it off. Default on.
   */
  readonly idlePrefetch?: false | IdlePrefetchOptions
  /** Only these topics require synchronous raw state on reopen. [] uses async demand paging throughout. */
  readonly residentTopics?: readonly string[]
  /** Per-topic interest group & sparing background update configuration (`session.interests`). */
  readonly topicAffinity?: TopicAffinityOptions
}

/** How a session prefetches while idle (`LogSessionOptions.idlePrefetch`). */
export interface IdlePrefetchOptions {
  /** Failed speculative jobs. Budget limits, cancellation and preemption are normal stops. */
  readonly onError?: (error: unknown) => void
  /** The storage ceiling (default `DEFAULT_IDLE_PREFETCH_BUDGET`: 1 GiB, or the store's free space if less). */
  readonly budget?: Partial<IdlePrefetchBudget>
  /**
   * The user asks to save data: no speculative prefetch (an image this session resumed still
   * fills). Default: `navigator.connection.saveData`, read before every request.
   */
  readonly saveData?: boolean | (() => boolean)
  /** The store's free bytes (default: `navigator.storage.estimate()`), read once. */
  readonly storageFree?: () => Promise<number | undefined>
  /** Whether the page is visible (default: `document.visibilityState`, visible without a document). */
  readonly visible?: () => boolean
  /** Runs low-priority work (default: `requestIdleCallback`, else a macrotask). */
  readonly schedule?: (work: () => void) => void
}

export interface SessionSyncResult {
  readonly pulledCount: number
  readonly pushedCount: number
  readonly rewrappedCount: number
  readonly rejected: readonly { readonly factId: string; readonly code: string; readonly reason?: string }[]
}

/**
 * How long a fork lives: `in-memory` in the returned engine only, `ephemeral` and `persistent` as a
 * log of its own on the session's service.
 */
export type ForkLifetime = 'in-memory' | 'ephemeral' | 'persistent'

/** A fork starts from what this device shows of the domain now, its base named (`ForkBase`), or from `at`. */
export interface SessionForkOptions {
  readonly lifetime: ForkLifetime
  /** All of the state, its groups under new keys (default) vs. disclosure-scoped clean-fork reconstruction. */
  readonly forkMode?: 'full-history' | 'clean-fork'
  /** A past moment's base (`LogSession.branchBaseAt`) instead of this device's current view. */
  readonly at?: { readonly base: ForkBase; readonly tail: readonly LogEntry[]; readonly engine: DomainFoldEngine }
  /** A topic of the domain to fork; by default the root. */
  readonly topic?: string
  /** Optional SQLite-CAS inputs for `forkMode: 'clean-fork'` disclosure-scoped reconstruction via `@chronolog/derivations`. */
  readonly cleanForkSql?: {
    readonly driver: SqliteBuiltinDriver
    readonly cas: ContentAddressedStore
    readonly sourceDbRoot: string
    readonly permittedTables?: ReadonlySet<string>
    readonly permittedContentRefs?: ReadonlySet<string>
  }
}

export interface ForkDescriptor {
  readonly lifetime: ForkLifetime
  readonly parentLogId: string
  /** The parent's final cut the base starts from (0: nothing final there). */
  readonly parentThroughMs: number
  /** Whether the base holds writes beyond the final cut. */
  readonly provisional: boolean
  readonly stateRoot: string
}

/** A group's key in a fork that is a log, made for it, and the seed this device hides its name with there, where the group lets writers do that. */
export interface ForkGroupKey { readonly key: Uint8Array; readonly pseudonymSeed?: Uint8Array }

export interface SessionForkResult {
  readonly descriptor: ForkDescriptor
  readonly engine: DomainFoldEngine
  readonly childLogId?: string
  readonly childGenesis?: DomainLogGenesis
  /** The parent's group keys that this device holds, by group and epoch, to read what the parent sealed. Give them to nobody who isn't in the parent. */
  readonly inheritedGroupKeys?: ReadonlyMap<string, ReadonlyMap<string, Uint8Array>>
  /** The new key of each group of the child, by group: give each to the child's session (`setGroupKey`), nobody else has it yet. Empty where the fork is no log. */
  readonly groupKeys?: ReadonlyMap<string, ForkGroupKey>
  readonly cleanForkResult?: CleanForkReconstructionResult
}

export interface PendingOutboxItem {
  readonly domain: string
  readonly factId: string
  entry: LogEntry
  /** The copy that goes out. A private write is sealed again after a rotation (`sealForNow`). */
  row: KeptEntry
  /** Its key in the session's store, when it has one. */
  readonly seq?: number
  /** The session that wrote it, when its store is shared (`StoredOutboxItem.writer`). */
  readonly writer?: string
}

export interface SettledCommand {
  readonly domain: string
  readonly factId: string
  /** Who wrote it, by the id of their key. */
  readonly authorHex: PrincipalId
  readonly authorTimeMs: number | null
  /**
   * The account a guest write's sign-in credential names, as the fact carries it (whether it held is
   * the fold's call: see the parts' outcomes). Absent on a fact without one.
   */
  readonly credentialAccount?: string
  /** The log hid its content (`hide`): its parts carry no `input`, and what they did stays. */
  readonly hidden?: true
  /**
   * Present on an import (`importFamilyFacts`): the family command it carries as its author signed
   * it in another log, and who imported it. `factId` and `authorTimeMs` above are the import's (its
   * place here); `authorHex` and `parts` are the command's.
   */
  readonly imported?: ImportedCommand
  /** Its commands, in their order. */
  readonly parts: readonly {
    readonly topic: string
    readonly command: string
    readonly input?: unknown
    /** Its outcome in the settled fold; absent until the fold reached it. */
    readonly outcome?: 'accepted' | 'rejected' | 'fuel_exhausted'
    readonly reason?: string
    /** The right that was missing, where that is why. */
    readonly lacks?: Lacks
    /** The topic whose program refused it, if that is one below `topic` (docs/BATCH_PROGRAMS.md, "Programs below a program"). */
    readonly at?: string
  }[]
}

/** A domain's final prefix (`LogSession.queryFinal`): its last folded entry, or the checkpoint the fold started from (no time). */
export interface FinalCut {
  readonly throughMs: number
  /** On the `settled-sequence` lane: the settled height the prefix ends at, and its batch's digest. */
  readonly sequence?: SequenceCut
}

/** A height of a `settled-sequence` domain and the digest of the batch settled there. */
export interface SequenceCut { readonly height: number; readonly head: string }
/** Where a domain's application is asked for its state, and the number of the key that state is written under (0: a public domain). */
export interface AppStateCut extends SequenceCut { readonly stateKey: number }

/** Where a `settled-sequence` domain stands (`DomainFinality.sequence`). */
export interface DomainSequence extends SequenceCut {
  /** The policy that certifies the next height; null while its segment has not started here. */
  readonly policy: SequencePolicy | null
  /**
   * The authority cut the settled facts fold under, and the last batch's time. Before the first batch both are
   * the time the domain's topics got their programs, once that is final and no batch is known here; else null.
   */
  readonly authorityMs: number | null
  readonly atMs: number | null
  /** Why the next height does not settle now. */
  readonly waiting: SequenceWait | null
  /** Certificates that contradict each other: the domain settles nothing more until governance names where to go on. */
  readonly conflicts: readonly SequenceConflict[]
}

export interface SettledCommandRecord {
  readonly factId: string
  readonly entry: LogEntry
}

/** An entry a session skipped because it could not be read (it doesn't open, or what is in it is no entry). */
export interface InvalidLogEntry {
  readonly domain: string
  readonly factId: string
  readonly authorTimeMs: number
  readonly reason: string
}

/** A page of a domain's entries after a service cursor (the cursor only pages: it is the service's own, unsigned). */
export interface PullAfterResponse {
  readonly entries: readonly StoredLogEntry[]
  /** The whole keys of who signed the entries and votes here, each once. */
  readonly keys: readonly WholeKey[]
  readonly more: boolean
  /** Pass back to continue after this page. */
  readonly next: string
  /** The votes on the domain that the service holds past `votesAfter` (docs/ENTRY_FORMAT.md §11): they come along, so they cost no request of their own. */
  readonly votes: readonly StoredLogEntry[]
  /** Pass back as `votesAfter`. */
  readonly nextVotes: string
  /** Entries that votes on the domain name and the service doesn't hold, at most `MAX_WANTED`: whoever has one gives it. */
  readonly wants?: readonly string[]
  /** For another host of the log (`boxesAfter`): the lockboxes past its cursor, and how to go on. */
  readonly lockboxes?: readonly GroupLockbox[]
  readonly nextBoxes?: string
  /** Where the service has the log back from a device, and signs nothing in it (`StoredLogMeta.restored`): the name of its store. */
  readonly restored?: string
  /** For whoever comes with no cursor of this store: `CopiesCompared.since` of this domain. */
  readonly since?: number
}

/** A domain's finality as this replica sees it (`LogSession.finality`). */
export interface DomainFinality {
  readonly domain: string
  /** The resolved policy (null: `'none'`, nothing is ever final). */
  readonly policy: ResolvedSettlement | null
  /** Final through this author time; null while nothing is. */
  readonly finalThroughMs: number | null
  /** Facts final so far (those behind a checkpoint included). */
  readonly finalCount: number
  /** The signers for the next time to finalize. */
  readonly signers: readonly string[]
  /** Signers whose votes would move the cut. */
  readonly waitingOn: readonly PrincipalId[]
  /**
   * What this device lacks to decide anything past the domain's base: `authority-history`, the
   * authority's facts behind the authority checkpoint it started from. Until it has them nothing
   * there is final or refused; a domain it did not show yet shows nothing and takes no write.
   */
  readonly lacking?: 'authority-history'
  /** Facts refused as late. */
  readonly refused: number
  /** Per signer that lied (two votes after the same one, or one dated no later than the one it follows), the proof: nothing it said from there on counts. */
  readonly forks: readonly VoteFork[]
  /** For a domain that is or was on the `settled-sequence` lane. `policy` is then null while a sequence policy is in force. */
  readonly sequence?: DomainSequence
}

/** What a device has of a domain from a service (`LogService.newsSince`): its cursors there, and the head of the last certificate it saw there. */
export interface DomainReached {
  readonly entries: string
  readonly votes: string
  readonly head?: string
}

/** A page of a domain's certificates a service holds (`LogService.certificatesAfter`). */
export interface CertificatePage {
  /** By height, those above the height asked for. */
  readonly certificates: readonly PackedCertificate[]
  /** Certificates that contradict one another, whatever height was asked for. */
  readonly evidence: readonly PackedCertificate[]
  readonly more: boolean
  /** The end of the longest chain the service holds, under the log's last step if it has a batch of it; null: none. */
  readonly tip: { readonly height: number; readonly head: string } | null
  /** Entries that the certificates here name and that the service doesn't hold, at most `MAX_WANTED`: whoever has one gives it. */
  readonly wants: readonly string[]
}

/** Whether anything can make the domain final: signers who vote, or a verifier that certifies its batches. */
export function canBeFinal(finality: Pick<DomainFinality, 'policy' | 'sequence'>): boolean {
  return finality.policy !== null || finality.sequence !== undefined
}

/** `accepted`: its signers accepted it and it is folded here, but the cut has not passed it. One that a stopped fold hasn't got to is `provisional`. */
export type FactStatus = 'provisional' | 'accepted' | 'final' | 'refused' | 'unknown'

