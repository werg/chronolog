/** What entries of a log's authority can say, and what a log begins with. How each is written is in `authority-relations.ts`. */
import type { EndRow, Filled, May, Place, Power, RowId, Rule, Says, Signers, Who } from '@chronolog/authority'
import type { KeyHex, PrincipalId } from '@chronolog/canonical'
import type { EntrySealing, GuestLimits } from '@chronolog/kernel'
import type { DeclaredWords } from '@chronolog/protocol'
import type { GenesisSigners, SignersAssertion } from './authority-signers.js'
import type { SeatedAssertion, SourceAssertion } from './authority-sources.js'
import type { CircleAssertion } from './circles.js'
import type { Law, LawClaim, LawPolicy } from './laws.js'
import type { LogHost } from './log-hosts.js'
import type { DomainPrivacy, LogSettings, VerifierBinding } from './log-session-types.js'
import type { Presence } from './member-draw.js'
import type { RegistryKind } from './program-registry.js'
import type { FollowedLine, SaidRelease } from './release-lines.js'

/** A group that a log starts with, by its full name: what fills it, or the people who are in it from the start. */
export interface GenesisGroup { readonly group: string; readonly filled?: Filled; readonly members?: readonly Who[] }

/** The parts of a log's genesis that its authority rules read. */
export interface AuthorityGenesis {
  readonly logId: string
  readonly creator: PrincipalId
  readonly creatorAccountId?: string
  /** The program that says who may do what (a CAS ref: `RIGHTS_REF`). */
  readonly rights: string
  /** The roles that `/` has at the start (a CAS ref: `STANDARD_WORDS_REF`). */
  readonly words: string
  /** The interpreter of JavaScript reducers the log starts with (a CAS ref). */
  readonly interpreter: string
  /** Heavy builtin modules the log starts with (name -> CAS ref; defaults to `{ sqlite: SQLITE_BUILTIN_REF }`). */
  readonly builtins?: Readonly<Record<string, string>>
  /**
   * The powers it starts with. The first is the creator's, `{ who, may: ['*'], at: '/' }` (`who`: their account where they have one, else their key), and nobody else
   * ends it. The others say who may come in (`@anyone`, or a group of whoever signs in) and which services say whose a key is (`vouch`). Their ids are
   * `rowIdOf(logId, MORE_ROWS + index)`. It is read by the form of each (`powerProblem`) and by no right, and names are full: nothing is looked up.
   */
  readonly powers: readonly Power[]
  /** The groups it starts with (docs/POWERS.md §2.5). */
  readonly groups?: readonly GenesisGroup[]
  /** The rules it starts with (docs/POWERS.md §2.3): so there is no moment without them. Their ids are `rowIdOf(logId, index)`. */
  readonly rules?: readonly Rule[]
  /** Whose keys change who signs for the log. */
  readonly signers: GenesisSigners
  /** What its topics set at the start. Absent: nothing begins a domain. */
  readonly settings?: LogSettings
  readonly maxAttestationSkewMs: number
}

// ---------------------------------------------------------------------------
// Join attestations: an issuer (an OAuth service, a passkey keyring) signs that a device key acts
// for an account on one log. The device submits it in a fact it signs itself.
// ---------------------------------------------------------------------------

export interface JoinAttestationBody {
  readonly logId: string
  readonly deviceHex: string
  readonly accountId: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  /**
   * Organization groups the issuer verified the account belongs to (`github-org:…`, a Google
   * Workspace domain, …): sorted, distinct. The account is in each group that is filled with one of these (`Filled`).
   */
  readonly groups?: readonly string[]
  /**
   * The invitation the account was let in by, where nothing else lets it in: a join with this attestation counts only in one fact with
   * that invitation's redemption. So whoever was invited to read cannot leave the invitation out and come in as anyone signed in.
   */
  readonly inviteId?: string
  /** The key is no device of the account's, but that of an agent that the person makes with this sign-in (docs/POWERS.md §6.1). */
  readonly agent?: AgentSignIn
}

/**
 * What an agent's sign-in says besides whose it is. Its key writes the statements that make it (`agent`, `rekey`) and the loans in one entry, by the service's word, and
 * names the agent there. The lender is the person. But a sign-in alone says whose the key is, so such a loan has none of the words that a device lacks by that
 * (`CONFIRMED_CAPABILITIES`), whatever the person has.
 */
export interface AgentSignIn {
  /** The address of the page that it is for, for people to read. At most 255 bytes. */
  readonly page?: string
  /** What the person lends it: 1 to 16, each with `who: '@guest'` and `from: 'me'`. Their ids count on from `MORE_ROWS`, in this order. */
  readonly lends: readonly Power[]
}

/**
 * How much settled history the log's service keeps of what is at a place (`history_retention`). `all`: every fact's body,
 * forever. `auto` (the default, also when the register is absent): the service may drop the bodies
 * of facts a checkpoint covers once they are old and the domain is large, never eagerly: only
 * behind the domain's second-newest checkpoint, older than `minAgeMs`, in a domain past
 * `minEntries`. Family facts (what following forks import) and the authority's history are always
 * kept, and a Paranoid log (`entersNamed`) keeps everything, since its readers replay.
 */
export interface HistoryRetention {
  readonly keep: 'all' | 'auto'
  readonly minAgeMs?: number
  readonly minEntries?: number
}

export const DEFAULT_HISTORY_RETENTION: Required<HistoryRetention> = Object.freeze({
  keep: 'auto',
  minAgeMs: 30 * 86_400_000,
  minEntries: 10_000,
})

/**
 * The sealings that the withdrawer knows a private entry by (`sealingDigest`, hex). Votes list its copies, and a device that never gets
 * the entry can't tell by itself whose they are: it would wait for them, and see nothing final.
 */
export interface WithdrawnSealings { readonly factId: string; readonly digests: readonly string[] }

/**
 * The request of a withdrawn entry that counted once (`showRequest`), so that no second try counts: sealed for the domain's group
 * where the domain is private, or anybody could test guesses at its name.
 */
export interface WithdrawnRequest { readonly factId: string; readonly shown: Uint8Array | EntrySealing }

/** A join attestation as a device carries it to the log (`LogService.issueJoinAttestation`). */
export interface JoinAttestation {
  /** The service's whole key: the log knows it by its id, as somebody with `vouch`. */
  readonly issuerHex: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly signatureHex: string
  readonly groups?: readonly string[]
  /** The invitation it is for (`JoinAttestationBody.inviteId`). */
  readonly inviteId?: string
  /** The key is an agent's (`JoinAttestationBody.agent`). */
  readonly agent?: AgentSignIn
}

/**
 * As what a key is let in, if not as itself. `account`: a device of that person. `keyring`: a key derived from a secret that somebody keeps, a passkey's or a recovery
 * code, with the scope it serves (`recovery`), through which it has nothing. Both are said at `/` alone. `device`: a device of the person for whom the author counts, by a
 * loan of the word `device` and as far as that goes. It is nobody's device for votes, guardians and seats.
 */
export type AdmittedAs =
  | { readonly account: string }
  /** `hostHeld: false`: the service never had its secret. Left out, it has, and then the keyring is no proof of its owner's (docs/AUTHORITY_MODEL.md §2.11). */
  | { readonly keyring: string; readonly hostHeld?: false }
  | { readonly device: true }

/** Somebody who is taken out (`remove_person`): by account, or whoever is in by a seat in a source, with whatever keys they came by. The source by its full name. */
export type Removed = { readonly account: string } | { readonly seat: readonly [source: string, seat: number] }

/** An agent's key: whole, and signed by itself (the log, the agent, who answers for it, the key), so that nobody names a key of somebody else's. */
export interface AgentKey {
  readonly keyHex: KeyHex
  readonly signatureHex: string
}

// ---------------------------------------------------------------------------
// Authority assertions
// ---------------------------------------------------------------------------

export type AuthorityAssertion =
  /**
   * Somebody lets somebody do something at a place and below it (docs/POWERS.md §2). Its id is `rowIdOf` of this entry, or of the proposal that it stands in, and its index
   * there. Without `from` it is given: that takes `admit` there and each word, by a power that was given itself. With it, it is lent. A power that names somebody lets them
   * in at its place. `instead`: it takes the place of that power, whose loans go on under it.
   */
  | ({ readonly relation: 'power'; readonly instead?: RowId } & Power)
  /**
   * What a role stands for, at a place and below it (`govern` there, acts `words` and `words:<name>`). What comes to it is judged as if each given power that names it
   * were written anew. Null: it is gone, which is refused while a given power names it. `may` is words or `*`, and no other role (`wordsProblem`).
   */
  | { readonly relation: 'words'; readonly at: Place; readonly name: string; readonly may: readonly May[] | null }
  /**
   * Put a key into the log at a place (`admit` there; as a `device`, the word `device`). As what, says `as`; without it the key is somebody by itself. What it may do comes from powers, and one that names a
   * key lets it in by itself. Saying that it is an account's, which the log names, or bringing back a removed device, takes what that account or device has
   * (docs/AUTHORITY_MODEL.md §2.5).
   */
  | {
    readonly relation: 'admit'; readonly key: PrincipalId; readonly at: Place; readonly as?: AdmittedAs
    /** Another key of this device, by which a service knows it that is not to know the page's people. No rule reads it. */
    readonly hostKeyHex?: string
  }
  /**
   * Begin an agent, which is an account of its own (`id`), at a place, or say who answers for it from now on (docs/POWERS.md §6.1). A new one is made by the person, for
   * themselves, or with `admit` there. For one that is there it takes `admit` and the right to give all that it was given. To name another person is an offer: who
   * answered until now goes on until the new one signs a `rekey`. Without a person it rests.
   */
  | { readonly relation: 'agent'; readonly id: string; readonly person: string | null; readonly at: Place; /** The address of the page that it is for. */ readonly page?: string }
  /**
   * Another key for an agent (`id`: its account, which keeps all its powers), by the old key or by who answers for it. If the old key didn't sign, the loans end that it
   * made. Null: it rests until it has one.
   */
  | { readonly relation: 'rekey'; readonly id: string; readonly key: AgentKey | null }
  /** Remove a device (itself, or with `admit` on the page and dominance over everything it holds). */
  | { readonly relation: 'revoke_device'; readonly principalHex: string }
  /**
   * Take a keyring back: its person does (`KeyringOwner`, from a device the page approved for their
   * account), or a holder of `govern`; one that may let nobody in, whoever may remove a key. With it goes every device and keyring it let in, however
   * indirectly, that `keeps` (principal ids, sorted, distinct) does not name: whoever takes it back names
   * those they know of, so an approval it signed earlier and that shows up only now lets nobody in.
   */
  | { readonly relation: 'revoke_keyring'; readonly principalHex: string; readonly keeps: readonly string[] }
  /**
   * Add `member` (a device, account or group) to the group `group` (`grp:<name>`) that stands at `at`, whatever else fills it, or take it out (`remove`). Needs `admit`
   * there and the right to give all that the group has. Groups nest at most `MAX_GROUP_DEPTH` deep and never in a cycle. A member that is a group may have a short name, which
   * then means the nearest at or above `at`.
   */
  | { readonly relation: 'group_member'; readonly at: Place; readonly group: string; readonly member: Who; readonly until?: number; readonly remove?: true }
  /**
   * What fills the group `group` that stands at `at` (docs/POWERS.md §2.5), besides those who were put into it by name, who stay. `by hand`: nothing any more. Needs `admit` there and the right to give all that the group has.
   */
  | { readonly relation: 'group'; readonly at: Place; readonly group: string; readonly filled: Filled }
  /**
   * How something must be done at a place and below it (docs/POWERS.md §2.3). Its id is `rowIdOf` of this entry, or of the proposal that it stands in, and
   * its index there. `instead`: it takes the place of that rule.
   */
  | ({ readonly relation: 'rule'; readonly instead?: RowId } & Rule)
  /** A power, a rule or an invitation ends for good, and with a power all that was lent from it. Or all that was made by a power or a key since a time. */
  | ({ readonly relation: 'end' } & EndRow)
  /**
   * The signing key comes in by itself, at `/`. With an attestation as a device of that person, or as their agent's key. An invitation that the attestation is for is redeemed
   * in the same entry. Without one it comes in as itself, so that it receives keys (its wrap key may follow in the entry): it has what `@anyone` was given, and is refused
   * when that is nothing. Where coming in takes an approval, either is kept as a join request.
   */
  | { readonly relation: 'join'; readonly attestation?: JoinAttestation & { readonly accountId: string } }
  /** How much of the past is kept at a place and below (`govern` there, act `retention`; null: what stands above counts again). */
  | { readonly relation: 'history_retention'; readonly at: Place; readonly retention: HistoryRetention | null }
  /** Which hosts keep the log, in order of preference (`govern` at `/`, act `hosts`; null: only the one it was opened at). */
  | { readonly relation: 'hosts'; readonly hosts: readonly LogHost[] | null }
  /**
   * Stop a key (`pid:<key id>`) or an account (`acct:<id>`) from acting on the page at all (needs `moderate` on the
   * page and dominance over what the subject holds), or lift the ban (`banned: false`).
   */
  | { readonly relation: 'ban'; readonly subject: string; readonly banned: boolean }
  /**
   * Take somebody out of a place and all below it (needs `admit` there and the right to end each of their powers, or it is the author themselves): the powers
   * that name them, their admissions and their groups there. What they have elsewhere stays. At `/` it is the log: all their devices and keyrings go too, and no
   * sign-in, list or older invitation brings them back, only a new power for the account or an invitation made since. `revoke_device` takes one device and leaves the person
   * what they have.
   */
  | { readonly relation: 'remove_person'; readonly at: Place; readonly who: Removed }
  /**
   * Ask who has all of `may` at a place, under a name that stands there (needs `govern` there), so that members can show it to others with a short proof
   * (docs/AUTHORITY_MODEL.md §2.10). 1 to 8 words, no role and no `*`. Each role at `/` asks for itself by its own name. Null takes the question back.
   */
  | { readonly relation: 'audience'; readonly at: Place; readonly name: string; readonly may: readonly May[] | null }
  /**
   * Go by another log under this name, which stands at `at`, or no longer (needs `govern` there): whoever is in one of its audiences is in each
   * group here that is filled with it (`Filled`, docs/SHOWN.md §1). A name that is pointed at another log starts with nobody in it.
   */
  | SourceAssertion
  /** Somebody shows that they are in an audience of a source, both by their full names. An unknown device comes in by its own; for one that is here, any reader or the host may show it. */
  | SeatedAssertion
  /**
   * Ask for another list of signers after `step`, and say yes or no to what somebody asked: the owner's passkey and recovery
   * code and the standing devices do, whether they are members or not. The service that counts the days says from when to when.
   */
  | SignersAssertion
  /** Write the seats of these people anew (none named: one's own), where some of their cohorts have ended. Any member may. */
  | { readonly relation: 'refresh'; readonly people: readonly string[] }
  /**
   * Digests of the secrets that the devices of the author's person hold (`memberChanging`, `memberLasting`). The one that stays
   * comes with a seat's first and with no later one. A join names both, and they count only where the seat has none.
   */
  /** The author's device would validate from the period `from` on (member-draw.ts): the number its chain begins with. */
  | { readonly relation: 'stands'; readonly from: number; readonly number: string }
  /** Who was there at the call for the period from `from` on, and so votes in it. Only who votes now says it. */
  | ({ readonly relation: 'present' } & Presence)
  | { readonly relation: 'seat_secret'; readonly changingHex: string; readonly lastingHex: string | null }
  /**
   * Give a person (`acct:<id>`, or a key without an account) a seat as if they were new here, because they lost the secret that
   * stays. The old one is emptied. Whoever may let them in does it, and never they themselves: it makes one person more.
   */
  | { readonly relation: 'new_seat'; readonly person: string }
  /**
   * Withdraw facts of a domain without an order of its own (needs `moderate`): replicas fold them as
   * if never sent, the service stops serving and keeping them, and they are never sequenced again.
   * State they changed already is restored by an administrator's checkpoint that leaves them out
   * (`rebase`). Refused in a domain that is, or was, on the `settled-sequence` lane: nobody takes a
   * final write back out of an order others built on (`hide` takes its content away).
   */
  | { readonly relation: 'withdraw'; readonly domain: string; readonly factIds: readonly string[]; readonly sealings?: readonly WithdrawnSealings[]; readonly requests?: readonly WithdrawnRequest[] }
  /**
   * Hide the content of facts of a domain on the `settled-sequence` lane (needs `moderate`): their
   * ids, their places and what they did to the state stay, and their bodies go: the service hands out
   * none once the batch at `height` settled them (0: settled before the domain had an order), and a
   * device that lacks one goes on from a checkpoint past it. In a private domain `factIds` names the
   * sealed entries too, which is all the service knows them by.
   */
  | { readonly relation: 'hide'; readonly domain: string; readonly height: number; readonly factIds: readonly string[] }
  /**
   * An invitation: whoever holds the secret seed of `publicKeyHex` lets in up to `people` until `until` (authority time), each with what `gives` says for good: 1 to 16
   * powers, whose `who` is `@guest`. It is judged as giving them is, when it is written and when somebody comes. They come in where these powers stand. Its id is
   * that of its row, as a power's. `accountDigest` (sha256 hex of an account id, `inviteAccountDigest`) binds it to whoever signs in as that account.
   */
  | { readonly relation: 'invite'; readonly publicKeyHex: string; readonly people: number; readonly until: number; readonly gives: readonly Power[]; readonly accountDigest?: string }
  /** Join with an invitation: the invite key's signature over this log, the invite and the signing device. The powers it writes are numbered from `MORE_ROWS` on. */
  | { readonly relation: 'redeem'; readonly inviteId: string; readonly signatureHex: string }
  /**
   * Start an epoch of key group `group` (needs `courier` on `keys:<group>`, and `read` there). `epoch` is the commitment to its
   * key, and its name. Which one is the newest, the order of the entries says, so that two devices that start one at once start two,
   * and what is sealed under either can be read. Writes under earlier epochs stop. `left`: who had left the group, as far as its author
   * knew (`GroupEpochRegister.left`; none: nobody). If that isn't how it was, the key may be somebody's who had left, and the group
   * needs another one. `pending`: who gets the key though their admission isn't final yet, by the ids of their keys (none: left out). If one of them
   * turns out not to have been let in, the group needs another one too. `number`: which one it is, for the first one of a copy, which goes on with its parent's. `pseudonyms` are the sorted hashes of the epoch's hidden-sender keys, one per
   * member (plus spares): the service counts each one's writes without learning whose it is.
   */
  | {
      readonly relation: 'group_epoch'
      readonly group: string
      readonly epoch: string
      readonly pseudonyms: readonly string[]
      readonly left?: string
      readonly pending?: readonly string[]
      readonly number?: number
    }
  | CircleAssertion
  /**
   * List more pseudonyms for a started epoch (needs `courier` on `keys:<group>`), for members added mid-epoch. The
   * service sees which admission they arrive with; hand out spares listed at the epoch's start instead
   * when that link matters.
   */
  | { readonly relation: 'group_pseudonyms'; readonly group: string; readonly epoch: string; readonly pseudonyms: readonly string[] }
  /**
   * Bind `topics`, which are all in one domain, to a pinned program (needs `bind` on each). A name like `account/*` binds every topic a command makes there, so none of those can be
   * bound by itself any more (`AUTHORITY_BIND_EXISTS`). What is bound together changes together: a
   * program over several topics needs that. `module` is a content address (`cas:sha256-<hex>`) resolved against `imports`;
   * `initialState` is the topic's state before its first command. `bind` only creates a topic: on a
   * bound topic it is accepted and changes nothing when it names the same program (`programHash`)
   * and initial state, and is refused otherwise (`AUTHORITY_BIND_EXISTS`); `rebind` changes a
   * bound topic's program.
   */
  | {
      readonly relation: 'bind'
      /** What it binds (`BindRegister.topics`). */
      readonly topics: readonly string[]
      readonly module: string
      readonly exportName: string
      readonly imports: Readonly<Record<string, string>>
      readonly builtins: Readonly<Record<string, string>>
      readonly initialState: unknown
      /** The program's `ctx.config` (`isBindConfig`); part of its program hash. */
      readonly config?: unknown
      /**
       * The 'interpreter' registry name the program runs under, listed by the domain (default
       * `DEFAULT_INTERPRETER`; a decoded fact always names it). Its ref at the fact's position is part
       * of the program hash.
       */
      readonly interpreter?: string
      /** The release line it follows from now on (`FollowedLine`). */
      readonly follows?: Omit<FollowedLine, 'withdrawn'>
      /** Laws that the bound program must be shown to keep (`AuthorityRegisters.shown`). */
      readonly laws?: readonly string[]
      /** The words that the program declares (`describe().words`). It answers nothing where it says otherwise itself (`COMMAND_WORDS_NOT_AS_BOUND`). */
      readonly words?: DeclaredWords
    }
  /**
   * Rebind bound `topics` to another pinned program (needs `bind` on each). It names all that is bound together, and may add names that are not
   * bound yet. A topic keeps its domain, its `initialState` and its
   * state, and runs the new program from this fact's authority position on. `from` is the binding the
   * author saw: its program hash (`bindingProgramHash`) and `revision`. A rebind to the program the
   * topic already runs is accepted and changes nothing (a repeat, or the twin of a raced rebind);
   * otherwise the binding must still be exactly `from`, program and revision
   * (`AUTHORITY_REBIND_STALE`), so concurrent rebinds never flip a topic back and forth, not even
   * through A→B→A. An accepted change increments the revision. An unbound topic is refused
   * (`AUTHORITY_REBIND_UNBOUND`): `bind` creates topics.
   * `initialState`, when given, replaces the binding's recorded initial state; the topic's live state
   * is kept all the same (a rebind never re-seeds a topic). A rebind is a no-op only when the program
   * and the given initial state are both the current ones.
   *
   * What it says about the release line (`follows`) counts as all else it says: without it the binding
   * follows none any more. With `release` it puts in what that line has out, or says that the line took
   * back what runs here. Then it takes no `bind`, only `write` on the topics, but the entry shows the
   * release's row, and nothing changes but the program (`AUTHORITY_RELEASE`; release-lines.ts).
   */
  | {
      readonly relation: 'rebind'
      /** All that is bound together, and what comes to it. */
      readonly topics: readonly string[]
      readonly module: string
      readonly exportName: string
      readonly imports: Readonly<Record<string, string>>
      readonly builtins: Readonly<Record<string, string>>
      readonly config?: unknown
      readonly initialState?: unknown
      /** As `bind`'s: the interpreter name, default `DEFAULT_INTERPRETER`, always named once decoded. */
      readonly interpreter?: string
      readonly from: { readonly programHash: string; readonly revision: number }
      readonly follows?: Omit<FollowedLine, 'withdrawn'>
      readonly release?: SaidRelease
      /** Laws that the bound program must be shown to keep (`AuthorityRegisters.shown`). */
      readonly laws?: readonly string[]
      /** As `bind`'s, of the new program. Left out: it declares none. */
      readonly words?: DeclaredWords
    }
  /**
   * Publish the signing device's own ML-KEM-768 wrap public key (needs `read`): members seal group
   * epoch keys to it. A later one replaces it.
   */
  | { readonly relation: 'wrap_key'; readonly wrapKeyHex: string }
  /**
   * A member's ML-KEM-768 public key as its admitter knows it (needs `admit`), for a member that is
   * not online to publish its own: a keyring whose secret is kept elsewhere. Members then seal it
   * keys at once. A wrap key the member published itself is never replaced.
   */
  | { readonly relation: 'member_wrap_key'; readonly principalHex: string; readonly wrapKeyHex: string }
  /**
   * Publish a release on a branch (`bind` there, act `release`: it deploys code): the `chronolog-tree/v1` root of
   * its files, its HTML entry, and each file's content hash, size and media type. It replaces the
   * branch's release; a later one replaces it. `replaces` (`releaseDigest`): only the release its author saw, or it is refused.
   */
  | { readonly relation: 'release'; readonly branch: string; readonly treeRoot: string; readonly entry: string; readonly files: Readonly<Record<string, ReleaseFile>>; readonly replaces?: string }
  /** Withdraw a branch's release (`bind` there, act `release`). */
  | { readonly relation: 'unrelease'; readonly branch: string }
  /**
   * Route a participant key to a branch (`govern` at `/`, act `route`): `acct:<id>`, `pid:<key id>`, `invite:<id>`,
   * `link:<id>`, or `default` for everyone else. `branch` null removes the route.
   */
  | { readonly relation: 'route'; readonly key: string; readonly branch: string | null }
  /**
   * Answer a device's join request (needs `admit` at `/`). With `yes` it comes in as it asked: a device of its attested account, with the organization groups that its
   * attestation named, or itself. `gives` (1 to 16 powers for `@guest`, only with `yes`) is given to the account, or to the key where there is none, as `power` would. Left
   * out: what its invitation gives, else nothing beyond what is there for everybody.
   */
  | { readonly relation: 'answer_join'; readonly key: PrincipalId; readonly yes: boolean; readonly gives?: readonly Power[] }
  /**
   * Propose what takes the agreement of several: it gets a ballot for each rule that its author doesn't meet (docs/POWERS.md §5), and is refused where
   * no agreement would do. Its id is `proposalIdOf(logId, nonce, assertions)`; where its maker counts they say yes to it. It lapses at `expiresAtMs`
   * (authority time, at most `MAX_PROPOSAL_TTL_MS` ahead). `at`: whose rules shall decide, if several could. `fallback`: one of the people that stand
   * by proposes to decide in place of those who can't any more (`Enough.fallback`).
   */
  | { readonly relation: 'propose'; readonly nonce: string; readonly expiresAtMs: number; readonly assertions: readonly AuthorityAssertion[]; readonly at?: Place; readonly fallback?: true }
  /** What somebody says to a proposal, in each of its ballots where they count. Their last word holds. `stop`: it isn't to be done though enough agreed, by whom a rule names for that. */
  | { readonly relation: 'voice'; readonly proposalId: string; readonly says: Says | 'stop' }
  /** Go on with a proposal whose voting time or wait is over (any member). Where voices stand in a domain of their own, the entry shows the row with what came of them under that domain's signed root. */
  | { readonly relation: 'carry_out'; readonly proposalId: string }
  /** Withdraw a proposal: a device of its maker's account, as long as it hasn't passed. */
  | { readonly relation: 'withdraw_proposal'; readonly proposalId: string }
  /** The one rule by which the signers' next step may make their steps, where it isn't the one they have (`govern` at `/`, act `signers`). Null: theirs to say, as far as the rules at `/` let them. */
  | { readonly relation: 'signers_rule'; readonly rule: SignersRule | null }
  /**
   * Name the page's recovery guardians for the setter's own identity, replace them, or (`null`) clear
   * them (needs `admit` at `/`). A recovered device joins the setter's account and has what that
   * has; a setter without an account has its key's powers moved to the recovered device. See
   * `LogGuardiansConfig`. The previous recovery keyring is
   * removed in the same fact, its pending requests with it.
   */
  | { readonly relation: 'guardians'; readonly guardians: LogGuardiansConfig | null }
  /**
   * Ask the guardians to recover the identity they guard onto the signing device (any device the
   * log has not removed, member or not). `wrapKeyHex` is the device's ML-KEM-768 public key: the
   * guardians reseal their shares to it. When the guardians name an account, only a device signed
   * in as it asks: one the log already knows as that account (an attested join or join request), or
   * one carrying a sign-in service's fresh `attestation` of that account for itself. A pending
   * request keeps its time and its shares (retry-safe), and with other `commitments` its numbers begin anew; a full queue refuses new ones
   * (`AUTHORITY_RECOVERY_REQUESTS_FULL`) and never drops a request that holds a share.
   */
  | { readonly relation: 'recovery_request'; readonly wrapKeyHex: string; readonly commitments: readonly string[]; readonly label?: string; readonly attestation?: JoinAttestation }
  /**
   * A value for the number that a guardian and a requesting device show and people compare: the guardian answers the
   * device's commitment to it, and only then the device opens. The author is one of the two, and says its value once.
   */
  | { readonly relation: 'recovery_number'; readonly deviceHex: string; readonly guardianHex: string; readonly valueHex: string }
  /**
   * A guardian's share for a pending request (a listed guardian only, member or not, once the
   * guardians' `delayMs` has passed since the request settled): its share resealed to the
   * requesting device. A later one from the same guardian replaces it.
   */
  | { readonly relation: 'recovery_share'; readonly principalHex: string; readonly sealedShare: SealedRecoveryShare }
  /** Cancel a pending recovery request (an admitter, a device of the recovered account, or the requesting device). */
  | { readonly relation: 'cancel_recovery'; readonly principalHex: string }
  /**
   * Complete a recovery (signed by the recovery keyring, which only a holder of the reconstructed
   * secret can sign as): the requesting device joins the guarded account (or takes the guarded key's
   * powers) with its wrap key, once the request holds shares of at least the
   * threshold of listed guardians and its delay has passed. The request is used up.
   */
  | { readonly relation: 'recover'; readonly principalHex: string }
  /**
   * A member names itself (`validDisplayName`; `null` clears it): for its account when it has one
   * (every device of the account shows it), else for its key. Only ever for itself. A join fact may
   * end with it (after its `wrap_key`): the name the device's person confirmed rides with the join,
   * taken once the join admits the device, or kept with its join request until an admitter lets it in.
   */
  | { readonly relation: 'display_name'; readonly displayName: string | null }
  /**
   * What a topic that begins a domain sets from now on (`TopicSettings`; `govern` there, and the act `settings.<part>` for each part. A rule in a domain
   * below that follows it holds there too, if it lets nobody from above). A name without settings begins a domain with them, or, as `game/*`, says what each domain that begins right below goes on
   * from; that one then needs no more than `{ topic }` by whoever may introduce it. What isn't named stays. Null: what stands above counts again. Limits and `allows` only get tighter on the way down
   * (`SETTINGS_WIDER`), and every name that is allowed is in the registry, the verifier in force among them. The rules (`authority`) have an `order`
   * and nothing else. Who orders a domain changes by a step of the log's signers (`orders` of a `SignerChange`), or where the domain's place governs
   * itself by what is decided there (`settings.order`): then `order` names nobody but those of domains at the place or below (`SIGNERS_BY_STEP`).
   */
  | {
      readonly relation: 'settings'
      readonly topic: string
      readonly order?: VerifierBinding
      readonly readers?: DomainPrivacy['content']
      readonly authorTime?: DomainPrivacy['authorTime']
      readonly limits?: { readonly fuel?: number | null; readonly guests?: Partial<GuestLimits> | null; readonly proposals?: number | null }
      readonly allows?: readonly string[]
      readonly rulesMs?: number | null
    }
  /**
   * Name a program in one of the log's registries, for a place and below (`govern` there, acts `registry` and `registry:<name>`). A rule set or hook carries its body inline (`PROGRAM_BODY_NOT_INLINE`).
   */
  | {
      readonly relation: 'registry_entry'
      readonly at: Place
      readonly registry: RegistryKind
      readonly name: string
      readonly ref: string
      readonly profile: string
      readonly body?: Uint8Array
    }
  /** Who checks the laws that are asked at a place and below, and how many of them may lie (`govern` there, act `laws`; null: whoever stands above does). */
  | { readonly relation: 'law_policy'; readonly at: Place; readonly policy: LawPolicy | null }
  /** Phase-1 anti-copying commitment by a checker of the place `at` for `(program, law)`. */
  | { readonly relation: 'law_commit'; readonly at: Place; readonly program: string; readonly law: string; readonly commitment: string }
  /** Let `(program, law)` in for what stands at `at` and below, by verified proof, L+1 claims of the checkers there, or a proved lemma. */
  | {
      readonly relation: 'law_show'
      readonly at: Place
      readonly program: string
      readonly law: string
      readonly by: 'proof' | 'claims' | 'lemma'
      readonly from?: string
      readonly output?: string
      readonly marks?: string
      readonly claims?: readonly LawClaim[]
      readonly lawSpec?: Law
      /** With a proof of a program that a topic is bound to: the content that holds what `program` is the hash of (`programBytes`). */
      readonly bound?: string
    }
  /** Permanently convict the false `shown` records for `(program, law)` at `at` and below, by L+1 checkers of that place. */
  | {
      readonly relation: 'law_convict'
      readonly at: Place
      readonly program: string
      readonly law: string
      readonly proof: string
      readonly reason: string
      /** By their whole keys, as in a claim. */
      readonly refuters: readonly KeyHex[]
      readonly signatures: readonly string[]
    }

/** The one rule by which signers may make their steps next (`signers_rule`): a step changes these three to this and to nothing else. */
export type SignersRule = Pick<Signers, 'need' | 'by' | 'waitMs'>

/** A recovery share sealed to one recipient's ML-KEM-768 wrap key (`sealRecoveryShare`). */
export interface SealedRecoveryShare {
  /** The HPKE encapsulated key (1088 bytes, hex). */
  readonly encapsulatedKeyHex: string
  /** The sealed 32-byte share and its tag (48 bytes, hex). */
  readonly ciphertextHex: string
}

/** One recovery guardian: who it is, and its Shamir share of the recovery secret, sealed to it. */
export interface LogGuardian {
  /** The guardian's ML-DSA-65 key: it signs its `recovery_share`. It need not be a member. */
  readonly principalHex: string
  /** Its ML-KEM-768 public key (hex): its share is sealed to it. */
  readonly wrapKeyHex: string
  /** The share's Shamir x-coordinate (1..255, distinct among the guardians). */
  readonly shareIndex: number
  /** `recoveryShareCommitment` of the share: a recovering device checks each share it opens. */
  readonly shareCommitment: string
  readonly sealedShare: SealedRecoveryShare
  readonly label?: string
}

/**
 * The log's recovery guardians (`guardians`), "trusted contacts": a recovery keyring (a principal
 * derived from a 32-byte recovery secret, `deriveRecoveryKeyring`) is given `read`, sealed every
 * epoch's keys like any member, and the secret is Shamir-split `threshold`-of-N among the guardians,
 * each share sealed to its guardian. A device that lost everything asks (`recovery_request`); each
 * guardian, after comparing a four-digit number with the person (`recovery_number`), reseals its share
 * to the device (`recovery_share`), no sooner than `delayMs` after the request settled, so live
 * devices of the account (or an admitter) can `cancel_recovery` first. With `threshold` shares the
 * device rebuilds the secret, derives the keyring, signs `recover` as it (taking the guarded
 * identity) and adopts the keys sealed to it.
 *
 * The keyring itself only reads and signs `recover` (any other fact it signs is refused,
 * `AUTHORITY_RECOVERY_KEYRING`). Guardians never see application data. Residual trust: `threshold`
 * guardians together can rebuild the secret and read what the log seals to the keyring; recovering
 * an identity still takes the on-log request and
 * its delay, which the account's devices see and can cancel.
 */
export interface LogGuardiansConfig {
  readonly threshold: number
  /** The recovery keyring's ML-DSA-65 key and ML-KEM-768 public key (hex). */
  readonly keyringHex: string
  readonly keyringWrapKeyHex: string
  /** How long after a request settles (authority time) guardians may answer it. */
  readonly delayMs: number
  /** Ordered by `shareIndex`. */
  readonly guardians: readonly LogGuardian[]
}

/** One file of a release. */
export interface ReleaseFile {
  /** sha256 of its bytes (hex). */
  readonly hash: string
  readonly size: number
  readonly type: string
}
