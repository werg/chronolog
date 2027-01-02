import { bytesToHex, type PrincipalId, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { NegentropyItem } from '@chronolog/kernel/negentropy'
import { domainLabel } from './domain-records.js'
import { idBefore, type IncomingEntry, signerKeys, type TakeOptions, votesDomain } from './entry-log.js'
import { type WholeKey, wholeKeys } from './log-keys.js'
import { packResults, type ResultNode } from './log-result-nodes.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionChanges } from './log-session-changes.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { commandTopics } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import { metadataHiddenAt } from './log-session-genesis.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { TagLink, TagRelay } from './log-session-tags.js'
import type { DomainRecord, LogCheckpoint, PeerFactEvent, PeerIngestResult, StoredLogEntry, TransferredCasNode } from './log-session-types.js'
import type { SessionVoting } from './log-session-voting.js'

export interface BodyPeer {
  fetchBody(ref: string, options?: { readonly signal?: AbortSignal }): Promise<Uint8Array | null>
  /**
   * Ask the peer for the checkpoint it offers of `domain` (`LogSession.peerCheckpoint`): its claim
   * and bundle location, with the bundle's content nodes already taken into this device's CAS
   * (checked against their hashes), or null. Nothing in it is trusted: `installCheckpoints` checks it.
   */
  fetchCheckpoint?(domain: string, options?: { readonly signal?: AbortSignal; readonly timeoutMs?: number }): Promise<LogCheckpoint | null>
  /** Whether whoever is there reads every private domain that this device knows of. */
  readsAll?(): boolean
  /** Resolves once the link has nothing being reconciled or sent (the authority it carries is in). */
  settled?(): Promise<void>
  /** Ask the peer for public content nodes (`PeerFactLink.fetchNodes`): those it gives, each checked against its hash. */
  fetchNodes?(hashes: readonly string[], options?: { readonly signal?: AbortSignal }): Promise<readonly { readonly hash: string; readonly encoded: Uint8Array }[]>
  /** Reconcile `domain` over this link once a domain is released from its checkpoint hold (`PeerFactLink.reconcile`). */
  reconcile?(domain: string): void
}

/** What a device gives a peer from its store alone (`LogSession.peerEarlier`): entries of a public domain, or the envelopes they came in. */
export interface PeerEarlier {
  readonly items: readonly NegentropyItem[]
  /** Entries as everybody gets them, by copy. */
  readonly held: ReadonlyMap<string, Uint8Array>
  /** Votes, by their copy. */
  readonly votes: ReadonlyMap<string, StoredLogEntry>
}

/** What `SessionPeerAccess` uses of the session. */
export interface SessionPeerAccessParts extends Pick<SessionBase, 'entries' | 'identity' | 'keyOf' | 'members' | 'modulePrograms' | 'store' | 'votes'> {
  readonly content: Pick<SessionContent, 'peerContentNode'>
  readonly publishing: Pick<SessionPublishing, 'declaredContent_'>
  readonly keyring: Pick<SessionKeyring, 'openHeldPeerLockboxes_'>
  readonly changes: Pick<SessionChanges, 'asking_' | 'isLate_' | 'renewChanges'>
  readonly outbox: Pick<SessionOutbox, 'handOut_' | 'storing_'>
  readonly authority: Pick<SessionAuthority, 'lacksHistory_' | 'rereading_' | 'view_'>
  readonly bases: Pick<SessionBases, 'awaited_' | 'checkpointBases_'>
  readonly judging: Pick<SessionJudging, 'contentGone' | 'lookAgain_' | 'takeEntries_' | 'takeVotes_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_'>
  readonly voting: Pick<SessionVoting, 'votesOn'>
  readonly own: Pick<SessionOwnWrites, 'heldBackWrites_'>
  readonly work: Pick<SessionFoldWork, 'retries_'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine_'>
  readonly earlier: Pick<SessionOwnBases, 'publishedBase_' | 'startedOwn_'>
  readonly refolding: Pick<SessionRefolding, 'deferredFoldDomains_' | 'emitEvidence_' | 'refold_' | 'scheduleDeferredFold_' | 'shouldDeferPeerFold_' | 'votesMoved_' | 'whileRunning_' | 'whileTaking_'>
  readonly domains: Pick<SessionDomains, 'privacyAt' | 'specOf_' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'whileOpen_'>
}

/** What peer links take of this session and give it. */
export class SessionPeerAccess {
  readonly #parts: SessionPeerAccessParts

  constructor(parts: SessionPeerAccessParts) {
    this.#parts = parts
  }

  /** Peer links that serve program bodies (`log-peer-entries.ts`). */
  readonly bodyPeers_ = new Set<BodyPeer>()

  readonly #peerSourceListeners = new Set<() => void>()

  /** A peer link that can serve program bodies (and checkpoints); the returned function detaches it. */
  attachBodyPeer(peer: BodyPeer): () => void {
    this.bodyPeers_.add(peer)
    this.#parts.publishing.declaredContent_.again()
    void this.#parts.work.retries_.now().catch(() => undefined)
    for (const l of [...this.#peerSourceListeners]) {
      try { l() } catch { /* A listener's failure is its own */ }
    }
    return () => { this.bodyPeers_.delete(peer) }
  }

  /** Linked peers that can be asked for checkpoints (`BodyPeer.fetchCheckpoint`). */
  checkpointPeers(): readonly (Required<Pick<BodyPeer, 'fetchCheckpoint' | 'settled'>> & Pick<BodyPeer, 'reconcile'>)[] {
    return [...this.bodyPeers_].filter((p): p is BodyPeer & Required<Pick<BodyPeer, 'fetchCheckpoint' | 'settled'>> => p.fetchCheckpoint !== undefined && p.settled !== undefined)
  }

  /** Called each time a peer link attaches as a source; returns the unsubscribe. */
  onPeerSource(listener: () => void): () => void {
    this.#peerSourceListeners.add(listener)
    return () => { this.#peerSourceListeners.delete(listener) }
  }

  /**
   * The checkpoint this device offers linked peers of each domain: the newest one it installed
   * (`installCheckpoints`, from the service or a peer) or published (`notePeerCheckpoint`). Only its
   * votes and the bundle's location are kept; the bundle's content is this device's CAS.
   */
  readonly peerCheckpoints_ = new Map<string, LogCheckpoint>()

  /** The newest verified checkpoint this device installed or published for `domain`, if any. */
  heldCheckpoint(domain: string): LogCheckpoint | undefined {
    return this.peerCheckpoints_.get(domain)
  }

  /** Offer `checkpoint` to peers if it is newer than the one offered for its domain (and names its bundle). */
  notePeerCheckpoint(checkpoint: LogCheckpoint): void {
    const { domain } = checkpoint
    if (!this.#parts.domains.specs_.has(domain) || checkpoint.bundle === undefined) return
    const held = this.peerCheckpoints_.get(domain)
    if (held !== undefined && held.throughMs >= checkpoint.throughMs) return
    this.peerCheckpoints_.set(domain, checkpoint)
    this.#parts.store?.putPeerCheckpoint(domain, checkpoint)
  }

  /**
   * The checkpoint of `domain` for a peer that asked: its votes, every CAS node its hints reach (as
   * stored: ciphertext of a private domain's), and of what goes along with them what is here; or null
   * when this device offers none or no longer holds its hints, or it is larger than `maxBytes`. The peer
   * checks everything (`installCheckpoints`); the link sends it only to a peer that may read the
   * domain.
   */
  async peerCheckpoint(domain: string, maxBytes: number): Promise<{ readonly checkpoint: LogCheckpoint; readonly keys: readonly WholeKey[]; readonly nodes: readonly TransferredCasNode[] } | null> {
    this.#parts.life.assertOpen_()
    const checkpoint = this.peerCheckpoints_.get(domain)
    const cas = this.#parts.modulePrograms?.options.cas
    if (checkpoint?.bundle === undefined || checkpoint.bundle.roots.length === 0 || cas === undefined) return null
    const nodes: TransferredCasNode[] = []
    let bytes = 0
    for (const hash of await cas.reachableExcept(checkpoint.bundle.roots, new Set())) {
      // A node this device no longer holds (the walk names it but cannot read it): no bundle here
      const got = await cas.getTransferBody(hash, 'none')
      if (got === null) return null
      bytes += got.body.byteLength
      if (bytes > maxBytes) return null
      nodes.push({ hash, encoded: got.body, partition: 'public' })
    }
    for (const hash of [...checkpoint.bundle.first ?? [], ...checkpoint.bundle.programs ?? []]) {
      const encoded = await this.#parts.content.peerContentNode(hash)
      if (encoded === null) continue
      bytes += encoded.byteLength
      if (bytes > maxBytes) return null
      nodes.push({ hash, encoded, partition: 'public' })
    }
    return { checkpoint, keys: wholeKeys(checkpoint.votes.map(vote => vote.head.by), this.#parts.keyOf), nodes }
  }

  /** The links that carry votes by tag, and what the keys for them are made of. */
  readonly tagLinks = new Set<TagLink>()
  /** The same through the service, for those whom no link leads to: an app brings it. */
  tagRelay: TagRelay | null = null

  // --- The peer fabric's entry access (log-peer-entries.ts carries these over links) ---

  /** Negentropy items over every entry this device knows in `domain` (used with the service's reconciler). */
  exportNegentropyItems(domain: string): readonly NegentropyItem[] {
    this.#parts.life.assertOpen_()
    const known = this.#parts.entries.known.get(domain)
    if (!known) return []
    return [...known.entries()].map(([factId, entry]) => ({
      timestamp: metadataHiddenAt(this.#parts.domains, domain, entry.head.at!) ? 0 : entry.head.at!,
      id: factId,
    }))
  }

  /** Entries of private domains as received (their envelopes), by inner entry id, so a peer can be sent the ciphertext. */
  /** When this device last wrote an entry or took new entries, votes or certificates from a link (`Date.now()`). */
  linkNewsAt = -Infinity

  readonly peerFactListeners_ = new Set<(event: PeerFactEvent) => void>()

  /**
   * Call `listener` when this device learns entries of a domain: `author` (its own new writes),
   * `service` (pulled or acknowledged), `peer` (from a link) or `store` (reopened). The peer fabric
   * pushes them to its links.
   */
  onPeerFacts(listener: (event: PeerFactEvent) => void): () => void {
    this.#parts.life.assertOpen_()
    this.peerFactListeners_.add(listener)
    return () => this.peerFactListeners_.delete(listener)
  }

  emitPeerFacts_(event: PeerFactEvent): void {
    if (event.copies.length === 0) return
    if (event.source === 'peer' || event.source === 'author') this.linkNewsAt = Date.now()
    for (const l of this.peerFactListeners_) {
      try { l(event) } catch { /* A listener's failure is its own */ }
    }
  }

  /** The domains peers exchange: the application domains and the authority domain. */
  peerDomains(): DomainRecord[] {
    return [this.#parts.domains.specOf_(AUTHORITY_DOMAIN)!, ...this.#parts.domains.specs_.values()]
  }

  /** The domain's spec (the authority domain included), or undefined for an unknown domain. */
  peerDomain(domain: string): DomainRecord | undefined {
    return this.#parts.domains.specOf_(domain)
  }

  /**
   * Where a comparison of `domain` with a peer has to begin for this device, and where it can: entries (`f`) and votes (`v`) dated after `need` it may
   * lack, those before `reach` it cannot give. Up to its final time it has every entry that counts. -1: from the start.
   */
  peerSpan(domain: string, set: 'f' | 'v'): { readonly need: number; readonly reach: number } {
    if (domain === AUTHORITY_DOMAIN) return { need: -1, reach: -1 }
    const floor = this.#parts.bases.checkpointBases_.get(domain)?.throughMs ?? -1
    // A vote that waits for one before it: some are missing, however final the domain is
    const sure = (set === 'f' || (this.#parts.votes.held_(domain)?.wanted().length ?? 0) === 0) && !this.#parts.authority.rereading_.has(domain) && this.#parts.authority.lacksHistory_(domain) === null
    return { need: sure ? Math.max(floor, this.#parts.decisions.byDomain_.get(domain)?.finalThroughMs ?? -1) : floor, reach: this.#parts.earlier.publishedBase_(domain)?.throughMs ?? -1 }
  }

  // --- What links tell each other of (`have`) ---

  /** Those of them that this device lacks. */
  peerMisses(domain: string, set: 'f' | 'v', copies: readonly string[]): string[] {
    return copies.filter(copy => !this.#parts.entries.knows(set === 'v' ? votesDomain(domain) : domain, copy))
  }

  /** What a link was asked for a moment ago: no other is asked meanwhile. */
  readonly peerAsked = new Set<string>()
  /** Whether all of these are here by way of links alone, and none is by `peer`, who gives its own to everybody at once. */
  cameByLinks(domain: string, set: 'f' | 'v', copies: readonly string[], peer: PrincipalId | undefined): boolean {
    return copies.every(copy => this.#parts.entries.cameByLink(set === 'v' ? votesDomain(domain) : domain, copy, peer))
  }

  /** What this device can give of the votes on `domain` dated after `fromMs`. */
  peerVoteItems(domain: string, fromMs = -1): NegentropyItem[] { return this.#parts.entries.items(votesDomain(domain)).filter(item => item.timestamp > fromMs) }
  /** The whole keys of who signed `entries`, votes among them, each once, as far as this device has them. */
  signersKeys(entries: readonly Uint8Array[]): WholeKey[] { return signerKeys(entries, this.#parts.keyOf) }

  /** The votes from before the state this device starts from that it still lacks: that state names them, and no comparison goes back so far. */
  peerVotesBefore(domain: string): string[] {
    const held = new Set(this.#parts.voting.votesOn(domain).map(v => v.copy))
    return (this.#parts.bases.checkpointBases_.get(domain)?.before ?? []).flatMap(([, copy]) => (held.has(copy) ? [] : [copy]))
  }

  /** The votes that these on `domain` follow. */
  votesAfter(domain: string, copies: readonly string[]): string[] {
    return copies.flatMap(copy => { const vote = this.#parts.entries.entry(votesDomain(domain), copy), before = vote === undefined ? null : idBefore(vote); return before === null ? [] : [bytesToHex(before)] })
  }

  /** The votes on the authority that somebody needs to go by these on `domain` (`Vote.signs`). */
  peerVotesSigning(domain: string, copies: readonly string[]): string[] { return domain === AUTHORITY_DOMAIN ? [] : this.#parts.entries.signing(votesDomain(domain), copies) }
  /** Those votes. `asks`: a device that asks for them by name. One that decides the domain with this one also gets those that only tags show, and the ones right before each. */
  peerVotes(domain: string, copies: readonly string[], asks?: PrincipalId): Uint8Array[] {
    const together = asks !== undefined && this.#parts.members.on?.tags.companions(domain).includes(asks) === true
    return together ? this.#parts.entries.withThoseBehind(votesDomain(domain), copies) : this.#parts.entries.bytes(votesDomain(domain), copies)
  }

  /** Take votes a peer sent, each checked as from anybody. */
  ingestPeerVotes(domain: string, votes: readonly Uint8Array[], options: TakeOptions = {}): Promise<PeerIngestResult> { return this.takePeerVotes_(domain, votes.map(entry => ({ entry })), options) }
  takePeerVotes_(domain: string, votes: readonly IncomingEntry[], options: TakeOptions = {}): Promise<PeerIngestResult> { return this.withPeerVotes_(domain, () => this.#parts.judging.takeVotes_(domain, votes, 'peer', options), options.from) }
  /** Run `take`, and decide `domain` anew if votes counted by it that didn't before. */
  withPeerVotes_<T>(domain: string, take: () => Promise<T>, from?: TakeOptions['from']): Promise<T> {
    return this.#parts.life.whileOpen_(() => this.#parts.refolding.whileRunning_(async () => {
      if (this.#parts.domains.specOf_(domain) === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
      const result = await take()
      if (this.#parts.refolding.votesMoved_.delete(domain)) {
        this.#parts.refolding.emitEvidence_([domain], from)
        await this.#parts.refolding.refold_([domain])
        this.linkNewsAt = Date.now()
      }
      return result
    }))
  }

  /** Copies of `domain` this device had no more room for until they count, and that a vote lists since: to be asked for again. */
  peerListedAgain(domain: string): string[] { return this.#parts.entries.listedAgain(domain) }

  /** What this device's store holds of `domain` after `fromMs` and before what the session holds, for a peer that lacks it. */
  async peerEarlier(domain: string, fromMs: number): Promise<PeerEarlier | null> {
    const own = this.#parts.earlier.startedOwn_.get(domain)?.own.base
    if (own === undefined || this.#parts.store === null || fromMs >= own.throughMs) return null
    const { entries, votes } = await this.#parts.store.earlierRows(domain, fromMs, own.throughMs)
    const items: NegentropyItem[] = [], held = new Map<string, Uint8Array>()
    for (const { id, row } of entries) {
      if (row.entry === undefined || held.has(row.copy) || this.#parts.judging.contentGone(domain, id) || this.#parts.judging.contentGone(domain, row.id)) continue
      held.set(row.copy, row.entry)
      items.push({ timestamp: row.at, id: row.copy })
    }
    return { items, held, votes: new Map(votes.map(v => [v.copy, v])) }
  }

  /** Negentropy items of the domain's entries dated after `fromMs` that this session can pass on: the time it shows (0 where its author is hidden) and the copy. */
  peerItems(domain: string, fromMs = -1): NegentropyItem[] {
    const spec = this.peerDomain(domain)
    if (spec === undefined) return []
    const out: NegentropyItem[] = []
    if (domain === AUTHORITY_DOMAIN) {
      for (const [id, entry] of this.#parts.authority.view_?.entries() ?? []) out.push({ timestamp: entry.head.at!, id })
      // Also from before the state it started from, if it has them
      for (const { id, head } of this.#parts.authority.view_?.pastEntries() ?? []) out.push({ timestamp: head.at!, id })
      return out
    }
    // Those it can't open, too: a voter without the key passes on what it lists
    for (const { row, at } of this.#parts.entries.sealed(domain)) if ((at === null || at > fromMs) && !this.#parts.judging.contentGone(domain, row.id)) out.push({ timestamp: row.at, id: row.copy })
    const heldBack = this.#parts.own.heldBackWrites_(domain)
    for (const [id, entry] of this.#parts.entries.known.get(domain) ?? []) {
      if (entry.head.at! <= fromMs || heldBack.has(id) || this.#parts.outbox.storing_.has(id) || this.#parts.judging.contentGone(domain, id)) continue
      for (const { entry: bytes, at, copy } of this.#parts.entries.rows(domain, id)) if (bytes !== undefined) out.push({ timestamp: at, id: copy })
    }
    return out
  }

  /** Whether this device wrote the entry that `copy` is one of. */
  isOwnEntry(domain: string, copy: string): boolean {
    return this.#parts.entries.entry(domain, copy)?.by === this.#parts.identity.id
  }

  /** What the programs of these entries' authors made, for whoever gets them. */
  peerResults(domain: string, copies: readonly string[], budget: number, skip?: ReadonlySet<string>): ResultNode[] {
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas === undefined || budget <= 0 || domain === AUTHORITY_DOMAIN || domainLabel(this.#parts.domains.specOf_(domain)) !== 'public') return []
    return packResults(cas, copies.flatMap(copy => this.#parts.entries.entry(domain, copy) ?? []), budget, skip !== undefined ? { skip } : undefined)
  }

  /**
   * These copies as everybody gets them: of a private domain sealed, never in clear. `keptBack`: those of this
   * device's own writes that nobody is given now (`heldBackWrites`). `keys`: those of who signed them.
   */
  async peerEntries(domain: string, copies: readonly string[]): Promise<{ readonly entries: readonly { readonly copy: string; readonly entry: Uint8Array }[]; readonly keys: readonly WholeKey[]; readonly keptBack: ReadonlySet<string> }> {
    this.#parts.life.assertOpen_()
    const asked = copies.flatMap(copy => { const entry = this.#parts.entries.entry(domain, copy); return entry === undefined ? [] : [{ copy, id: entry.id }] }), keptBack = new Set<string>()
    if (domain !== AUTHORITY_DOMAIN) {
      const heldBack = this.#parts.own.heldBackWrites_(domain)
      for (const { copy, id } of asked) if (heldBack.has(id) || this.#parts.outbox.storing_.has(id)) keptBack.add(copy)
    } else for (const { copy } of asked) {
      const row = this.#parts.entries.row(domain, copy)!, { mine } = row
      if (this.#parts.changes.asking_.has(copy) || (mine !== undefined && mine.given !== true && (mine.refused !== undefined || (this.#parts.changes.renewChanges !== null && this.#parts.changes.isLate_(row))))) keptBack.add(copy)
    }
    const free = asked.filter(({ copy, id }) => !keptBack.has(copy) && !this.#parts.judging.contentGone(domain, id)), moved = await this.#parts.outbox.handOut_(domain, free.map(({ id }) => id))
    const entries = free.flatMap(({ copy, id }) => { const entry = moved.has(id) ? undefined : this.#parts.entries.row(domain, copy)?.entry; return entry === undefined ? [] : [{ copy, entry }] })
    for (const copy of copies) { const row = this.#parts.entries.sealedCopy(domain, copy); if (row !== undefined && !this.#parts.judging.contentGone(domain, row.id)) entries.push({ copy, entry: row.entry! }) }
    return { entries, keys: signerKeys(entries.map(({ entry }) => entry), this.#parts.keyOf), keptBack }
  }

  /**
   * Take entries a peer sent (the authority domain's included), each checked as from anybody. They fold
   * provisionally until the domain's signers decide them. One this device already holds is accepted as held without
   * checking it again: several neighbours pass on each new entry. `options.from` names the link they came by (`PeerFactEvent.from`):
   * they are not sent back over it. `keys` and `results`: whole keys and content that came with them. A close called meanwhile waits for it.
   */
  ingestPeerEntries(domain: string, entries: readonly Uint8Array[], options: TakeOptions = {}): Promise<PeerIngestResult> {
    return this.#parts.life.whileOpen_(() => this.#parts.refolding.whileRunning_(() => this.#parts.refolding.whileTaking_(domain, async () => {
      if (this.#parts.bases.awaited_.has(domain)) return { accepted: [], added: [], rejected: 0, broken: 0 }
      // A link passes them on once they are checked, before they are folded here: only an application hears of them after
      const taken = await this.#parts.judging.takeEntries_(domain, entries.map(entry => ({ entry })), 'peer', options)
      if (taken.added.length === 0) return taken
      if (domain === AUTHORITY_DOMAIN) {
        await this.#parts.refolding.refold_([AUTHORITY_DOMAIN])
        // A lockbox a link brought before the epoch it keys was on this device's authority
        await this.#parts.keyring.openHeldPeerLockboxes_()
        await this.#parts.judging.lookAgain_()
      } else if (this.#parts.refolding.shouldDeferPeerFold_(domain, taken.added)) this.#parts.refolding.scheduleDeferredFold_(domain)
      else {
        this.#parts.refolding.deferredFoldDomains_.delete(domain)
        await this.#parts.folding.rebuildDomainEngine_(domain, 'others')
      }
      return taken
    })))
  }

  /** The topics a copy's commands are on (null: a private domain's, or one that isn't here). */
  peerEntryTopics(domain: string, copy: string): readonly string[] | null {
    const spec = this.peerDomain(domain)
    if (spec === undefined || domain === AUTHORITY_DOMAIN || domainLabel(spec) !== 'public') return null
    const entry = this.#parts.entries.entry(domain, copy)
    return entry === undefined ? null : commandTopics(entry)
  }
}

/** What `LogSession` hands on to `SessionPeerAccess`. */
export type SessionPeerAccessCalls = Pick<SessionPeerAccess, 'attachBodyPeer' | 'checkpointPeers' | 'onPeerSource' | 'heldCheckpoint' | 'notePeerCheckpoint' | 'peerCheckpoint' | 'tagLinks' | 'tagRelay' | 'exportNegentropyItems' | 'onPeerFacts' | 'peerDomains' | 'peerDomain' | 'peerSpan' | 'peerMisses' | 'peerAsked' | 'cameByLinks' | 'peerVoteItems' | 'signersKeys' | 'peerVotesBefore' | 'votesAfter' | 'peerVotesSigning' | 'peerVotes' | 'ingestPeerVotes' | 'peerListedAgain' | 'peerEarlier' | 'peerItems' | 'isOwnEntry' | 'peerResults' | 'peerEntries' | 'ingestPeerEntries' | 'peerEntryTopics' | 'linkNewsAt'>
