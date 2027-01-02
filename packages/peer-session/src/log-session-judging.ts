import { bytesToHex, equalBytes, hexToBytes, principalIdSync, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import { type ComputePriority, type ComputeRunner, decodeAnyEntry, type LogEntry, prewarmSignatures, readShownRequest, sealingDigest, showRequest, type SignatureCheck } from '@chronolog/kernel'
import { MAX_WITHDRAWN_SEALINGS } from './authority-relations.js'
import { domainFactKey, factsNamedIn } from './authority-registers.js'
import { epochReaderExpired } from './authority-asked.js'
import type { WithdrawnRequest, WithdrawnSealings } from './authority-statements.js'
import { domainLabel } from './domain-records.js'
import { type EntryLogHost, type EntrySource, type IncomingEntry, type MadeHere, readOpened, requestOf, sealFor, type TakenEntries, type TakeOptions, type Verdict, votedOn, votesDomain, votesRecord } from './entry-log.js'
import { DEFAULT_SETTLEMENT } from './log-anchors.js'
import type { WholeKey } from './log-keys.js'
import { takeResults } from './log-result-nodes.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionChanges } from './log-session-changes.js'
import type { SessionChecking } from './log-session-checking.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { commandTopics } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFolding } from './log-session-folding.js'
import { authorityGenesisOf, familyAdmission, metadataHiddenAt } from './log-session-genesis.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLaws } from './log-session-laws.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionStanding } from './log-session-standing.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { DomainRecord, InvalidLogEntry, StoredLogEntry } from './log-session-types.js'
import type { SessionVoting } from './log-session-voting.js'
import { noticeTag } from './log-session-wire-limits.js'
import { isSequencePolicy, sequenceMembers } from './settled-sequence.js'
import { SparedEntries } from './spared-entries.js'

/** Of so many unknown domains at most this device remembers that it asked for their rules. */
const MOST_RULES_ASKED = 256

const MAX_INVALID_ENTRY_DIAGNOSTICS = 64

/** What `SessionJudging` uses of the session. */
export interface SessionJudgingParts extends Pick<SessionBase, 'entries' | 'genesis' | 'identity' | 'keyOf' | 'keys' | 'logId' | 'modulePrograms' | 'now' | 'options' | 'orderingKey' | 'store' | 'votes'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'online'>
  readonly standing: Pick<SessionStanding, 'refreshAuthority_'>
  readonly claims: Pick<SessionClaims, 'ingestClaims_'>
  readonly publishing: Pick<SessionPublishing, 'declaredContent_' | 'servicePlace_'>
  readonly programs: Pick<SessionPrograms, 'applyNewBindings_' | 'onBindings_'>
  readonly laws: Pick<SessionLaws, 'readyFor_'>
  readonly keyring: Pick<SessionKeyring, 'askServiceForKeys_' | 'getGroupKey' | 'hidesAuthors_' | 'keysAskedThere_' | 'keysWanted_' | 'obtainGroupKey_' | 'sealsAt_' | 'wantKeys'>
  readonly changes: Pick<SessionChanges, 'asking_' | 'settleStartedKeys_'>
  readonly outbox: Pick<SessionOutbox, 'sealWaiting_'>
  readonly authority: Pick<SessionAuthority, 'authorityHistory_' | 'coverAuthority_' | 'ensureAuthorityView_' | 'lacksHistory_' | 'loadAuthorityHistory_' | 'storeHistoryFirst_' | 'view_'>
  readonly bases: Pick<SessionBases, 'baseCovers_' | 'checkpointBases_'>
  readonly checking: Pick<SessionChecking, 'historySeen_'>
  readonly lanes: Pick<SessionBatchLanes, 'laneRecord_' | 'laneRuntime_' | 'laneSegments_' | 'sequenceCertificates'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_' | 'finalityBindings_' | 'sequencePolicy_' | 'settlement_'>
  readonly voting: Pick<SessionVoting, 'anybodyWrites_' | 'blindOn_' | 'noteKnown_' | 'trials_' | 'trialsHere_' | 'votingPolicy_'>
  readonly own: Pick<SessionOwnWrites, 'behindBase_' | 'isOrdered_' | 'noteHeld_' | 'noteOwnRequest_' | 'refusedWrites_' | 'revisedWrite'>
  readonly folding: Pick<SessionFolding, 'settledEngines_'>
  readonly refolding: Pick<SessionRefolding, 'refoldVoted_' | 'votesMoved_'>
  readonly peers: Pick<SessionPeerAccess, 'emitPeerFacts_'>
  readonly sync: Pick<SessionSyncing, 'hiddenDates_'>
  readonly domains: Pick<SessionDomains, 'allDomains_' | 'engines_' | 'heedDomains_' | 'privacyAt' | 'specOf_' | 'specs_'>
  readonly life: Pick<SessionLife, 'notifyChange_' | 'written_'>
}

/** Taking entries in: what becomes of each, and what this device knows of those it can't take. */
export class SessionJudging {
  readonly #parts: SessionJudgingParts

  constructor(parts: SessionJudgingParts) {
    this.#parts = parts
    this.#computePool = parts.options.computePool ?? null
  }

  readonly #invalidEntries: InvalidLogEntry[] = []

  /** Whether nobody hands out the content of the entry or entry `id` of `domain` any more: the log withdrew it or hid its content. */
  contentGone(domain: string, id: string): boolean {
    const view = this.#parts.authority.view_, registers = view?.latest().registers
    if (view === null || registers === undefined || registers.withdrawn.size + registers.hidden.size === 0) return false
    return [id, ...this.#parts.entries.outerIds(domain, id)].some(id => view.withdrawn(domain, id) || view.hidden(domain, id) !== undefined)
  }

  /** The height of the last batch a hidden entry of `domain` settled in, or null: a checkpoint past it is what a new device needs. */
  hiddenThrough(domain: string): number | null {
    let through: number | null = null
    const hidden = this.#parts.authority.view_?.latest().registers.hidden
    if (hidden !== undefined) for (const id of factsNamedIn(hidden, domain)) through = Math.max(through ?? 0, hidden.get(domainFactKey(domain, id))!)
    return through
  }

  /**
   * Whether new readers of `domain` wait for a checkpoint past the content the log hid: neither the
   * one this device started from stands for it, nor one at `height`, nor one cut at `throughMs`.
   */
  hiddenPast(domain: string, height: number, throughMs: number): boolean {
    const hidden = this.hiddenThrough(domain)
    if (hidden === null || this.#parts.bases.baseCovers_(domain, hidden) || height >= Math.max(hidden, 1)) return false
    const settledMs = hidden === 0 ? this.#parts.lanes.laneSegments_(domain)?.find(s => s.lane === 'settled-sequence')?.from
      : this.#parts.lanes.sequenceCertificates(domain).find(c => c.batch.height === hidden)?.batch.atMs
    return settledMs !== undefined && throughMs < settledMs
  }

  /**
   * Entries of domains that hide their authors which the log withdrew or hid, and of which this device knows an id that
   * was not named: a writer seals its entry again after a rotation, and what is around it has another id then. With the height a
   * hidden one settled in.
   */
  entriesToForget(): readonly { readonly domain: string; readonly ids: readonly string[]; readonly height?: number }[] {
    const out: { domain: string; ids: readonly string[]; height?: number }[] = []
    const registers = this.#parts.authority.view_?.latest().registers
    if (registers === undefined || registers.withdrawn.size + registers.hidden.size === 0) return out
    for (const domain of this.#parts.domains.specs_.keys()) for (const keys of [registers.withdrawn, registers.hidden]) {
      for (const id of factsNamedIn(keys, domain)) {
        const ids = (this.#parts.entries.known.get(domain)?.has(id) === true ? this.#parts.entries.outerIds(domain, id) : []).filter(e => !keys.has(domainFactKey(domain, e)))
        const height = keys === registers.hidden ? registers.hidden.get(domainFactKey(domain, id)) : undefined
        if (ids.length > 0) out.push({ domain, ids, ...(height !== undefined ? { height } : {}) })
      }
    }
    return out
  }

  /** Whether `domain` settles in batches, or did for a time (`settled-sequence`): nobody takes an entry out of it. */
  settlesBatches(domain: string): boolean {
    return this.#parts.lanes.laneSegments_(domain) !== null
  }

  /** The domain this device holds the entry `factId` in, and every id it is known by there. */
  heldAs(factId: string): { readonly domain: string; readonly ids: readonly string[] } | undefined {
    for (const [domain, facts] of this.#parts.entries.known) if (facts.has(factId)) return { domain, ids: this.#parts.entries.outerIds(domain, factId) }
    return undefined
  }

  /** The sealings of those of `ids` that this device holds, for a withdrawal to name (`WithdrawnSealings`); none in a public domain. */
  withdrawnSealings(domain: string, ids: readonly string[]): readonly WithdrawnSealings[] {
    const found = new Map<string, Set<string>>(), asked = new Set(ids)
    for (const known of this.#parts.entries.known.get(domain)?.keys() ?? []) for (const { id, entry } of this.#parts.entries.rows(domain, known)) {
      const sent = entry === undefined || !asked.has(id) ? null : decodeAnyEntry(entry)
      if (sent !== null && 'sealing' in sent) found.set(id, (found.get(id) ?? new Set()).add(bytesToHex(sealingDigest(sent.sealing))))
    }
    return [...found].map(([factId, digests]) => ({ factId, digests: [...digests].sort().slice(0, MAX_WITHDRAWN_SEALINGS) })).sort((a, b) => a.factId < b.factId ? -1 : 1)
  }

  /**
   * What a withdrawal shows of those of `ids` that this device holds and that counted once (`WithdrawnRequest`), so that no second try counts.
   * One that is known to be refused counted for nothing.
   */
  async withdrawnRequests(domain: string, ids: readonly string[]): Promise<readonly WithdrawnRequest[]> {
    const label = domainLabel(this.#parts.domains.specOf_(domain)), engine = this.#parts.domains.engines_.get(domain)?.ahead, out: WithdrawnRequest[] = []
    const asked = ids.filter(id => this.#parts.entries.known.get(domain)?.get(id)?.request?.ends !== undefined && engine?.getOutcome(id, 0)?.status !== 'rejected')
    if (asked.length === 0) return out
    const newest = label === undefined || label === 'public' ? null : this.#parts.keyring.getGroupKey(label), shown = new Set<string>()
    for (const opened of await this.#parts.entries.opened(domain, new Set(asked))) {
      const { entry, id } = readOpened(this.#parts.logId, domain, opened), hex = bytesToHex(id), request = showRequest(entry, 'credential')
      if (shown.has(hex) || !asked.includes(hex) || readShownRequest(id, request) === null) continue
      if (label !== 'public' && newest === null) throw new Error(`KEY_MISSING: no key to seal the request of ${hex} for ${domain}`)
      shown.add(hex)
      out.push({ factId: hex, shown: newest === null ? request : await sealFor(label!, newest.key, request, requestOf(id)) })
    }
    return out.sort((a, b) => a.factId < b.factId ? -1 : 1)
  }

  /**
   * Domains that hold an entry whose key this device lacks, with the key it waits for. A member that
   * holds the key seals it to this device; until then the domain shows what this device can read.
   */
  get awaitingKeys(): ReadonlyMap<string, { readonly group: string; readonly epoch: string }> {
    const out = new Map<string, { readonly group: string; readonly epoch: string }>()
    for (const domain of this.#parts.domains.specs_.keys()) {
      const need = this.#parts.entries.awaiting(domain, (group, epoch) => this.#parts.authority.view_?.latest().registers.groups.get(group)?.epochs.has(epoch) !== false)
      if (need !== undefined) out.set(domain, need)
    }
    return out
  }

  /** Settled entries this session skipped because they could not be read, newest last (bounded). */
  invalidEntries(): readonly InvalidLogEntry[] {
    return this.#invalidEntries.slice()
  }

  #noteUnreadable({ domain, id, copy, at }: StoredLogEntry, why: 'broken' | 'unsigned'): void {
    this.#invalidEntries.push({ domain, factId: id, authorTimeMs: at, reason: why === 'broken' ? 'ENTRY_BROKEN: it does not open, or what is in it is no entry' : 'ENTRY_UNSIGNED: somebody it names did not sign it' })
    if (this.#invalidEntries.length > MAX_INVALID_ENTRY_DIAGNOSTICS) this.#invalidEntries.shift()
    if (why === 'broken') this.noteVoidEntry_(domain, copy)
  }

  /** Per domain, the copies no reader can read as an entry: votes and batches that name one go on without it. */
  readonly voidEntries_ = new Map<string, Set<string>>()

  noteVoidEntry_(domain: string, copy: string): void {
    let ids = this.voidEntries_.get(domain)
    if (ids === undefined) this.voidEntries_.set(domain, ids = new Set())
    if (ids.has(copy)) return
    ids.add(copy)
    this.#parts.refolding.votesMoved_.add(domain)
    this.#parts.store?.putVoidEntry(domain, copy)
  }

  /** Keys that came along with something not checked yet, such as a root: at hand for a while (`LogKeys.pass`). */
  passKeys(keys: readonly WholeKey[]): void { for (const [, key] of keys) this.#parts.keys.pass(key) }

  /** Whether an entry dated `t` is past this device's clock plus the domain's skew (held until due). */
  #isFuture(domain: string, t: number): boolean {
    return t > this.#parts.now() + this.maxFutureSkew_(domain)
  }

  maxFutureSkew_(domain: string): number { return (this.#parts.decisions.sequencePolicy_(domain) ?? this.#parts.decisions.settlement_(domain))?.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs }

  /**
   * Take entries of a domain of the log, each checked whoever gave it. Those of this device's own store were checked before
   * they were kept: whoever can write there can replace the keys, cursors and entries in it anyway. `stopped`: the service
   * lacks what one of them says and this device can't go on without it (`prunedBehind`); those before it are taken.
   */
  async takeEntries_(domain: string, given: readonly (StoredLogEntry | IncomingEntry)[], source: EntrySource, options: TakeOptions = {}): Promise<TakenEntries & { readonly stopped: boolean }> {
    const whole: IncomingEntry[] = []
    let stopped = false
    for (const one of given) {
      if (one.entry !== undefined) { whole.push(one); continue }
      if (this.#goesWithout(domain, one as StoredLogEntry)) continue
      // No service drops these: nothing is judged without them
      if (domain === AUTHORITY_DOMAIN) throw new Error('AUTHORITY_ENTRY_WITHOUT_BODY')
      this.#parts.host.at_.prunedBehind.add(domain)
      // Who can't open the domain shows no state that lacks it, and votes on what comes after
      if (this.#parts.voting.blindOn_(domain)) continue
      stopped = true
      break
    }
    const taken = await this.#parts.entries.take(domain, whole, source, options)
    if (this.#parts.domains.specOf_(domain) === undefined) { for (const [, key] of options.keys ?? []) this.#parts.keys.pass(key); this.#askForRules(domain) }
    this.#askForMissingKeys()
    // It checks all of this itself before it keeps an entry
    if (source === 'service' && taken.rejected > taken.broken) throw new Error('LOG_ENTRY_INVALID')
    // It takes none whose content it lacks: so it says that it holds that content (`contentHere`)
    if (source === 'service' && (this.#parts.voting.votingPolicy_(domain) !== null || this.#parts.decisions.sequencePolicy_(domain) !== null)) {
      this.#parts.publishing.declaredContent_.lieAt(this.#parts.publishing.servicePlace_, domain, taken.accepted.flatMap(copy => this.#parts.entries.entry(domain, copy)?.id ?? []))
    }
    return { ...taken, stopped }
  }

  readonly #rulesAskedFor = new Set<string>()
  /** Entries of `domain` came, and the rules held here name no such domain: they wait, and the service is asked for the rules once. */
  #askForRules(domain: string): void {
    if (this.#rulesAskedFor.has(domain) || this.#parts.host.host === null || !this.#parts.host.online) return
    if (this.#rulesAskedFor.size >= MOST_RULES_ASKED) this.#rulesAskedFor.clear()
    this.#rulesAskedFor.add(domain)
    void this.#parts.standing.refreshAuthority_().catch(() => undefined)
  }

  async takeVotes_(domain: string, votes: readonly (StoredLogEntry | IncomingEntry)[], source: EntrySource, options: TakeOptions): Promise<TakenEntries> {
    const taken = await this.#parts.entries.take(votesDomain(domain), votes, source, options)
    this.#askForMissingKeys()
    if (domain === AUTHORITY_DOMAIN && taken.added.length > 0) this.#historyCame()
    return taken
  }

  /** More of the authority's history, or of the votes on it, came by itself. What waits for it (`lacksHistory`) may go on now. */
  #historyCame(): void {
    if ((this.#parts.authority.view_?.pastEntries().length ?? 0) === 0 || this.#parts.authority.authorityHistory_ !== null || [...this.#parts.domains.specs_.keys()].every(domain => this.#parts.authority.lacksHistory_(domain) === null)) return
    this.#parts.checking.historySeen_.undecidedAtMs = Number.NEGATIVE_INFINITY
    void this.#parts.authority.loadAuthorityHistory_().catch(() => undefined)
  }

  /** Whether this device needs none of what an entry says that the service has no body of: it was withdrawn or hidden, or a checkpoint stands for it. */
  #goesWithout(domain: string, { id, copy, at }: StoredLogEntry): boolean {
    if (this.holdsTag(noticeTag(this.#parts.logId, domain, copy)) || this.#parts.authority.view_?.withdrawn(domain, id) === true) return true
    const hidden = this.#parts.authority.view_?.hidden(domain, id)
    if (hidden !== undefined) return this.#parts.bases.baseCovers_(domain, hidden)
    const base = this.#parts.bases.checkpointBases_.get(domain)
    return base !== undefined && at <= base.throughMs
  }

  /** The authority goes on with entries just held; those before its checkpoint are kept towards its history. */
  async #authorityTook(copies: readonly string[]): Promise<void> {
    const view = this.#parts.authority.ensureAuthorityView_(), behind = ({ id, head: { at } }: LogEntry): boolean => view.behindBase({ id, at })
    const mine = (copy: string): MadeHere | undefined => this.#parts.entries.row(AUTHORITY_DOMAIN, copy)?.mine
    // One that was refused before anybody had it is no entry of the log
    const all = copies.filter(copy => mine(copy)?.refused === undefined || mine(copy)?.given === true).flatMap(copy => this.#parts.entries.entry(AUTHORITY_DOMAIN, copy) ?? []), entries = all.filter(e => !behind(e))
    if (entries.length < all.length) { view.keepPast(all.filter(behind)); this.#historyCame() }
    if (entries.length === 0) return
    const oldest = entries.reduce((t, e) => view.has(e.id) ? t : Math.min(t, view.positionOf(e)), Infinity)
    const finalThrough = this.#parts.decisions.byDomain_.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? null
    let added: number
    try {
      await this.#parts.laws.readyFor_(entries)
      added = view.ingest(entries)
    } catch (err) {
      // Not folded, so not held: they are new when they come again
      for (const { id } of entries) this.#parts.entries.drop(AUTHORITY_DOMAIN, id)
      throw err
    }
    this.#parts.domains.heedDomains_()
    // In the same step: this device's own new epoch is never seen without its key
    this.#parts.changes.settleStartedKeys_()
    if (added === 0) return
    // An entry sorting inside what the settled folds used: they are folded again
    if (finalThrough === null || oldest <= finalThrough) this.#parts.folding.settledEngines_.clear()
    this.#parts.programs.onBindings_?.()
    await this.#parts.programs.applyNewBindings_()
  }

  /** Ask whoever may have them for the keys that held entries wait for. */
  #askForMissingKeys(): void {
    const missing = this.#parts.entries.keysMissing(), asks = missing.length === 0 ? [] : [this.#parts.keyring.wantKeys(missing)]
    if (this.#parts.keyring.hidesAuthors_()) {
      // Of a member that never signed anything the service has none: it is asked again once something here waits for a key
      const members = this.#parts.keys.lacks(this.#parts.authority.view_!.latest().registers.devices.keys()).filter(id => !this.#parts.keyring.keysWanted_.has(id) && (missing.length > 0 || !this.#parts.keyring.keysAskedThere_.has(id)))
      if (members.length > 0) asks.push(this.#parts.keyring.askServiceForKeys_(members))
    }
    if (asks.length > 0) this.keysComing_ = Promise.all([this.keysComing_, ...asks]).then(() => undefined, () => undefined)
  }

  /** Ends when the service has answered every question for keys so far, and what waited for them is taken up. */
  keysComing_: Promise<void> = Promise.resolve()

  /** A key came, the authority went on, or time did: what waited for it is taken up. Folds what it changed; `ask`: the service too, for the groups' keys. */
  async lookAgain_(ask = false): Promise<string[]> {
    const more = [...await this.#parts.entries.lookAgain(ask)].filter(domain => votedOn(domain) === null)
    await this.#parts.refolding.refoldVoted_(...more)
    if (more.length > 0) this.#parts.life.notifyChange_(more)
    return more
  }

  readonly #computePool: ComputeRunner | null

  /**
   * Check these signatures on the compute pool's workers first (`prewarmSignatures`): the checks
   * that follow find the receipts. Without a pool, or before its workers run, nothing happens.
   */
  async prewarm_(checks: readonly SignatureCheck[], priority: ComputePriority): Promise<void> {
    if (this.#computePool === null || checks.length === 0) return
    try { await prewarmSignatures(this.#computePool, checks, priority) } catch { /* every signature is still checked here */ }
  }

  /**
   * The `noticeTag` of every copy this device took. One hash and one insert when an entry is first held; a reopened device builds
   * it again as it takes its stored entries. Never shrinks: a tag once held stays held.
   */
  readonly #heldTags = new Set<string>()

  #holdTag(domain: string, copy: string): void {
    this.#heldTags.add(noticeTag(this.#parts.logId, domain, copy))
  }

  /**
   * Whether this device took the entry a change notice names by `tag` (`noticeTag`). A member with
   * links that holds every tag a notice names need not sync for it: its links carried them.
   */
  holdsTag(tag: string): boolean {
    return this.#heldTags.has(tag)
  }

  #policyKeysOf = -1

  /** Whoever orders a domain is named by the key itself, and need not be a device of the log, so nobody could be asked for that key: it stands here with the policy. */
  learnPolicyKeys_(): void {
    const version = this.#parts.authority.view_?.version ?? -1
    if (this.#policyKeysOf === version) return
    this.#policyKeysOf = version
    for (const domain of this.#parts.domains.allDomains_()) for (const { verifier } of this.#parts.decisions.finalityBindings_(domain)) {
      if (isSequencePolicy(verifier.policy)) for (const { key } of sequenceMembers(verifier.policy)) this.#parts.keys.add(hexToBytes(key))
    }
  }

  entryHost_(): EntryLogHost {
    const specOf = (domain: string): DomainRecord | undefined => {
      const voted = votedOn(domain), spec = this.#parts.domains.specOf_(voted ?? domain)
      return spec === undefined || voted === null ? spec : votesRecord(spec)
    }
    return {
      logId: this.#parts.logId,
      record: specOf,
      keyOf: this.#parts.keyOf,
      learn: (ids, keyOf, there) => {
        for (const id of ids) {
          if (there) this.#parts.host.at_.keys.add(bytesToHex(id))
          if (this.#parts.keys.stays(id)) continue
          const key = keyOf(id)
          if (key !== null) this.#parts.keys.add(key)
        }
      },
      seedOf: by => [this.#parts.identity, ...this.#parts.orderingKey === null ? [] : [this.#parts.orderingKey]].find(k => equalBytes(principalIdSync(hexToBytes(k.publicKeyHex)), by))?.signingSeed ?? null,
      groupKey: async (label, epoch, ask) => this.#parts.keyring.getGroupKey(label, epoch)?.key ?? (ask && this.#parts.host.online
        ? await this.#parts.keyring.obtainGroupKey_(label, epoch).catch((err: unknown) => { throwHostFault(err); return null }) : null),
      newestKey: label => this.#parts.keyring.getGroupKey(label),
      isFuture: (domain, atMs) => this.#isFuture(votedOn(domain) ?? domain, atMs),
      // Of the authority everything is kept, whoever gives it: its history is asked for as soon as something older has to be judged
      behind: (domain, atMs) => votedOn(domain) === null && domain !== AUTHORITY_DOMAIN && atMs <= (this.#parts.bases.checkpointBases_.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY),
      coming: async (domain, rows, checks) => {
        if (votedOn(domain) === null) await this.#parts.authority.storeHistoryFirst_(domain, rows.map(row => row.at))
        await this.prewarm_(checks, 'ingest')
      },
      judge: (domain, entry, epoch, source) => this.#judge(domain, entry, epoch, source),
      ready: entries => this.#parts.laws.readyFor_(entries),
      tried: async (domain, entries, from) => (await this.#parts.voting.trials_()).tried(domain, entries, from),
      settled: (domain, copy, atMs) => this.namedBy_(domain, copy) !== null || this.#pastCut(domain, atMs),
      held: (domain, row, entry, isNew) => {
        this.#holdTag(domain, row.copy)
        if (this.#parts.domains.specs_.has(domain)) this.#parts.voting.noteKnown_(domain, row.copy)
        if (!isNew || entry === null || !this.#parts.domains.specs_.has(domain)) return
        this.#parts.own.noteOwnRequest_(domain, entry)
        if (entry.request !== null) this.#parts.life.written_?.(entry.by, entry.request.id, entry.head.at!)
        this.#parts.claims.ingestClaims_(domain, entry)
        if (this.#parts.voting.anybodyWrites_(domain)) this.#spared.note(domain, this.#personOf(entry), entry.head.at!, entry.id)
      },
      again: (domain, entry, source) => {
        if (votedOn(domain) !== null) return
        if (source === 'service' && !this.#parts.own.behindBase_(domain, entry)) this.#parts.own.refusedWrites_.delete(entry.id)
        this.#parts.own.noteHeld_(domain, entry.id)
      },
      keep: (row, entry) => {
        const voted = votedOn(row.domain)
        if (voted !== null) this.#parts.store?.putVote(voted, row)
        else if (entry === null) this.#parts.store?.putWaiting(row)
        else this.#parts.store?.putEntry(row, entry)
      },
      drop: (row, entry) => {
        const voted = votedOn(row.domain)
        if (voted !== null) this.#parts.store?.deleteVote(voted, row)
        else if (entry === null) this.#parts.store?.deleteWaiting(row)
        else this.#parts.store?.deleteEntry(row, entry)
      },
      unreadable: (row, why) => { if (votedOn(row.domain) === null) this.#noteUnreadable(row, why) },
      stored: async () => { await this.#parts.store?.flush() },
      taken: async (domain, copies, source, { from, results }) => {
        const cas = this.#parts.modulePrograms?.options.cas
        if (cas !== undefined && results !== undefined && results.length > 0) await takeResults(cas, copies.flatMap(copy => this.#parts.entries.entry(domain, copy) ?? []), results)
        if (domain === AUTHORITY_DOMAIN) await this.#authorityTook(copies)
        else if (source === 'service' || source === 'peer') for (const copy of copies) { const entry = this.#parts.entries.entry(domain, copy); if (entry !== undefined) this.#parts.own.noteHeld_(domain, entry.id) }
        const out = domain === AUTHORITY_DOMAIN ? copies.filter(copy => !this.#parts.changes.asking_.has(copy)) : copies
        if (out.length > 0) this.#parts.peers.emitPeerFacts_({ domain, copies: out, source, ...(from !== undefined ? { from } : {}) })
      },
    }
  }

  /** What becomes of an entry that is signed and readable, by what this device knows of the log. */
  async #judge(domain: string, entry: LogEntry, epoch: string | null, source: EntrySource): Promise<Verdict> {
    const verdict = await this.#judgeRight(domain, entry, epoch, source)
    if (verdict !== 'take' || source === 'author' || !this.#overSpared(domain, entry, source)) return verdict
    return this.#pastCut(domain, entry.head.at!) ? 'leave' : 'try'
  }

  /** The entries of members for batch programs, of which so many may come to nothing (docs/BATCH_PROGRAMS.md#what-members-send). */
  readonly #spared = new SparedEntries()
  /** Whose entry it is: all devices of a person count together. */
  #personOf(entry: LogEntry): string { return this.#parts.authority.view_?.latest().registers.accountOf(entry.by) ?? entry.by }
  /** Whether so much of what this member sent that day came to nothing here that the next one is tried first. One that the log names is taken, whatever came of others. */
  #overSpared(domain: string, entry: LogEntry, source: EntrySource): boolean {
    if (votedOn(domain) !== null || !this.#parts.voting.anybodyWrites_(domain)) return false
    const ahead = this.#parts.domains.engines_.get(domain)?.ahead
    const cameOf = (id: string) => { const outcome = ahead?.getOutcome(id, 0); return outcome && outcome.status === 'accepted' }
    // The service holds back by itself what nobody named (`SPARED`), and gives each only once. A link can bring any number at once, and is asked again
    return this.#spared.spent(domain, this.#personOf(entry), entry.head.at!, cameOf, source === 'service') &&
      this.#parts.authority.view_!.latest().registers.programsDecide(domain, commandTopics(entry)) && ![entry.id, entry.copy].some(name => this.namedBy_(domain, name) === 'log')
  }

  /** The same by its author's right to write there alone. */
  async #judgeRight(domain: string, entry: LogEntry, epoch: string | null, source: EntrySource): Promise<Verdict> {
    if (votedOn(domain) !== null) return 'take'
    if (familyAdmission(entry, this.#parts.genesis) !== null) return 'refuse'
    if (domain === AUTHORITY_DOMAIN || source === 'author') return 'take'
    if (this.#parts.own.behindBase_(domain, entry)) {
      // Votes list its copy without the date: it is known from here alone (`hiddenDates`)
      if (metadataHiddenAt(this.#parts.domains, domain, entry.head.at!)) this.#parts.sync.hiddenDates_.set(domain, (this.#parts.sync.hiddenDates_.get(domain) ?? new Map<string, number>()).set(entry.copy, entry.head.at!))
      return 'leave'
    }
    const named = this.#withoutRight(domain, entry) ? this.namedBy_(domain, entry.id) : 'log'
    if (named !== 'log') {
      // Past the votes or the batches on its time nobody counts it. Whoever reads a private domain and may not write there has no entry in it
      if (this.#pastCut(domain, entry.head.at!) || epoch !== null) return 'leave'
      // The service keeps those that a batch names, so that batch is on its way
      return named === null && source === 'service' && this.#parts.lanes.laneRecord_(domain) !== undefined ? 'unsettled' : 'try'
    }
    if (source === 'service') {
      // A write of this device the service refused on a retry, though an earlier attempt's answer was lost after it
      // stored it: the log holds it, as every replica will, so it is no refusal here
      this.#parts.own.refusedWrites_.delete(entry.id)
      return 'take'
    }
    // The service refused this device's own by the rights at its date, but it had its place in the order before, or got it since
    if (this.#parts.own.isOrdered_(domain, entry.id) && this.#parts.own.revisedWrite(entry.id) === undefined) { this.#parts.own.refusedWrites_.delete(entry.id); return 'take' }
    if (this.#parts.own.refusedWrites_.has(entry.id)) return 'leave'
    const view = this.#parts.authority.view_, at = entry.head.at!
    if (epoch === null || view === null) return 'take'
    if (at < view.startsAtMs) try { await this.#parts.authority.coverAuthority_([], at) } catch { return 'later' }
    if (!this.sealedTooOld_(domain, entry.copy, epoch, at)) return 'take'
    // Whoever gave it may not have heard of the rotation, and a vote on it may still come; past the votes on its time nobody counts it
    return this.#pastCut(domain, at) ? 'leave' : 'unsettled'
  }

  /** Whether an entry's author has no right to write in `domain`, and only the programs there say what may come of it (docs/BATCH_PROGRAMS.md). */
  #withoutRight(domain: string, entry: LogEntry): boolean {
    const view = this.#parts.authority.view_
    if (view === null || view.writes(entry.by, domain)) return false
    return view.latest().registers.programsDecide(domain, commandTopics(entry))
  }

  /**
   * Who names an entry of `domain`, by its id or a copy: `log`, a vote that counts or a certificate; else the member whose batch is
   * being voted on; null: nobody.
   */
  namedBy_(domain: string, name: string): 'log' | object | null {
    if (this.#parts.lanes.laneRuntime_?.runtime.names(domain, name) === true || this.#parts.votes.held_(domain)?.lists(name) === true) return 'log'
    return this.#parts.voting.trialsHere_?.proposedBy(domain, name) ?? null
  }

  /**
   * Whether this copy is sealed under an epoch before the group's newest at its time (a rotation that removed a reader came first), or
   * one a reader's `until` passed before it. The service refuses it, and no link's word is enough for it either: its writer seals it
   * again (`sealForNow`), which makes another copy. Judged at the entry's time, the same on every device: one written before the
   * rotation still passes on, as the history it is. One that a vote lists or a batch names counts all the same: whoever signed that had it before the rotation came.
   */
  sealedTooOld_(domain: string, copy: string, epoch: string, atMs: number): boolean {
    const view = this.#parts.authority.view_
    if (view === null || atMs < view.startsAtMs) return false
    const label = domainLabel(this.#parts.domains.specOf_(domain))!
    return (!this.#parts.keyring.sealsAt_(label, epoch, atMs) || epochReaderExpired(authorityGenesisOf(this.#parts.genesis), view.registersAt(atMs), label, epoch, atMs)) && this.#parts.votes.held_(domain)?.lists(copy) !== true && !this.#parts.own.isOrdered_(domain, this.#parts.entries.entry(domain, copy)?.id ?? copy)
  }

  /** Whether `domain` is final through `atMs` here. */
  #pastCut(domain: string, atMs: number): boolean { return atMs <= (this.#parts.decisions.byDomain_.get(domain)?.finalThroughMs ?? Number.NEGATIVE_INFINITY) }

  /** By private domain, the epochs that what is held there was looked at for. */
  readonly #sealedFrom = new Map<string, string>()

  /** The authority went on: after a rotation, what was sealed too late for the readers before it is sealed again where it is this device's, and waits where links brought it. */
  heedRotation_(domain: string): void {
    const label = domainLabel(this.#parts.domains.specOf_(domain))!, named = [...this.#parts.authority.view_?.latest().registers.groups.get(label)?.epochs.keys() ?? []], epochs = named.join()
    if (epochs === (this.#sealedFrom.get(domain) ?? named[0] ?? '')) return
    this.#sealedFrom.set(domain, epochs)
    this.#parts.entries.setAside(domain, (copy, epoch, atMs) => this.sealedTooOld_(domain, copy, epoch, atMs))
    this.#parts.outbox.sealWaiting_(label)
  }
}

/** What `LogSession` hands on to `SessionJudging`. */
export type SessionJudgingCalls = Pick<SessionJudging, 'hiddenPast' | 'entriesToForget' | 'settlesBatches' | 'heldAs' | 'withdrawnSealings' | 'withdrawnRequests' | 'awaitingKeys' | 'invalidEntries' | 'passKeys' | 'holdsTag' | 'contentGone' | 'hiddenThrough'>
