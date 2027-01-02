import { platformLocks, OutboxWriters } from './outbox-writers.js'
import type { SessionTimes } from './log-session-times.js'
import { bytesToHex } from '@chronolog/canonical'
import { decodeAnyEntry } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import type { KeptEntry } from './entry-log.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionChanges } from './log-session-changes.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import { authoring } from './log-session-later.js'
import type { SessionLife } from './log-session-life.js'
import { NO_IDS, type SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import { syncFromStore } from './log-session-persistence.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionRewriting } from './log-session-rewriting.js'
import type { SessionSending } from './log-session-sending.js'
import type { SessionStanding } from './log-session-standing.js'
import { publishOutbox } from './log-session-sync.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { JointRequests } from './log-session-together.js'
import type { PendingOutboxItem, SessionSyncResult } from './log-session-types.js'
import type { SessionVoting } from './log-session-voting.js'
import { LOG_BATCH_BYTES } from './log-session-wire-limits.js'
import type { SessionWriting } from './log-session-writing.js'

/** What `SessionOutbox` uses of the session. */
export interface SessionOutboxParts extends Pick<SessionBase, 'entries' | 'genesis' | 'options' | 'store'> {
  readonly times: Pick<SessionTimes, 'noteSent'>
  readonly host: Pick<SessionHost, 'at' | 'host' | 'online' | 'withHostClock'>
  readonly standing: Pick<SessionStanding, 'begins' | 'begun'>
  readonly idle: Pick<SessionIdle, 'requested'>
  readonly publishing: Pick<SessionPublishing, 'inlineContent' | 'publishResults'>
  readonly keyring: Pick<SessionKeyring, 'getGroupKey' | 'sealsAt'>
  readonly changes: Pick<SessionChanges, 'changesToSend' | 'hearFirst' | 'isPast' | 'noteGiven' | 'noteSending' | 'sendChanges' | 'settleChanges' | 'tellSent' | 'underway'>
  readonly authority: Pick<SessionAuthority, 'view'>
  readonly judging: Pick<SessionJudging, 'takeEntries'>
  readonly lanes: Pick<SessionBatchLanes, 'pullCertificates' | 'pushCertificates'>
  readonly voting: Pick<SessionVoting, 'trialsHere'>
  readonly own: Pick<SessionOwnWrites, 'agedAt' | 'copiesOf' | 'heldBack' | 'heldBackWrites' | 'unsent'>
  readonly rewriting: Pick<SessionRewriting, 'checkLateWrites'>
  readonly peers: Pick<SessionPeerAccess, 'emitPeerFacts'>
  readonly sending: Pick<SessionSending, 'askNowThere' | 'handIn' | 'noteThere' | 'withoutKnown'>
  readonly sync: Pick<SessionSyncing, 'syncAccess'>
  readonly writing: Pick<SessionWriting, 'authoringAccess'>
  readonly domains: Pick<SessionDomains, 'specs'>
  readonly life: Pick<SessionLife, 'assertOpen' | 'closing' | 'persistenceAccess' | 'takeOutbox' | 'whileOpen'>
}

/** This device's writes that no host has yet, and sending them. */
export class SessionOutbox {
  readonly #parts: SessionOutboxParts

  constructor(parts: SessionOutboxParts) {
    this.#parts = parts
    const locks = parts.store === null ? null : platformLocks()
    this.writers = locks === null ? null : new OutboxWriters(locks, writer => parts.life.takeOutbox(writer))
  }

  readonly pendingOutbox: PendingOutboxItem[] = []
  /** The sessions over this store (a profile's tabs), so one takes over what another leaves unsent. */
  readonly writers: OutboxWriters | null

  /** Entries authored here and not yet settled by the host. */
  get pendingCount(): number {
    return this.pendingOutbox.length + this.#parts.changes.changesToSend().length
  }

  /**
   * The group keys this device's own unsettled writes wait for, each group and epoch once. A write
   * to a private domain goes out under the newest key held (`syncWithHostOnce`), and the service takes
   * it only under the group's newest epoch (`EPOCH_ROTATION_REQUIRED`); while this device holds no key for that epoch the write stays
   * queued (`MISSING_GROUP_KEY`, `AWAITING_GROUP_KEY`) until a member seals the key to it.
   */
  get writesAwaitingKeys(): readonly { readonly group: string; readonly epoch: string }[] {
    const out = new Map<string, { readonly group: string; readonly epoch: string }>()
    for (const item of this.pendingOutbox) {
      const group = domainLabel(this.#parts.domains.specs.get(item.domain))
      if (group === undefined || group === 'public') continue
      const epoch = this.#parts.authority.view?.latest().registers.groups.get(group)?.currentEpoch
      if (epoch !== undefined && this.#parts.keyring.getGroupKey(group, epoch) === null) out.set(`${group}@${epoch}`, { group, epoch })
    }
    return [...out.values()]
  }

  /**
   * Give the service all that waits here in one request, with the content that it names: the changes of the authority, the oldest first, then the
   * writes, which may rest on them. It takes all of that or nothing. Returns how many entries it took. 0: they can't go so, or the service doesn't
   * take them so, and each goes by itself (`publishPending`), where it hears what is wrong with it.
   *
   * A device that made several changes without a connection then waits for one answer instead of one for each, and a sync does this by itself. A log
   * that was begun here (`begins`) is opened with all of it, so that nobody can have closed the time of its first writes. `content`: more that goes along.
   */
  async publishTogether({ content = [] }: { readonly content?: readonly string[] } = {}): Promise<number> {
    this.#parts.life.assertOpen()
    const all = this.#together, before = all.gone
    const unique = [...new Set(content)]
    for (const root of unique) {
      this.#togetherAlongCounts.set(root, (this.#togetherAlongCounts.get(root) ?? 0) + 1)
      all.along.add(root)
    }
    try { await this.#parts.idle.requested(async () => { await this.#sealing; await this.sendTogether() }) } finally {
      for (const root of unique) {
        const left = (this.#togetherAlongCounts.get(root) ?? 1) - 1
        if (left <= 0) { this.#togetherAlongCounts.delete(root); all.along.delete(root) }
        else this.#togetherAlongCounts.set(root, left)
      }
    }
    all.writes = 0
    // A sync that was first took it along
    return all.gone - before
  }

  readonly #together: JointRequests = { last: null, gone: 0, writes: 0, along: new Set() }
  readonly #togetherAlongCounts = new Map<string, number>()

  /** Send what waits together, or open the log begun here with it. */
  sendTogether(): Promise<unknown> {
    return this.#together.last = Promise.allSettled([this.#together.last]).then(() => this.#giveTogether())
  }

  async #giveTogether(): Promise<unknown> {
    const host = this.#parts.host.host, begins = this.#parts.standing.begins
    // One change by itself says more where it is refused, and writes alone go in a request for each domain already
    if (host === null || !this.#parts.host.online || (begins === null && (this.pendingCount < 2 || this.#parts.changes.changesToSend().length === 0))) return null
    if (begins === null) await this.#parts.changes.hearFirst()
    return (await import('./log-session-together.js').catch(() => null))?.giveTogether({
      closed: () => this.#parts.life.closing !== null, noteSent: (...args) => { this.#parts.times.noteSent(...args) }, host, begins, genesis: this.#parts.genesis, authoring: this.#parts.writing.authoringAccess, sentAt: this.#parts.host.at, requests: this.#together,
      changes: () => this.#parts.changes.changesToSend(),
      goesAlone: row => this.#parts.changes.underway.has(row.id) || (begins === null && this.#parts.changes.isPast(row)),
      heldBack: domain => this.#parts.own.heldBackWrites(domain),
      waits: (domain, item, now) => (begins === null && this.#parts.own.agedAt(item, now)) || this.#parts.voting.trialsHere?.withVoters(domain, item.factId) === true,
      inline: (cas, roots) => this.#parts.publishing.inlineContent(cas, roots, [], LOG_BATCH_BYTES),
      handOut: (domain, ids) => this.handOut(domain, ids),
      sending: rows => this.#parts.changes.noteSending(rows),
      withoutKnown: entry => this.#parts.sending.withoutKnown(entry),
      ask: call => this.#parts.host.withHostClock(call),
      begun: () => { this.#parts.standing.begun() },
      there: ({ domain, ...given }, { copy }) => { this.#parts.sending.handIn(domain, copy, given.entry); this.#parts.sending.noteThere(given); this.#parts.sending.askNowThere(domain, copy) },
      given: rows => {
        for (const row of rows) this.#parts.changes.noteGiven(row)
        this.#parts.changes.settleChanges()
        for (const row of rows) this.#parts.changes.tellSent(row.id, true)
      },
      take: async (domain, items) => {
        await this.#parts.judging.takeEntries(domain, items.map(item => item.row), 'service', { keys: [] })
        this.#parts.publishing.publishResults(domain, items.map(item => item.entry))
      },
    })
  }

  /** Waiting writes that are being sealed for a new key: none of them is sent meanwhile. */
  #sealing: Promise<void> = Promise.resolve()

  /**
   * A key of `group` came. Own writes that wait are sealed for it and go to the links, where nobody takes the copy there is any more: a service takes none under
   * an epoch before the last rotation, a link one of an earlier date still. If somebody has the copy before, the entry counts once all the same.
   */
  sealWaiting(group: string): void {
    if (!this.pendingOutbox.some(({ row }) => row.label === group)) return
    this.#sealing = Promise.allSettled([this.#sealing, this.#publishing, this.#together.last]).then(() => this.#parts.life.whileOpen(async () => {
      const waiting = this.pendingOutbox.filter(item => item.row.label === group && !this.storing.has(item.factId) && (this.#parts.host.host !== null || !this.#takenAsSealed(item.row))), before = new Map(waiting.map(item => [item, item.row.copy]))
      await (await authoring()).sealForNow(this.#parts.writing.authoringAccess, waiting)
      const fresh = new Map<string, string[]>()
      for (const item of waiting) if (item.row.copy !== before.get(item) && !this.#parts.own.heldBack.get(item.domain)?.has(item.factId)) fresh.set(item.domain, [...fresh.get(item.domain) ?? [], item.factId])
      for (const [domain, ids] of fresh) this.#parts.peers.emitPeerFacts({ domain, copies: this.#parts.own.copiesOf(domain, ids), source: 'author' })
    })).catch(() => undefined)
  }

  /** Whether links take this copy of a private write as it is sealed. */
  #takenAsSealed({ entry, label, at }: KeptEntry): boolean {
    const sent = entry === undefined ? null : decodeAnyEntry(entry)
    return sent !== null && 'sealing' in sent && this.#parts.keyring.sealsAt(label, bytesToHex(sent.sealing.epoch), at)
  }

  #publishing: Promise<SessionSyncResult> | null = null

  /** Send the current durable outbox without waiting for a history pull. Concurrent callers share the same batch. */
  publishPending(): Promise<SessionSyncResult> {
    this.#parts.life.assertOpen()
    this.#publishing ??= this.#parts.idle.requested(async () => { await this.#sealing; return this.#publishInOrder() }).finally(() => { this.#publishing = null })
    return this.#publishing
  }

  /**
   * Send the outbox. A write older than its window may be refused by now: what the signers said is
   * read first, so it is written again before the later ones go (`SessionRewriting.#requeueNow`). A long outbox can
   * grow that old while it is sent: the rest then waits for the same.
   */
  async #publishInOrder(): Promise<SessionSyncResult> {
    let sum: SessionSyncResult | null = null, gaveBatches = false
    // One answer for all of it, where a log that the service has had several made without it
    if (this.#parts.standing.begins === null) await this.sendTogether()
    const together = this.#together.writes
    this.#together.writes = 0
    const refused = await this.#parts.changes.sendChanges()
    for (;;) {
      let round: Awaited<ReturnType<typeof publishOutbox>>
      try {
        round = await publishOutbox(this.#parts.sync.syncAccess, await this.#parts.rewriting.checkLateWrites())
      } catch (err) {
        this.#parts.host.at.answers = false
        throw err
      }
      const { agedMeanwhile, ordered, ...sent } = sum === null ? { ...round, pushedCount: round.pushedCount + together, rejected: [...refused, ...round.rejected] } : round
      if (sent.rejected.some(r => r.factId.startsWith('domain:'))) this.#parts.host.at.answers = false
      else if (sent.pushedCount > 0) this.#parts.host.at.answers = true
      sum = sum === null ? sent : { ...sent, pushedCount: sum.pushedCount + sent.pushedCount, rewrappedCount: sum.rewrappedCount + sent.rewrappedCount, rejected: [...sum.rejected, ...sent.rejected] }
      if (ordered && !gaveBatches) {
        // The service goes by the rights at the entry's date. Once it has the batch that names the entry, it takes it
        gaveBatches = true
        await this.#parts.lanes.pullCertificates()
        await this.#parts.lanes.pushCertificates()
        // What stays in the outbox is heard of again
        sum = { ...sum, rejected: sum.rejected.filter(r => !this.pendingOutbox.some(item => item.factId === r.factId)) }
        continue
      }
      if (!agedMeanwhile) return sum
    }
  }

  /** Writes of this device not stored yet: given to nobody until they are. */
  readonly storing = new Set<string>()

  /**
   * `factIds` of `domain` are about to be given to a link or the service: note that durably first.
   * Answers those that must not go, since they were written again meanwhile.
   */
  async handOut(domain: string, factIds: readonly string[]): Promise<ReadonlySet<string>> {
    if (domain === AUTHORITY_DOMAIN) {
      const moved = new Set<string>(), given = (kept: KeptEntry): KeptEntry | null => kept.mine === undefined ? null : { ...kept, mine: { ...kept.mine, given: true } }
      for (const id of factIds) {
        const row = this.#parts.entries.row(domain, id), entry = this.#parts.entries.entry(domain, id)
        if (row?.mine === undefined || entry === undefined || row.mine.given === true) continue
        if (this.#parts.store !== null && !await this.#parts.store.noteMade({ row, entry }, given)) moved.add(id)
        else this.#parts.entries.note(domain, id, kept => given(kept) ?? kept)
      }
      return moved
    }
    const first = factIds.filter(id => this.#parts.own.unsent.has(id))
    if (first.length === 0) return NO_IDS
    if (this.#parts.store === null) { for (const id of first) this.#parts.own.unsent.delete(id); return NO_IDS }
    const moved = await this.#parts.store.handOut(first)
    for (const id of first) if (!moved.has(id)) this.#parts.own.unsent.delete(id)
    // By a sibling tab: take what it wrote in their place
    if ([...moved].some(id => this.#parts.entries.known.get(domain)?.has(id) === true)) await syncFromStore(this.#parts.life.persistenceAccess)
    return moved
  }
}

/** What `LogSession` hands on to `SessionOutbox`. */
export type SessionOutboxCalls = Pick<SessionOutbox, 'pendingCount' | 'writesAwaitingKeys' | 'publishTogether' | 'publishPending'>
